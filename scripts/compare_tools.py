#!/usr/bin/env python3
"""Compare two tools on one repo by the UNION of distinct issues, each severity-judged once.

Triaging each tool's findings separately lets the same underlying bug get different severities
from each tool's wording (framing bias). Instead, pool both tools' deduped findings, cluster the
same-issue ones ACROSS tools, assign ONE common-bar severity per distinct issue (the judge sees a
merged description), and then report coverage: which tool found each issue. This is the only
apples-to-apples severity comparison.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter
from pathlib import Path

import dedup_findings as D
import triage_findings as T


def _cyber_candidates(path):
    d = json.loads(Path(path).read_text())
    pa = d.get("security_review", {}).get("perplexity_audit", {})
    out = []
    for fam in ("source_supported_candidates", "unresolved_hypotheses"):
        for c in pa.get(fam, []) or []:
            out.append(dict(c, _tool="cyber"))
    return out


def _skill_candidates(path):
    return [dict(c, _tool="skill") for c in D.load_skill_candidates(path)]


UNION_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["issues"],
    "properties": {"issues": {"type": "array", "items": {"type": "object", "additionalProperties": False,
        "required": ["members", "severity", "title"], "properties": {
            "members": {"type": "array", "items": {"type": "string"}},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "not_a_vuln"]},
            "title": {"type": "string"}}}}}}


def _items(cyber, skill):
    """One compact record per (intra-tool-deduped) finding, tagged with tool and a stable key."""
    def dedup(cands):
        pool = [dict(c, _family="supported") for c in cands]
        for c in pool:
            c["_refs"] = D._ref_buckets(c); c["_title"] = D._title_tokens(c)
            c["_rich"] = D._rich_tokens(c); c["_mech"] = D._mechanisms(c["_rich"])
        reps = []
        for members in D._heuristic_clusters(pool):
            reps.append(max((pool[i] for i in members),
                key=lambda r: (len(r.get("impact") or r.get("invariant") or ""), len(r.get("title") or ""))))
        return reps
    items, by_key = [], {}
    for tool, cands in (("cyber", cyber), ("skill", skill)):
        for i, r in enumerate(dedup(cands)):
            key = f"{tool[0].upper()}{i}"
            refs = r.get("references") or []
            loc = f"{refs[0].get('path')}:{refs[0].get('line')}" if refs and isinstance(refs[0], dict) else ""
            by_key[key] = {"tool": tool, "rec": r}
            items.append({"key": key, "tool": tool, "title": (r.get("title") or "")[:160], "loc": loc,
                "impact": (str(r.get("impact") or r.get("invariant") or ""))[:220]})
    return items, by_key


def model_union(cyber, skill, model, key, deadline_s=260):
    """One model pass: group findings that are the SAME underlying vulnerability across BOTH tools
    (they may be worded differently and cite different lines), and give each distinct issue ONE
    severity under the common bar. Returns issues with {members keys, tools, severity}."""
    import deep_audit
    items, by_key = _items(cyber, skill)
    prompt = (T.RUBRIC + "\n\nEach item below is a security finding from tool 'cyber' or 'skill' on the "
        "SAME repository. First GROUP items that describe the same underlying vulnerability (same root "
        "cause/fix) even if worded differently, cite different lines, or come from different tools. A "
        "group may contain items from one or both tools. Every key must appear in exactly one group. "
        "Then assign each group ONE severity under the standard above. Return members as the item keys.\n"
        + json.dumps(items, ensure_ascii=False))
    agent = deep_audit.Agent(key, model, time.monotonic() + deadline_s)
    ans = agent.run(prompt, UNION_SCHEMA, "compare-union")
    groups = ans.get("issues") if isinstance(ans, dict) else None
    seen, issues = set(), []
    for g in groups or []:
        members = [k for k in (g.get("members") or []) if k in by_key and k not in seen]
        if not members:
            continue
        seen.update(members)
        tools = {by_key[k]["tool"] for k in members}
        issues.append({"tools": tools, "severity": g.get("severity", "low"),
            "title": g.get("title"), "members": members})
    # any item the model dropped becomes its own issue at its tool's self-severity (conservative)
    for k, v in by_key.items():
        if k not in seen:
            issues.append({"tools": {v["tool"]}, "severity": (v["rec"].get("severity") or "low").lower(),
                "title": v["rec"].get("title"), "members": [k]})
    return issues


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cyber", required=True, type=Path, help="Cyberplexity report JSON")
    ap.add_argument("--skill", required=True, type=Path, help="Skill final.json")
    ap.add_argument("--label", default="project")
    ap.add_argument("--model", default="openai/gpt-6.1-sol")
    ap.add_argument("--perplexity-env-file", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    if args.perplexity_env_file and args.perplexity_env_file.is_file():
        for line in args.perplexity_env_file.read_text().splitlines():
            if line.startswith("PERPLEXITY_API_KEY="):
                os.environ["PERPLEXITY_API_KEY"] = line.split("=", 1)[1].strip()
    key = os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        ap.error("needs PERPLEXITY_API_KEY")
    # dedup each tool first, then recover the member records for cross-tool clustering
    cyber = _cyber_candidates(args.cyber)
    skill = _skill_candidates(args.skill)
    issues = model_union(cyber, skill, args.model, key)
    counts = {"union": Counter(), "cyber": Counter(), "skill": Counter(), "both": Counter()}
    for it in issues:
        s = it["severity"]
        counts["union"][s] += 1
        if "cyber" in it["tools"]:
            counts["cyber"][s] += 1
        if "skill" in it["tools"]:
            counts["skill"][s] += 1
        if it["tools"] == {"cyber", "skill"}:
            counts["both"][s] += 1
    def line(name, c):
        m = sum(c[s] for s in ("critical", "high", "medium"))
        return (f"{name:16}{sum(c.values()):>7}{c['critical']:>5}{c['high']:>5}{c['medium']:>6}"
                f"{c['low']:>6}{c['not_a_vuln']:>5}{m:>8}")
    print(f"== {args.label} (union of distinct issues, one common-bar severity each) ==")
    print(f"{'who':16}{'total':>7}{'crit':>5}{'high':>5}{'med':>6}{'low':>6}{'n/a':>5}{'H+M':>8}")
    print(line("UNION", counts["union"]))
    print(line("cyber found", counts["cyber"]))
    print(line("skill found", counts["skill"]))
    print(line("both found", counts["both"]))
    if args.out:
        args.out.write_text(json.dumps([{**it, "tools": sorted(it["tools"])} for it in issues], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
