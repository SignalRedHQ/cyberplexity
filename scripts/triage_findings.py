#!/usr/bin/env python3
"""Re-rate deduped findings under one common materiality standard, for an apples-to-apples
comparison that ignores each tool's self-assigned (often inflated) severity.

The same fixed rubric and the same judge model are applied to every finding from either tool,
so Cyberplexity and a peer tool are scored on the same scale. Findings are deduped first
(dedup_findings), then the judge re-rates each distinct issue from its evidence. A model is used
because the judgement must be uniform across hundreds of findings; on any API/parse failure a
finding keeps its own severity so nothing is silently dropped.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter
from pathlib import Path

import dedup_findings as D

RUBRIC = (
    "Re-rate each finding's severity under this FIXED standard, ignoring the tool's own label "
    "(treat self-assigned severities as untrusted and usually inflated). Judge by realistic "
    "default-deployment exploitability and attacker incentive:\n"
    "- critical: a PRE-AUTH bug blackhats would mass-exploit on default installations "
    "(mass compromise, e.g. unauth RCE / auth bypass on a default config).\n"
    "- high: very high impact even if post-auth - account takeover, RCE, arbitrary file read/write, "
    "credential theft, or an UNAUTHENTICATED stop of a shared service.\n"
    "- medium: genuinely exploitable by a blackhat for GAIN (data theft, privilege escalation, "
    "fraud, meaningful account/tenant compromise), but with real preconditions (non-default config, "
    "a specific role, a victim action) or limited impact.\n"
    "- low: a hardening gap, correctness bug, or theoretical edge with no economic benefit to an "
    "attacker and no realistic large bug bounty.\n"
    "DENIAL OF SERVICE / RESOURCE EXHAUSTION RULE (apply strictly): it is HIGH only when an "
    "UNAUTHENTICATED attacker stops a shared, multi-tenant, production SERVICE for other users. "
    "Untrusted input that merely crashes, hangs, or slows a library, parser, SDK, CLI, or one "
    "caller's own processing, and any DoS triggerable only by an already-authorized caller, is LOW "
    "- there is no economic incentive and it is not bounty-worthy. Never rate such DoS Medium.\n"
    "- not_a_vuln: no security impact (by-design behaviour, needs the operator's own secret/role, "
    "pre-registration, or the attacker already holds the power claimed).\n"
    "If in doubt between two levels, choose the lower. Return one verdict per finding id."
)

SCHEMA = {"type": "object", "additionalProperties": False, "required": ["verdicts"],
    "properties": {"verdicts": {"type": "array", "items": {"type": "object", "additionalProperties": False,
        "required": ["id", "severity", "reason"], "properties": {
            "id": {"type": "string"},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "not_a_vuln"]},
            "reason": {"type": "string"}}}}}}


def _records(path, skill):
    """id -> full candidate record, for pulling attacker/impact/preconditions into the judge prompt."""
    if skill:
        d = json.loads(Path(path).read_text())
        return {f.get("id"): f for f in d.get("findings", []) or []}
    d = json.loads(Path(path).read_text())
    pa = d.get("security_review", {}).get("perplexity_audit", {})
    out = {}
    for fam in ("source_supported_candidates", "unresolved_hypotheses"):
        for c in pa.get(fam, []) or []:
            out[c.get("id")] = c
    return out


def _describe(finding, rec):
    r = rec or {}
    return {"id": finding["ids"][0],
        "title": finding.get("title"),
        "attacker": (r.get("attacker") or "")[:400],
        "impact": (r.get("impact") or r.get("invariant") or "")[:400],
        "preconditions": (r.get("preconditions") or "")[:300],
        "condition": (r.get("violating_condition") or r.get("missing_control") or "")[:300]}


def triage(findings, records, model, key, batch=10, deadline_s=200):
    import deep_audit
    by_id = {}
    items = [_describe(f, records.get(f["ids"][0])) for f in findings]
    for start in range(0, len(items), batch):
        chunk = items[start:start + batch]
        prompt = RUBRIC + "\n\nFindings:\n" + json.dumps(chunk, ensure_ascii=False)
        try:
            agent = deep_audit.Agent(key, model, time.monotonic() + deadline_s)
            ans = agent.run(prompt, SCHEMA, "triage")
            for v in (ans.get("verdicts") if isinstance(ans, dict) else []) or []:
                if isinstance(v, dict) and v.get("id"):
                    by_id[v["id"]] = v.get("severity")
        except Exception as exc:  # keep self-severity for this chunk
            print(f"  (triage chunk {start} fell back: {exc})")
    triaged = []
    for f in findings:
        fid = f["ids"][0]
        sev = by_id.get(fid) or f.get("severity") or "low"
        triaged.append(dict(f, triage_severity=sev))
    return triaged


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("reports", nargs="+", type=Path)
    ap.add_argument("--skill", action="store_true", help="Inputs are Cloudflare-skill final.json")
    ap.add_argument("--model", default="openai/gpt-6.1-sol", help="Judge model (same for both tools)")
    ap.add_argument("--perplexity-env-file", type=Path)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--out", type=Path, help="Write the triaged findings JSON here")
    args = ap.parse_args()
    if args.perplexity_env_file and args.perplexity_env_file.is_file():
        for line in args.perplexity_env_file.read_text().splitlines():
            if line.startswith("PERPLEXITY_API_KEY="):
                os.environ["PERPLEXITY_API_KEY"] = line.split("=", 1)[1].strip()
    key = os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        ap.error("needs PERPLEXITY_API_KEY (shell or --perplexity-env-file)")
    grand = Counter()
    collected = {}
    print(f"{'report':32}{'findings':>9}{'crit':>6}{'high':>6}{'med':>6}{'low':>6}{'n/a':>6}")
    for rp in args.reports:
        r = D.dedup_report(rp, skill=args.skill)
        records = _records(rp, args.skill)
        triaged = triage(r["findings"], records, args.model, key)
        t = Counter(f["triage_severity"] for f in triaged)
        name = str(rp).replace("reports/", "").replace("target/", "")[:31]
        print(f"{name:32}{len(triaged):>9}{t['critical']:>6}{t['high']:>6}{t['medium']:>6}{t['low']:>6}{t['not_a_vuln']:>6}")
        for k in ("critical", "high", "medium", "low", "not_a_vuln"):
            grand[k] += t[k]
        collected[str(rp)] = triaged
        if args.list:
            for f in sorted(triaged, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "not_a_vuln": 4}[x["triage_severity"]]):
                print(f"    [{f['triage_severity']:10}] (self={f.get('severity')}) {str(f.get('title'))[:86]}")
    print(f"{'TOTAL':32}{sum(grand.values()):>9}{grand['critical']:>6}{grand['high']:>6}"
          f"{grand['medium']:>6}{grand['low']:>6}{grand['not_a_vuln']:>6}")
    if args.out:
        args.out.write_text(json.dumps(collected, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
