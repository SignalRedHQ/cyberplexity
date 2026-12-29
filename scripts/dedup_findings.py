#!/usr/bin/env python3
"""Deduplicate a source audit's static hypotheses into one finding list.

Neither the source audit nor a peer source-review tool performs dynamic validation, so a
"source_supported" candidate and an "unresolved_hypothesis" are the same kind of artifact:
a static hypothesis that still needs external revalidation. This stage unions the two
families and collapses near-duplicate phrasings of one underlying issue into a single
finding, so the audit's real output can be compared like-for-like with a tool that reports
confirmed and unclear findings together. Rejected candidates are left out: the challenge
stage recorded a reason they are not a defect.

The merge is deterministic and uses only recorded evidence: an explicit ``duplicate_of``
link, a shared source reference location, or near-identical titles. It never calls a model.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0, "": 0, None: 0}
SEV_NAME = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}
_STOP = {"the", "a", "an", "of", "to", "in", "on", "for", "and", "or", "is", "are", "be",
    "by", "with", "that", "this", "its", "it", "as", "at", "can", "from", "into", "when",
    "so", "any", "every", "each", "one", "only", "all", "other", "before", "after", "not",
    "via", "their", "them", "than", "then", "does", "no"}

# Broad vulnerability-mechanism families. Two candidates whose dominant mechanisms are both
# known and disjoint are different bugs even when they cite the same code and share domain
# vocabulary (e.g. an authorization gap vs a SQL injection in the same function). Kept
# deliberately coarse and general — it is a merge veto, not a classifier.
_MECH = {
    "concurrency": {"concurrent", "concurrently", "race", "races", "toctou", "atomic",
        "atomically", "lock", "locked", "unlocked", "simultaneous", "interleave", "nonatomic"},
    "injection": {"injection", "inject", "injected", "sql", "sqli", "xss", "command",
        "latex", "tex", "interpolate", "interpolated", "interpolates"},
    "ssrf": {"ssrf", "forgery", "reachability", "reachable"},
    "dos": {"dos", "denial", "exhaust", "exhausted", "exhaustion", "unbounded", "quadratic",
        "backtracking", "amplify", "amplification", "recursion", "slowloris", "oom"},
    "authbypass": {"failopen", "bypass", "bypasses", "unauthenticated", "spoof", "spoofing", "spoofed"},
    "authz": {"authorization", "ownership", "permission", "permissions", "privilege", "readonlyhint"},
    "logging": {"logged", "telemetry", "metrics"},
}


def _sev(cand):
    return SEV_RANK.get((cand.get("severity") or "").lower(), 0)


def _ref_buckets(cand, window=6):
    """Source locations a candidate cites, bucketed to a line window so two phrasings that
    point a few lines apart still match."""
    out = set()
    refs = list(cand.get("references") or [])
    refs += list((cand.get("verification") or {}).get("references") or [])
    for r in refs:
        if isinstance(r, dict) and isinstance(r.get("path"), str) and isinstance(r.get("line"), int):
            out.add((r["path"], r["line"] // window))
    return out


def _tokens(text):
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if w not in _STOP and len(w) > 2}


def _title_tokens(cand):
    return _tokens(cand.get("title"))


def _rich_tokens(cand):
    """Title plus the fields that distinguish bugs sharing a location: a reworded duplicate
    keeps a high overlap here, while two different bugs in the same function diverge."""
    return _tokens(" ".join(str(cand.get(k) or "") for k in ("title", "violating_condition", "invariant")))


def _mechanisms(rich_tokens):
    return {fam for fam, kws in _MECH.items() if rich_tokens & kws}


def _jaccard(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _same_issue(a, b):
    # explicit tool link always wins
    aid, bid = a.get("id"), b.get("id")
    if a.get("duplicate_of") and a.get("duplicate_of") == bid:
        return True
    if b.get("duplicate_of") and b.get("duplicate_of") == aid:
        return True
    if a.get("duplicate_of") and a.get("duplicate_of") == b.get("duplicate_of"):
        return True
    # different known mechanisms => different bug, even at the same location
    ma, mb = a["_mech"], b["_mech"]
    if ma and mb and not (ma & mb):
        return False
    # same source location and solid topical overlap (richer text separates co-located bugs)
    if (a["_refs"] & b["_refs"]) and _jaccard(a["_rich"], b["_rich"]) >= 0.40:
        return True
    # near-identical titles (same issue reworded, possibly a different line)
    if _jaccard(a["_title"], b["_title"]) >= 0.60:
        return True
    return False


def _heuristic_clusters(pool):
    """Union-find clustering of pool indices by the deterministic _same_issue rule."""
    n = len(pool)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(n):
        for j in range(i + 1, n):
            if find(i) != find(j) and _same_issue(pool[i], pool[j]):
                parent[find(i)] = find(j)
    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    return list(groups.values())


def dedup_candidates(supported, unresolved, finalizer=None):
    """Union supported + unresolved and merge duplicates. Returns the finding list (one entry
    per distinct issue, highest severity kept) and a severity tally.

    finalizer, when given, is called as finalizer(pool, clusters) and returns a refined cluster
    list (e.g. a model that splits over-merges and merges residual duplicates); it must return a
    partition covering every index exactly once, or its result is ignored and the heuristic stands.
    """
    pool = [dict(c, _family="supported") for c in supported] + \
           [dict(c, _family="unresolved") for c in unresolved]
    n = len(pool)
    for c in pool:
        c["_refs"] = _ref_buckets(c)
        c["_title"] = _title_tokens(c)
        c["_rich"] = _rich_tokens(c)
        c["_mech"] = _mechanisms(c["_rich"])
    clusters = _heuristic_clusters(pool)
    if finalizer is not None:
        refined = finalizer(pool, clusters)
        if _valid_partition(refined, n):
            clusters = refined

    findings = []
    for members in clusters:
        # representative: highest severity, then a supported member, then the longest title
        rep = max(members, key=lambda i: (_sev(pool[i]), pool[i]["_family"] == "supported",
            len(pool[i].get("title") or "")))
        sev = max(_sev(pool[i]) for i in members)
        findings.append({
            "title": pool[rep].get("title"),
            "severity": SEV_NAME[sev],
            "area": pool[rep].get("area"),
            "any_supported": any(pool[i]["_family"] == "supported" for i in members),
            "merged": len(members),
            "ids": [pool[i].get("id") for i in members],
            "references": pool[rep].get("references"),
        })
    findings.sort(key=lambda f: (-SEV_RANK.get(f["severity"], 0), -f["merged"]))
    tally = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for f in findings:
        tally[f["severity"]] = tally.get(f["severity"], 0) + 1
    return findings, tally


def _valid_partition(clusters, n):
    """True when clusters is a list of index lists covering 0..n-1 exactly once."""
    if not isinstance(clusters, list):
        return False
    seen = []
    for g in clusters:
        if not isinstance(g, list):
            return False
        seen += g
    return sorted(seen) == list(range(n))


def load_skill_candidates(path):
    """Read a Cloudflare-skill final.json into the candidate shape. The skill reports one flat
    findings list with a confidence field (no supported/unresolved split), so all of them go in
    one pool; file/line become a single reference and impact/missing_control feed the richer text."""
    d = json.loads(Path(path).read_text())
    out = []
    for f in d.get("findings", []) or []:
        refs = []
        if isinstance(f.get("file"), str) and isinstance(f.get("line"), int):
            refs = [{"path": f["file"], "line": f["line"]}]
        out.append({"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
            "area": f.get("file"), "references": refs,
            "violating_condition": f.get("missing_control"), "invariant": f.get("impact")})
    return out


def model_finalizer(model, key, deadline_s=180):
    """A finalizer that asks a model to split over-merged clusters and merge residual duplicates.
    Operates only on short finding text (title/area/detail), never source, so it is one cheap
    bounded call. Any error or an invalid partition leaves the heuristic clustering untouched."""
    def finalize(pool, clusters):
        import time
        import deep_audit
        items = [{"i": i, "title": (pool[i].get("title") or "")[:160], "area": pool[i].get("area"),
            "detail": (str(pool[i].get("violating_condition") or pool[i].get("invariant") or ""))[:200]}
            for i in range(len(pool))]
        prompt = ("Below are vulnerability findings and a tentative grouping of duplicates. Return the final "
            "grouping of item indices into distinct underlying bugs. Two findings are the SAME bug only when "
            "they describe the same root cause and fix, even if worded differently or at nearby lines; keep "
            "DISTINCT bugs separate even when they share a file or function (e.g. an authorization gap and a SQL "
            "injection in one handler are two bugs). Every index must appear exactly once across the groups.\n"
            + json.dumps({"items": items, "tentative_groups": [sorted(g) for g in clusters]}, ensure_ascii=False))
        schema = {"type": "object", "additionalProperties": False, "required": ["groups"],
            "properties": {"groups": {"type": "array", "items": {"type": "array", "items": {"type": "integer"}}}}}
        try:
            agent = deep_audit.Agent(key, model, time.monotonic() + deadline_s)
            ans = agent.run(prompt, schema, "dedup-finalize")
            groups = ans.get("groups") if isinstance(ans, dict) else None
            return groups
        except Exception:  # any API/parse failure: keep the heuristic clustering
            return None
    return finalize


def dedup_report(path, skill=False, finalizer=None):
    if skill:
        pool = load_skill_candidates(path)
        findings, tally = dedup_candidates(pool, [], finalizer=finalizer)
        raw = len(pool)
        return {"supported_in": raw, "unresolved_in": 0, "raw_in": raw,
            "deduped": len(findings), "by_severity": tally, "findings": findings}
    d = json.loads(Path(path).read_text())
    pa = d.get("security_review", {}).get("perplexity_audit", {})
    sup = pa.get("source_supported_candidates", []) or []
    unr = pa.get("unresolved_hypotheses", []) or []
    findings, tally = dedup_candidates(sup, unr, finalizer=finalizer)
    return {"supported_in": len(sup), "unresolved_in": len(unr), "raw_in": len(sup) + len(unr),
        "deduped": len(findings), "by_severity": tally, "findings": findings}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("reports", nargs="+", type=Path, help="Cyberplexity report JSON file(s)")
    ap.add_argument("--write", action="store_true",
        help="Store the deduped list back in each report under perplexity_audit.deduped_findings")
    ap.add_argument("--list", action="store_true", help="Print each deduped finding")
    ap.add_argument("--skill", action="store_true", help="Inputs are Cloudflare-skill final.json files")
    ap.add_argument("--model", help="Finalize the heuristic clustering with this model (needs a key)")
    ap.add_argument("--perplexity-env-file", type=Path, help="File with PERPLEXITY_API_KEY for --model")
    args = ap.parse_args()
    finalizer = None
    if args.model:
        if args.perplexity_env_file and args.perplexity_env_file.is_file():
            for line in args.perplexity_env_file.read_text().splitlines():
                if line.startswith("PERPLEXITY_API_KEY="):
                    os.environ["PERPLEXITY_API_KEY"] = line.split("=", 1)[1].strip()
        key = os.environ.get("PERPLEXITY_API_KEY")
        if not key:
            ap.error("--model needs PERPLEXITY_API_KEY (in the shell or --perplexity-env-file)")
        finalizer = model_finalizer(args.model, key)
    grand = {"raw": 0, "deduped": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    print(f"{'report':34}{'sup+unr':>9}{'deduped':>9}{'C':>4}{'H':>4}{'M':>5}{'L':>6}")
    for rp in args.reports:
        r = dedup_report(rp, skill=args.skill, finalizer=finalizer)
        t = r["by_severity"]
        name = str(rp).replace("reports/", "").replace("target/", "")[:33]
        print(f"{name:34}{r['raw_in']:>9}{r['deduped']:>9}{t['critical']:>4}{t['high']:>4}{t['medium']:>5}{t['low']:>6}")
        grand["raw"] += r["raw_in"]; grand["deduped"] += r["deduped"]
        for k in ("critical", "high", "medium", "low", "unknown"):
            grand[k] += t[k]
        if args.list:
            for f in r["findings"]:
                tag = "" if f["any_supported"] else " (lead)"
                print(f"    [{f['severity']}] x{f['merged']}{tag} {str(f['title'])[:96]}")
        if args.write:
            d = json.loads(rp.read_text())
            if args.skill:
                d["deduped_findings"] = r["findings"]
            else:
                d["security_review"]["perplexity_audit"]["deduped_findings"] = r["findings"]
            rp.write_text(json.dumps(d, ensure_ascii=False, indent=2))
    print(f"{'TOTAL':34}{grand['raw']:>9}{grand['deduped']:>9}{grand['critical']:>4}"
          f"{grand['high']:>4}{grand['medium']:>5}{grand['low']:>6}")


if __name__ == "__main__":
    main()
