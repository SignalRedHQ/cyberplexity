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
import re
from pathlib import Path

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0, "": 0, None: 0}
SEV_NAME = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}
_STOP = {"the", "a", "an", "of", "to", "in", "on", "for", "and", "or", "is", "are", "be",
    "by", "with", "that", "this", "its", "it", "as", "at", "can", "from", "into", "when",
    "so", "any", "every", "each", "one", "only", "all", "other", "before", "after", "not"}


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


def _title_tokens(cand):
    words = re.findall(r"[a-z0-9_]+", (cand.get("title") or "").lower())
    return {w for w in words if w not in _STOP and len(w) > 2}


def _jaccard(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _same_issue(a, b, a_refs, b_refs, a_tok, b_tok):
    # 1) the tool already linked them
    aid, bid = a.get("id"), b.get("id")
    if a.get("duplicate_of") and a.get("duplicate_of") == bid:
        return True
    if b.get("duplicate_of") and b.get("duplicate_of") == aid:
        return True
    if a.get("duplicate_of") and a.get("duplicate_of") == b.get("duplicate_of"):
        return True
    # 2) same source location and some topical overlap
    if (a_refs & b_refs) and _jaccard(a_tok, b_tok) >= 0.25:
        return True
    # 3) near-identical titles (same issue reworded, possibly different line)
    if _jaccard(a_tok, b_tok) >= 0.6:
        return True
    return False


def dedup_candidates(supported, unresolved):
    """Union supported + unresolved and merge duplicates. Returns the finding list (one entry
    per distinct issue, highest severity kept) and a severity tally."""
    pool = [dict(c, _family="supported") for c in supported] + \
           [dict(c, _family="unresolved") for c in unresolved]
    n = len(pool)
    refs = [_ref_buckets(c) for c in pool]
    toks = [_title_tokens(c) for c in pool]
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(n):
        for j in range(i + 1, n):
            if find(i) != find(j) and _same_issue(pool[i], pool[j], refs[i], refs[j], toks[i], toks[j]):
                parent[find(i)] = find(j)

    clusters = {}
    for i in range(n):
        clusters.setdefault(find(i), []).append(i)

    findings = []
    for members in clusters.values():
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


def dedup_report(path):
    d = json.loads(Path(path).read_text())
    pa = d.get("security_review", {}).get("perplexity_audit", {})
    sup = pa.get("source_supported_candidates", []) or []
    unr = pa.get("unresolved_hypotheses", []) or []
    findings, tally = dedup_candidates(sup, unr)
    return {"supported_in": len(sup), "unresolved_in": len(unr), "raw_in": len(sup) + len(unr),
        "deduped": len(findings), "by_severity": tally, "findings": findings}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("reports", nargs="+", type=Path, help="Cyberplexity report JSON file(s)")
    ap.add_argument("--write", action="store_true",
        help="Store the deduped list back in each report under perplexity_audit.deduped_findings")
    ap.add_argument("--list", action="store_true", help="Print each deduped finding")
    args = ap.parse_args()
    grand = {"raw": 0, "deduped": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    print(f"{'report':34}{'sup+unr':>9}{'deduped':>9}{'C':>4}{'H':>4}{'M':>5}{'L':>6}")
    for rp in args.reports:
        r = dedup_report(rp)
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
            d["security_review"]["perplexity_audit"]["deduped_findings"] = r["findings"]
            rp.write_text(json.dumps(d, ensure_ascii=False, indent=2))
    print(f"{'TOTAL':34}{grand['raw']:>9}{grand['deduped']:>9}{grand['critical']:>4}"
          f"{grand['high']:>4}{grand['medium']:>5}{grand['low']:>6}")


if __name__ == "__main__":
    main()
