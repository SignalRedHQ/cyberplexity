#!/usr/bin/env python3
"""Combine a verified remote static report with a same-commit Computer task ledger.

The sources remain separate inside the result. Computer candidates are not
promoted to runtime findings, and the newer static scanner scope takes priority.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def candidate_rank(case):
    qualifier = str(case.get("severity") or "").lower().split("(", 1)[0]
    words = re.findall(r"\bcritical\b|\bhigh\b|\bmedium\b|\blow\b|\binfo\b", qualifier)
    return min((SEVERITY_RANK[word] for word in words), default=5), str(case.get("id"))


def candidate_evidence_gap(case):
    if not isinstance(case, dict):
        return "record"
    for key in ("id", "title", "invariant", "impact", "next_validation"):
        if not isinstance(case.get(key), str) or not case[key].strip():
            return key
    if not any(isinstance(case.get(key), (str, list)) and bool(case[key])
            for key in ("trace", "entry_to_effect")):
        return "entry-to-effect trace"
    if not any(isinstance(case.get(key), list) and bool(case[key])
            for key in ("source_refs", "references")):
        return "source references"
    if "counterevidence" not in case or case["counterevidence"] is None:
        return "counterevidence review"
    return None


def combine(baseline: dict, baseline_bytes: bytes, state: dict, ledger: dict,
        ledger_bytes: bytes) -> dict:
    if baseline.get("schema_version") != 8 or not isinstance(baseline.get("security_review"), dict):
        raise ValueError("Expected a schema 8 static report")
    if state.get("status") != "verified" or state.get("files", {}).get(
            "baseline.json", {}).get("sha256") != hashlib.sha256(baseline_bytes).hexdigest():
        raise ValueError("Static report does not match its verified remote receipt")
    if ledger.get("ledger_version") != "cyberplexity-task-ledger-v1":
        raise ValueError("Expected a Computer task ledger v1")
    target = ledger.get("target") or {}
    if target.get("commit_match") is not True or any(target.get(key) != state.get(value)
            for key, value in (("repo", "repo"), ("commit_requested", "commit"),
                ("commit_checked_out", "commit"))):
        raise ValueError("Computer and static reports do not have the same pinned repository")
    review = baseline["security_review"]
    if "perplexity_audit" in review:
        raise ValueError("Static report already has a source audit")
    findings = ledger.get("findings") or {}
    waves = ledger.get("waves") or []
    if not isinstance(waves, list) or not isinstance(findings, dict):
        raise ValueError("Invalid Computer task ledger")
    candidates = findings.get("source_supported_candidates") or []
    unresolved = findings.get("unresolved_hypotheses") or []
    if not isinstance(candidates, list) or not isinstance(unresolved, list):
        raise ValueError("Computer finding families must be lists")
    for candidate in candidates:
        gap = candidate_evidence_gap(candidate)
        if gap:
            identity = candidate.get("id", "unidentified") if isinstance(candidate, dict) else "unidentified"
            raise ValueError(f"Computer candidate {identity} lacks {gap}; keep it unresolved until reviewed")
    areas = []
    for wave in waves:
        if not isinstance(wave, dict) or not isinstance(wave.get("areas"), list):
            raise ValueError("Invalid Computer wave")
        for area in wave["areas"]:
            if not isinstance(area, dict) or not area.get("id"):
                raise ValueError("Invalid Computer area")
            paths = [row["path"] for row in area.get("paths_read") or []
                if isinstance(row, dict) and isinstance(row.get("path"), str)]
            gaps = list(area.get("gaps") or [])
            if not paths:
                gaps.append("No source path read is recorded for this area in the Computer ledger")
            areas.append({**area, "prefix": area["id"], "wave": wave.get("wave"),
                "state": "source_sampled_with_gaps" if paths and gaps else "source_sampled" if paths else "failed",
                "source_paths_mentioned_in_sandbox": paths, "gaps": gaps})
    paths = {path for area in areas for path in area["source_paths_mentioned_in_sandbox"]}
    sampled_ids = {area["prefix"] for area in areas if area["state"] != "failed"}
    attempted_ids = {area["prefix"] for area in areas}
    gap_free_ids = {area_id for area_id in sampled_ids if all(not area["gaps"]
        for area in areas if area["prefix"] == area_id)}
    report = deepcopy(baseline)
    review = report["security_review"]
    report["project"] = target["repo"]
    review.setdefault("snapshot", {})["project"] = target["repo"]
    runtime = (ledger.get("budgets") or {}).get("runtime_validation", "not_performed")
    coverage = {"areas_discovered": None, "areas_touched": len(sampled_ids),
        "areas_attempted": len(attempted_ids), "areas_without_recorded_gaps": len(gap_free_ids),
        "source_paths_mentioned_in_sandbox": len(paths),
        "source_files_in_scope": (baseline.get("inventory") or {}).get("source_files"),
        "runtime_validation": runtime,
        "area_count_limitation": "Computer sampled selected areas; a repository-wide area catalog was not made"}
    local_probes = {row["id"]: row.get("local_validation") for row in candidates
        if row.get("local_validation")}
    audit = {"schema_version": "perplexity-computer-task-ledger-v1",
        "execution_environment": "perplexity_computer_sandbox",
        "source_repository": target["repo"], "source_commit": target["commit_checked_out"],
        "ledger_sha256": hashlib.sha256(ledger_bytes).hexdigest(),
        "baseline_commit_basis": "verified remote static receipt and matching SHA-256",
        "state": "bounded_task_completed", "wave": len(waves), "coverage": coverage,
        "areas": areas, "uncovered_areas": ledger.get("uncovered_areas") or [],
        "source_supported_candidates": candidates,
        "unresolved_hypotheses": unresolved,
        "rejected_candidates": findings.get("rejected") or [],
        "validation": {"engine": "perplexity_computer_local_probes" if local_probes else "none",
            "state": "partial" if local_probes else "not_performed",
            "candidate_probes": local_probes,
            "runtime_target": "not_tested"}}
    review["perplexity_audit"] = audit
    review.setdefault("coverage", {})["perplexity_source_audit"] = coverage
    review.setdefault("risk_summary", {})["source_supported_candidates"] = len(candidates)
    scanner_count = (report.get("security_scanners") or {}).get("count", 0)
    engine_errors = ((review.get("threat_model") or {}).get("engine") or {}).get("error_count", 0)
    gap_count = len(audit["uncovered_areas"]) + sum(len(area["gaps"]) for area in areas)
    review["executive_summary"] = (f"Perplexity Computer sampled {len(sampled_ids)} selected source areas at "
        f"{target['commit_checked_out'][:12]}. {len(candidates)} source candidates require validation; "
        f"{scanner_count} imported scanner signals require triage. {engine_errors} Semgrep errors "
        f"and {gap_count} open coverage gaps remain. Runtime validation: {str(runtime).replace('_', ' ')}.")
    actions = [f"Validate {case['id']}: {case['next_validation']}"
        for case in sorted(candidates, key=candidate_rank)]
    if scanner_count:
        actions.append(f"Triage {scanner_count} scanner signals against installed versions and reachable paths.")
    actions.append("Continue source review beyond the selected Computer areas; verify open routes and guards.")
    review["next_actions"] = actions
    review.setdefault("limitations", []).append(
        "Computer area labels and path mentions do not establish complete repository, file, or line coverage.")
    report["mode"] = "agent"
    report["decision"] = "review_required" if candidates or scanner_count else report.get("decision", "incomplete")
    report["combination_provenance"] = {"static_baseline_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
        "computer_ledger_sha256": audit["ledger_sha256"], "source_commit": target["commit_checked_out"]}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--static-state", required=True, type=Path)
    parser.add_argument("--computer-ledger", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output already exists")
    baseline_bytes = args.baseline.read_bytes()
    ledger_bytes = args.computer_ledger.read_bytes()
    result = combine(json.loads(baseline_bytes), baseline_bytes,
        json.loads(args.static_state.read_text()), json.loads(ledger_bytes), ledger_bytes)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(json.dumps({"output": str(args.output), "candidates": len(
        result["security_review"]["perplexity_audit"]["source_supported_candidates"]),
        "scanner_signals": (result.get("security_scanners") or {}).get("count")}))


if __name__ == "__main__":
    main()
