#!/usr/bin/env python3
"""Attach a pinned Agent source campaign to an existing schema-8 review."""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

import audit_campaign
import cloud_report
import report_query


def attach(report: dict, campaign: dict) -> dict:
    if report.get("schema_version") != 8 or not isinstance(report.get("security_review"), dict):
        raise ValueError("Expected a Cyberplexity schema-8 report")
    if campaign.get("schema_version") != "perplexity-cloud-audit-v1":
        raise ValueError("Expected a Perplexity Agent source ledger")
    review = report["security_review"]
    primary = review.get("perplexity_audit") or {}
    if (primary.get("source_repository"), primary.get("source_commit")) != (
            campaign.get("repo"), campaign.get("commit")):
        raise ValueError("Source repository or pinned commit differs")
    if not isinstance(campaign.get("areas"), list) or not isinstance(campaign.get("areas_catalog"), list):
        raise ValueError("Invalid source area ledger")
    result = deepcopy(report)
    supplemental = deepcopy(campaign)
    supplemental["execution_environment"] = "perplexity_agent_sandbox"
    addenda = result["security_review"].setdefault("audit_addenda", [])
    run_key = cloud_report._source_run_key(supplemental)
    addenda[:] = [row for row in addenda if not (isinstance(row, dict)
        and row.get("schema_version") == supplemental["schema_version"]
        and row.get("repo") == supplemental["repo"]
        and row.get("commit") == supplemental["commit"]
        and cloud_report._source_run_key(row) == run_key)]
    addenda.append(supplemental)
    summary = report_query.summary(result, "cyberplexity-report", "", 8)
    counts = summary["counts"]
    dismissed = sum((row.get("triage") or {}).get("disposition") == "dismissed_after_source_review"
        for row in result["security_review"].get("findings") or []
        if row.get("category") != "perplexity_source_audit")
    raw = counts["scanner_signals"]
    result["security_review"]["executive_summary"] = (
        f"{counts['runtime_confirmed']} runtime-confirmed findings; "
        f"{counts['source_candidates']} source candidates across separately scoped source runs; "
        f"{raw} raw scanner signals ({dismissed} source-dismissed, {raw-dismissed} pending triage). "
        "See each run's coverage before treating an area as reviewed.")
    result["security_review"].setdefault("risk_summary", {})["source_supported_candidates"] = counts["source_candidates"]
    result["security_review"]["risk_summary"]["scanner_triage"] = {
        "raw": raw, "dismissed_after_source_review": dismissed,
        "pending_triage": raw - dismissed}
    if counts["source_candidates"] or counts["scanner_signals"]:
        result["decision"] = "review_required"
    return result


def attach_static_execution(report: dict, static_report: dict, static_state: dict,
                            static_bytes: bytes, corrected_report: dict | None = None,
                            corrected_bytes: bytes | None = None) -> dict:
    """Record a pinned scanner run and optionally add its unique, path-checked signals."""
    if report.get("schema_version") != 8 or not isinstance(report.get("security_review"), dict):
        raise ValueError("Expected a Cyberplexity schema-8 report")
    if static_report.get("schema_version") != 8:
        raise ValueError("Expected a schema-8 static baseline")
    scanner = (static_report.get("security_review") or {}).get("scanner_execution")
    if not isinstance(scanner, dict) or not isinstance(scanner.get("scanner_scopes"), list):
        raise ValueError("Static baseline has no scanner execution receipts")
    receipt = static_state.get("receipt") or {}
    primary = report["security_review"].get("perplexity_audit") or {}
    identity = (primary.get("source_repository"), primary.get("source_commit"))
    if (not isinstance(identity[0], str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", identity[0])
            or not isinstance(identity[1], str) or not re.fullmatch(r"[0-9a-f]{40}", identity[1])
            or not isinstance(static_state.get("response_id"), str)):
        raise ValueError("Missing pinned source or response identity")
    if static_state.get("status") != "verified" or (receipt.get("repo"), receipt.get("commit")) != identity:
        raise ValueError("Static execution is unverified or belongs to another pinned source")
    digest = hashlib.sha256(static_bytes).hexdigest()
    if (static_state.get("files") or {}).get("baseline.json", {}).get("sha256") != digest:
        raise ValueError("Static baseline bytes do not match verified download")
    if (static_report.get("mode"), static_report.get("decision")) != (
            receipt.get("report_mode"), receipt.get("report_decision")):
        raise ValueError("Static baseline decision differs from runner receipt")
    corrected_digest = None
    if corrected_report is not None:
        if corrected_bytes is None:
            raise ValueError("Corrected report bytes are required")
        repair = ((corrected_report.get("security_review") or {}).get("scanner_execution") or {}).get("path_repair") or {}
        if (corrected_report.get("schema_version") != 8 or
                repair.get("source_baseline_sha256") != digest or
                (repair.get("repository"), repair.get("commit")) != identity or
                not isinstance(repair.get("unique_paths_verified"), int)):
            raise ValueError("Corrected scanner paths lack verified pinned provenance")
        corrected_digest = hashlib.sha256(corrected_bytes).hexdigest()
    result = deepcopy(report)
    execution = {"response_id": static_state.get("response_id"),
        "source_repository": identity[0], "source_commit": identity[1],
        "baseline_sha256": digest, "receipt_source": receipt.get("receipt_source"),
        "generated_at": static_report.get("generated_at"),
        "scanner_execution": deepcopy(scanner)}
    history = result["security_review"].setdefault("scanner_execution_addenda", [])
    prior = next((row for row in history if row.get("response_id") == execution["response_id"]), None)
    if prior and corrected_report is not None:
        if prior.get("corrected_baseline_sha256") != corrected_digest:
            raise ValueError("Scanner run was already attached with different corrected bytes")
        return result
    history[:] = [row for row in history if row.get("response_id") != execution["response_id"]]
    if corrected_report is not None:
        key = lambda row: (row.get("tool"), row.get("file"), row.get("line"), row.get("rule"))
        old_scanner = result.setdefault("security_scanners", {}).setdefault("findings", [])
        seen = {key(row) for row in old_scanner}
        imported = []
        for row in (corrected_report.get("security_scanners") or {}).get("findings", []):
            if row.get("tool") == "codeql" and key(row) not in seen:
                seen.add(key(row))
                imported.append(deepcopy(row))
        selected = {key(row) for row in imported}
        review_rows = []
        for row in (corrected_report.get("security_review") or {}).get("findings", []):
            evidence = next((item for item in row.get("evidence", [])
                if item.get("tool") == "codeql"), None)
            if evidence is None:
                continue
            location = evidence.get("location") or {}
            evidence_key = ("codeql", location.get("file"), location.get("line"), evidence.get("rule"))
            if evidence_key in selected:
                review_rows.append(deepcopy(row))
        if len(review_rows) != len(imported):
            raise ValueError("Unique CodeQL signals lack matching review records")
        old_ids = {row.get("id") for row in result["security_review"].get("findings", [])}
        if any(row.get("id") in old_ids for row in review_rows):
            raise ValueError("New scanner signal ID collides with an existing record")
        old_scanner.extend(imported)
        result["security_scanners"]["count"] = len(old_scanner)
        result["security_review"].setdefault("findings", []).extend(review_rows)
        raw_count = sum(row.get("tool") == "codeql" for row in
            (corrected_report.get("security_scanners") or {}).get("findings", []))
        report_entry = {"tool": "codeql", "file": "verified remote baseline " + execution["response_id"],
            "reported": raw_count, "imported_unique": len(imported),
            "overlapping_existing": raw_count - len(imported)}
        result["security_scanners"].setdefault("reports", []).append(report_entry)
        result["security_review"].setdefault("scope", {}).setdefault("imported_reports", []).append(report_entry)
        risk = result["security_review"].setdefault("risk_summary", {})
        severities = risk.setdefault("unverified_by_reported_severity", {})
        for row in review_rows:
            level = row.get("reported_severity") or "unknown"
            severities[level] = severities.get(level, 0) + 1
        triage = risk.setdefault("scanner_triage", {})
        triage["raw"] = sum(row.get("category") != "perplexity_source_audit"
            for row in result["security_review"]["findings"])
        triage["pending_triage"] = sum((row.get("triage") or {}).get("disposition") != "dismissed_after_source_review"
            for row in result["security_review"]["findings"]
            if row.get("category") != "perplexity_source_audit")
        execution["corrected_baseline_sha256"] = corrected_digest
        execution["path_repair"] = deepcopy(repair)
        execution["raw_codeql_signals"] = raw_count
        execution["imported_unique_signals"] = len(imported)
        execution["overlapping_existing_signals"] = raw_count - len(imported)
        counts = report_query.summary(result, "cyberplexity-report", "", 8)["counts"]
        result["security_review"]["executive_summary"] = (
            f"{counts['runtime_confirmed']} runtime-confirmed findings; "
            f"{counts['source_candidates']} source candidates; "
            f"{counts['scanner_signals']} unique raw scanner signals, including "
            f"{len(imported)} from a later pinned CodeQL run. "
            "Scanner signals remain unverified until source triage and runtime testing.")
    history.append(execution)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--campaign", type=Path)
    choice.add_argument("--static-report", type=Path)
    parser.add_argument("--static-state", type=Path)
    parser.add_argument("--corrected-static-report", type=Path,
        help="Pinned-tree path-corrected baseline; imports only CodeQL signals absent from the review")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inputs = [args.report, args.campaign, args.static_report, args.static_state,
        args.corrected_static_report]
    if args.output.resolve() in [item.resolve() for item in inputs if item is not None]:
        parser.error("Output must be distinct from both inputs")
    report = json.loads(args.report.read_text(encoding="utf-8"))
    if args.campaign:
        result = attach(report, json.loads(args.campaign.read_text(encoding="utf-8")))
    else:
        if args.static_state is None:
            parser.error("--static-state is required with --static-report")
        payload = args.static_report.read_bytes()
        corrected_bytes = args.corrected_static_report.read_bytes() if args.corrected_static_report else None
        result = attach_static_execution(report, json.loads(payload),
            json.loads(args.static_state.read_text(encoding="utf-8")), payload,
            json.loads(corrected_bytes) if corrected_bytes else None, corrected_bytes)
    audit_campaign.atomic_json(args.output, result, indent=None)
    print(json.dumps({"output": str(args.output),
        "source_candidates": report_query.summary(result, "cyberplexity-report", "", 8)["counts"]["source_candidates"],
        "source_addenda": len(result["security_review"].get("audit_addenda") or []),
        "scanner_execution_addenda": len(result["security_review"].get("scanner_execution_addenda") or [])}))


if __name__ == "__main__":
    main()
