#!/usr/bin/env python3
"""Add separately executed scanner reports to a Cyberplexity review snapshot."""
from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


def _key(row):
    return (row.get("tool"), row.get("rule"), row.get("file"), row.get("line"))


def _unique(rows, key):
    seen = set()
    result = []
    for row in rows:
        value = key(row)
        if value not in seen:
            seen.add(value)
            result.append(row)
    return result


def source_candidate_count(review):
    origin = review.get("perplexity_audit") or {}
    candidate_ids = {row.get("id") for row in origin.get("source_supported_candidates") or []
        if isinstance(row, dict) and row.get("id") is not None}
    for addendum in review.get("audit_addenda") or []:
        if isinstance(addendum, dict):
            candidate_ids.update(row.get("id") for row in
                addendum.get("source_supported_candidates") or []
                if isinstance(row, dict) and row.get("id") is not None)
    return len(candidate_ids)


def apply_scanner_triage(findings, imported_ids, manifest):
    seen = set()
    for row in manifest.get("scanner_triage") or []:
        finding_id = row.get("finding_id")
        if finding_id in seen or finding_id not in imported_ids:
            raise ValueError("Scanner triage must name one newly imported finding")
        seen.add(finding_id)
        if row.get("disposition") != "dismissed_after_source_review":
            raise ValueError("Unsupported scanner triage disposition")
        reason = row.get("reason")
        evidence = row.get("evidence")
        if not isinstance(reason, str) or len(reason.strip()) < 20 or not isinstance(evidence, list) \
                or not evidence or any(not isinstance(item, dict) or not item.get("file")
                    or not isinstance(item.get("line"), int) for item in evidence):
            raise ValueError("Scanner triage requires a reason and source locations")
        finding = next(item for item in findings if item.get("id") == finding_id)
        finding["triage"] = {"disposition": row["disposition"], "reason": reason.strip(),
            "source_commit": manifest["source_commit"], "evidence": copy.deepcopy(evidence)}


def reconcile_codeql_scopes(output, manifest):
    entries = [row for row in manifest.get("reports") or [] if row.get("tool") == "codeql"]
    if not entries:
        return output
    review = output["security_review"]
    origin = review.get("perplexity_audit") or {}
    if (origin.get("source_repository"), origin.get("source_commit")) != (
            manifest.get("source_repository"), manifest.get("source_commit")):
        raise ValueError("CodeQL scope reconciliation source commit mismatch")
    imports = {(row.get("tool"), row.get("file")): row for row in
        (review.get("scanner_imports") or {}).get("reports") or []}
    if any(imports.get((row["tool"], row["file"])) != row for row in entries):
        raise ValueError("CodeQL scope reconciliation lacks matching imported receipts")
    scopes = (review.get("scanner_execution") or {}).get("scanner_scopes") or []
    if not all(any(row.get("tool") == "codeql" and row.get("language") == entry.get("language")
            and row.get("state") == "completed" and row.get("source_sha256") == entry.get("sha256")
            for row in scopes) for entry in entries):
        raise ValueError("CodeQL scope reconciliation lacks a completed matching scope")
    scanned = {entry.get("language") for entry in entries}
    for row in scopes:
        if row.get("tool") == "codeql" and row.get("language") not in scanned \
                and row.get("state") == "missing_tool":
            row["previous_state"] = row["state"]
            row["previous_reason"] = row.get("reason")
            row["state"] = "not_executed"
            row["reason"] = "Not included in the later CodeQL run; earlier baseline lacked the bundle"
    return output


def resolve_gaps(output, manifest):
    indices = manifest.get("resolves_gap_indices") or []
    if not indices:
        return output
    review = output["security_review"]
    origin = review.get("perplexity_audit") or {}
    if (origin.get("source_repository"), origin.get("source_commit")) != (
            manifest.get("source_repository"), manifest.get("source_commit")):
        raise ValueError("Coverage resolution source does not match the audited commit")
    known_locks = {row.get("manifest") for row in
        (output.get("inventory") or {}).get("manifests") or []
        if str(row.get("manifest", "")).endswith("Cargo.lock")}
    scanned_locks = {row["lockfile"] for row in manifest["reports"]}
    if not known_locks or known_locks != scanned_locks:
        raise ValueError("Cannot resolve Cargo.lock coverage gap without all inventoried lockfiles")
    recorded = review.get("scanner_imports") or {}
    existing = {(row.get("tool"), row.get("file")): row for row in recorded.get("reports") or []}
    if any(existing.get((row.get("tool"), row.get("file"))) != row
            for row in manifest["reports"]):
        raise ValueError("Coverage resolution lacks matching imported scanner receipts")
    gaps = origin.get("uncovered_areas") or []
    if any(not isinstance(index, int) or isinstance(index, bool) or index < 0 or
            index >= len(gaps) for index in indices) or len(set(indices)) != len(indices):
        raise ValueError("Invalid resolved coverage gap index")
    if any(not any(token in str(gaps[index]).lower() for token in
            ("cargo.lock", "cargo audit", "rustsec")) for index in indices):
        raise ValueError("Receipt cannot resolve an unrelated coverage gap")
    origin.setdefault("resolved_coverage_gaps", []).extend({
        "original_index": index, "gap": gaps[index],
        "resolution": "Every inventoried Cargo.lock has a pinned, valid RustSec report",
        "scanner_reports": [row["file"] for row in manifest["reports"]]}
        for index in indices)
    origin["uncovered_areas"] = [gap for index, gap in enumerate(gaps)
        if index not in set(indices)]
    return output


def merge(base, delta, manifest, reports_root: Path):
    if base.get("schema_version") != 8 or delta.get("schema_version") != 8:
        raise ValueError("Both inputs must be Cyberplexity schema 8 reviews")
    review = base.get("security_review") or {}
    origin = review.get("perplexity_audit") or {}
    if (origin.get("source_repository"), origin.get("source_commit")) != (
            manifest.get("source_repository"), manifest.get("source_commit")):
        raise ValueError("Scanner report source does not match the audited repository and commit")
    entries = manifest.get("reports")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Scanner receipt manifest has no reports")
    receipt_file = manifest.get("receipt_file")
    if receipt_file:
        if Path(receipt_file).name != receipt_file or not receipt_file.endswith(".json"):
            raise ValueError("Scanner receipt filename must be a simple JSON name")
        raw_receipt = (reports_root / receipt_file).read_bytes()
        if hashlib.sha256(raw_receipt).hexdigest() != manifest.get("receipt_sha256"):
            raise ValueError("Scanner receipt SHA-256 mismatch")
        receipt = json.loads(raw_receipt)
        if receipt.get("commit") != manifest.get("source_commit"):
            raise ValueError("Scanner receipt source commit mismatch")
        for entry in entries:
            if entry.get("tool") == "codeql" and (
                    receipt.get("sarif_sha256") != entry.get("sha256")
                    or receipt.get("results") != entry.get("result_count")
                    or not any(row.get("exit") == 0 and "database analyze" in row.get("cmd", "")
                        for row in receipt.get("commands") or [])):
                raise ValueError("CodeQL manifest disagrees with execution receipt")
    delta_scanners = delta.get("security_scanners") or {}
    delta_reports = delta_scanners.get("reports") or []
    names = {Path(row.get("file", "")).name for row in delta_reports}
    if names != {row.get("file") for row in entries} or len(names) != len(entries):
        raise ValueError("Imported scanner reports differ from receipt manifest")
    if delta_scanners.get("count") != len(delta_scanners.get("findings") or []):
        raise ValueError("Scanner finding count disagrees with import")
    for entry in entries:
        filename = entry.get("file", "")
        tool = entry.get("tool")
        suffix = ".sarif" if tool == "codeql" else ".json"
        if Path(filename).name != filename or not filename.endswith(suffix):
            raise ValueError("Scanner report filename has an invalid name or extension")
        raw = (reports_root / filename).read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry.get("sha256"):
            raise ValueError("Scanner report SHA-256 mismatch: " + filename)
        data = json.loads(raw)
        if tool == "cargo audit":
            count = len((data.get("vulnerabilities") or {}).get("list") or [])
            expected = entry.get("vulnerability_count")
        elif tool == "codeql":
            runs = data.get("runs")
            if not isinstance(runs, list) or any(not isinstance(run.get("results"), list) for run in runs):
                raise ValueError("CodeQL SARIF has no valid runs/results array")
            count = sum(len(run["results"]) for run in runs)
            expected = entry.get("result_count")
        else:
            raise ValueError("Unsupported scanner tool: " + str(tool))
        if count != expected:
            raise ValueError("Scanner raw result count mismatch: " + filename)
        if entry.get("exit_code") not in ((0, 1) if tool == "cargo audit" else (0,)):
            raise ValueError("Unsupported or incomplete scanner receipt: " + filename)
        imported = next(row for row in delta_reports if Path(row["file"]).name == filename)
        if imported.get("reported") != expected:
            raise ValueError("Cyberplexity parser count disagrees with raw report: " + filename)

    output = copy.deepcopy(base)
    origin = output["security_review"].get("perplexity_audit") or {}
    scanners = output.setdefault("security_scanners", {})
    current = scanners.get("findings") or []
    additions = copy.deepcopy(delta_scanners["findings"])
    report_names = {row["file"] for row in entries}
    for finding in additions:
        if Path(finding.get("report_file", "")).name not in report_names:
            raise ValueError("Scanner finding cites a report outside the receipt manifest")
        finding["report_file"] = Path(finding["report_file"]).name
    scanners["findings"] = _unique(current + additions, _key)
    scanners["count"] = len(scanners["findings"])
    portable_reports = [{**row, "file": Path(row["file"]).name} for row in delta_reports]
    scanners["reports"] = _unique((scanners.get("reports") or []) + portable_reports,
        lambda row: (row.get("tool"), row.get("file")))

    target = output["security_review"]
    source_findings = delta.get("security_review", {}).get("findings") or []
    if any(row.get("category") == "perplexity_source_audit" for row in source_findings):
        raise ValueError("Scanner delta cannot add source-supported candidates")
    source_findings = copy.deepcopy(source_findings)
    for finding in source_findings:
        if finding.get("status") != "unverified":
            raise ValueError("Imported scanner findings must remain unverified")
        for evidence in finding.get("evidence") or []:
            if evidence.get("report_file"):
                evidence["report_file"] = Path(evidence["report_file"]).name
    previous_ids = {row.get("id") for row in target.get("findings") or []}
    target["findings"] = _unique((target.get("findings") or []) + source_findings,
        lambda row: row.get("id"))
    apply_scanner_triage(target["findings"], {row.get("id") for row in source_findings
        if row.get("id") not in previous_ids}, manifest)
    dismissed = sum((row.get("triage") or {}).get("disposition") == "dismissed_after_source_review"
        for row in target["findings"] if row.get("category") != "perplexity_source_audit")
    counts = {}
    for finding in target["findings"]:
        if finding.get("category") == "perplexity_source_audit" or finding.get("status") != "unverified":
            continue
        severity = finding.get("severity") or "unknown"
        counts[severity] = counts.get(severity, 0) + 1
    target.setdefault("risk_summary", {})["unverified_by_reported_severity"] = counts
    target["risk_summary"]["scanner_triage"] = {"raw": scanners["count"],
        "dismissed_after_source_review": dismissed,
        "pending_triage": scanners["count"] - dismissed}
    target.setdefault("scope", {})["imported_reports"] = scanners["reports"]
    target.setdefault("coverage", {})["scanner"] = {
        "reports": len(scanners["reports"]), "findings": scanners["count"],
        "per_tool": scanners["reports"]}
    execution = target.setdefault("scanner_execution", {})
    scopes = execution.setdefault("scanner_scopes", [])
    for entry in entries:
        if entry["tool"] == "codeql":
            matches = [row for row in scopes if row.get("tool") == "codeql"
                and row.get("language") == entry.get("language")
                and row.get("state") in ("missing_tool", "not_executed")]
            if len(matches) != 1:
                raise ValueError("CodeQL receipt must replace exactly one matching unexecuted scope")
            scopes.remove(matches[0])
        scopes.append({"tool": entry["tool"], "lockfile": entry.get("lockfile"),
            "language": entry.get("language"), "scope": entry.get("scope"),
            "state": "nonzero_exit" if entry["exit_code"] else "completed",
            "exit_code": entry["exit_code"], "json_valid": True,
            "source_sha256": entry["sha256"], "report_file": entry["file"],
            "reason": "Imported from pinned Perplexity Sandbox receipt; signals unverified"})
    execution["attempted_scopes"] = sum(row.get("exit_code") is not None for row in scopes)
    execution["completed_scopes"] = sum(row.get("json_valid") is True for row in scopes)
    execution["state"] = "partial" if any(row.get("state") not in
        ("completed", "nonzero_exit", "recovered_on_retry") or row.get("json_valid") is not True
        for row in scopes) else "completed"
    imports = target.setdefault("scanner_imports", {"source_repository": manifest["source_repository"],
        "source_commit": manifest["source_commit"], "reports": []})
    if (imports.get("source_repository"), imports.get("source_commit")) != (
            manifest["source_repository"], manifest["source_commit"]):
        raise ValueError("Previous scanner imports belong to another source commit")
    imports["reports"] = _unique(imports["reports"] + copy.deepcopy(entries),
        lambda row: (row.get("tool"), row.get("file")))
    for change in manifest.get("revise_coverage_gaps") or []:
        gaps = origin.get("uncovered_areas") or []
        old = change.get("old")
        new = change.get("new")
        if not isinstance(old, str) or not isinstance(new, str) or old not in gaps or not new:
            raise ValueError("Coverage gap revision does not match the audited gap")
        if not any(entry["tool"] == "codeql" for entry in entries) or "CodeQL" not in old or "CodeQL" not in new:
            raise ValueError("Coverage gap revision lacks a matching CodeQL receipt")
        gaps[gaps.index(old)] = new
        origin.setdefault("revised_coverage_gaps", []).append({"previous": old, "current": new,
            "scanner_reports": [entry["file"] for entry in entries]})
    reconcile_codeql_scopes(output, manifest)
    resolve_gaps(output, manifest)
    candidates = source_candidate_count(target)
    confirmed = sum(row.get("status") == "confirmed" for row in
        (target.get("breachloom_validation") or {}).get("findings") or [])
    target["executive_summary"] = (f"{confirmed} runtime-confirmed findings; {candidates} source candidates; "
        f"{scanners['count']} raw scanner signals ({dismissed} source-dismissed, "
        f"{scanners['count'] - dismissed} pending triage) across {len(scanners['reports'])} imported reports. "
        "Check source gaps and advisory reachability before assigning severity.")
    now = datetime.now(timezone.utc).isoformat()
    output["generated_at"] = now
    target.setdefault("snapshot", {})["generated_at"] = now
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--delta", type=Path)
    parser.add_argument("--enriched", type=Path)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--reports-root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    if args.enriched:
        if args.base or args.delta or args.reports_root:
            parser.error("--enriched cannot be combined with --base, --delta or --reports-root")
        result = reconcile_codeql_scopes(resolve_gaps(json.loads(args.enriched.read_text()), manifest), manifest)
    else:
        if not (args.base and args.delta and args.reports_root):
            parser.error("--base, --delta and --reports-root are required for scanner import")
        result = merge(json.loads(args.base.read_text()), json.loads(args.delta.read_text()),
            manifest, args.reports_root)
    if args.output.exists():
        raise ValueError("Output already exists")
    args.output.write_text(json.dumps(result, separators=(",", ":")))
    print(json.dumps({"output": str(args.output),
        "scanner_signals": result["security_scanners"]["count"],
        "source_candidates": source_candidate_count(result["security_review"]),
        "runtime_confirmed": sum(f.get("status") == "confirmed" for f in
            (result["security_review"].get("breachloom_validation") or {}).get("findings") or [])}))


if __name__ == "__main__":
    main()
