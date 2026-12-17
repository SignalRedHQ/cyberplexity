#!/usr/bin/env python3
"""Attach a Perplexity Sandbox campaign to a Cyberplexity static baseline."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re

import deep_audit
import report_query


def _carry_scanner_imports(report: dict, prior: dict, campaign: dict) -> dict:
    """Restore scanner imports that were attached after the static baseline."""
    old = prior.get("security_review") or {}
    imports = old.get("scanner_imports") or {}
    receipts = imports.get("reports") or []
    if not receipts:
        return report
    if (prior.get("schema_version") != 8 or
            imports.get("source_repository") != campaign.get("repo") or
            imports.get("source_commit") != campaign.get("commit") or
            (old.get("perplexity_audit") or {}).get("source_commit") != campaign.get("commit")):
        raise ValueError("Previous scanner imports belong to another source snapshot")
    if not isinstance(receipts, list) or any(not isinstance(row, dict) or
            not isinstance(row.get("file"), str) or not isinstance(row.get("sha256"), str)
            for row in receipts):
        raise ValueError("Previous scanner receipts are malformed")
    receipt_files = {row["file"] for row in receipts}
    if len(receipt_files) != len(receipts):
        raise ValueError("Previous scanner receipts contain duplicate filenames")
    before = prior.get("security_scanners") or {}
    current = report.setdefault("security_scanners", {"reports": [], "findings": [], "count": 0})
    current_base_reports = {(row.get("tool"), row.get("file")): row for row in
        current.get("reports") or [] if isinstance(row, dict)}
    previous_base_reports = {(row.get("tool"), row.get("file")): row for row in
        before.get("reports") or [] if isinstance(row, dict)}
    if any(previous_base_reports.get(key) != row for key, row in current_base_reports.items()):
        raise ValueError("Previous scanner imports were attached to a different static baseline")
    scanner_key = lambda row: (row.get("tool"), row.get("rule"), row.get("file"), row.get("line"))
    previous_keys = {scanner_key(row) for row in before.get("findings") or [] if isinstance(row, dict)}
    if any(scanner_key(row) not in previous_keys for row in
            current.get("findings") or [] if isinstance(row, dict)):
        raise ValueError("Previous scanner imports were attached to a different static baseline")
    previous_reports = {row.get("file"): row for row in before.get("reports") or []
        if isinstance(row, dict)}
    if any(filename not in previous_reports for filename in receipt_files):
        raise ValueError("Previous scanner receipt has no imported report")
    by_report = {row.get("file") for row in current.get("reports") or [] if isinstance(row, dict)}
    for filename in receipt_files:
        if filename in by_report:
            raise ValueError("Imported scanner report collides with baseline report")
        current.setdefault("reports", []).append(deepcopy(previous_reports[filename]))
    keys = {(row.get("tool"), row.get("rule"), row.get("file"), row.get("line"))
        for row in current.get("findings") or []}
    for row in before.get("findings") or []:
        if not isinstance(row, dict) or row.get("report_file") not in receipt_files:
            continue
        key = (row.get("tool"), row.get("rule"), row.get("file"), row.get("line"))
        if key not in keys:
            current.setdefault("findings", []).append(deepcopy(row))
            keys.add(key)
    current["count"] = len(current.get("findings") or [])
    review = report["security_review"]
    previous_ids = {row.get("id"): row for row in old.get("findings") or []
        if isinstance(row, dict) and row.get("category") != "perplexity_source_audit"
        and any(e.get("report_file") in receipt_files for e in row.get("evidence") or []
            if isinstance(e, dict))}
    present = {row.get("id") for row in review.get("findings") or [] if isinstance(row, dict)}
    for identifier, row in previous_ids.items():
        if identifier not in present:
            review.setdefault("findings", []).append(deepcopy(row))
            present.add(identifier)
    review["scanner_imports"] = deepcopy(imports)
    if old.get("scanner_execution"):
        scopes = old["scanner_execution"].get("scanner_scopes") or []
        if any(not any(scope.get("report_file") == row["file"] and
                scope.get("source_sha256") == row["sha256"] for scope in scopes
                if isinstance(scope, dict)) for row in receipts):
            raise ValueError("Previous scanner execution lacks matching receipts")
        review["scanner_execution"] = deepcopy(old["scanner_execution"])
    review.setdefault("scope", {})["imported_reports"] = deepcopy(current["reports"])
    review.setdefault("coverage", {})["scanner"] = {"reports": len(current["reports"]),
        "findings": current["count"], "per_tool": deepcopy(current["reports"])}
    counts = {}
    for row in review.get("findings") or []:
        if row.get("category") != "perplexity_source_audit" and row.get("status") == "unverified":
            severity = row.get("severity") or "unknown"
            counts[severity] = counts.get(severity, 0) + 1
    review.setdefault("risk_summary", {})["unverified_by_reported_severity"] = counts
    dismissed = sum((row.get("triage") or {}).get("disposition") == "dismissed_after_source_review"
        for row in review.get("findings") or [] if row.get("category") != "perplexity_source_audit")
    pending = current["count"] - dismissed
    review["risk_summary"]["scanner_triage"] = {"raw": current["count"],
        "dismissed_after_source_review": dismissed, "pending_triage": pending}
    for key in ("breachloom_validation", "manual_runtime_review"):
        if key in old and key not in review:
            review[key] = deepcopy(old[key])
    if old.get("coverage", {}).get("runtime", {}).get("state") not in (None, "not_performed"):
        review.setdefault("coverage", {})["runtime"] = deepcopy(old["coverage"]["runtime"])
    audit = review["perplexity_audit"]
    audit["coverage"]["runtime_validation"] = review.get("coverage", {}).get("runtime", {}).get("state", "not_performed")
    source_count = len(audit.get("source_supported_candidates") or [])
    confirmed = sum(row.get("status") == "confirmed" for row in
        (review.get("breachloom_validation") or {}).get("findings") or [])
    review["executive_summary"] = (f"{confirmed} runtime-confirmed findings; {source_count} source candidates; "
        f"{current['count']} raw scanner signals ({dismissed} source-dismissed, {pending} pending triage) "
        f"across {len(current['reports'])} reports. "
        "Continue source waves and verify scanner reachability before assigning impact.")
    actions = review.setdefault("next_actions", [])
    actions[:] = [item for item in actions if not
        (isinstance(item, str) and item.startswith("Triage ") and "scanner signals" in item)]
    if pending:
        actions.insert(1 if actions else 0,
            f"Triage {pending} pending scanner signals against reachable source paths and affected versions.")
    if current["count"] or source_count or confirmed:
        report["decision"] = "review_required"
    return report


def _source_run_key(row: dict):
    """Identify a source run across its primary and supplemental representations."""
    if row.get("ledger_sha256"):
        return ("ledger", row["ledger_sha256"])
    events = row.get("api_events") or []
    inventory = next((event.get("response_id") for event in events
        if isinstance(event, dict) and event.get("stage") == "inventory"), None)
    if inventory:
        return ("inventory", inventory)
    if row.get("started_at"):
        return ("campaign", row["started_at"])
    return (row.get("schema_version"), row.get("execution_environment"),
        row.get("source_digest"))


def carry_post_scan_evidence(report: dict, prior: dict, campaign: dict) -> dict:
    """Restore pinned later scanner and source evidence after a campaign rebuild."""
    old = prior.get("security_review") or {}
    previous_audit = old.get("perplexity_audit") or {}
    current_audit = (report.get("security_review") or {}).get("perplexity_audit") or {}
    identity = (campaign.get("repo"), campaign.get("commit"))
    if (prior.get("schema_version") != 8 or
            (previous_audit.get("source_repository"), previous_audit.get("source_commit")) != identity or
            (current_audit.get("source_repository"), current_audit.get("source_commit")) != identity):
        raise ValueError("Previous review belongs to another source snapshot")
    report = _carry_scanner_imports(report, prior, campaign)
    review = report["security_review"]
    before = prior.get("security_scanners") or {}
    current = report.setdefault("security_scanners", {"reports": [], "findings": [], "count": 0})
    report_key = lambda row: (row.get("tool"), row.get("file"))
    signal_key = lambda row: (row.get("tool"), row.get("rule"), row.get("file"), row.get("line"))
    old_reports = {report_key(row): row for row in before.get("reports") or [] if isinstance(row, dict)}
    current_reports = {report_key(row): row for row in current.get("reports") or [] if isinstance(row, dict)}
    if len(old_reports) != len(before.get("reports") or []) or any(
            old_reports.get(key) != row for key, row in current_reports.items()):
        raise ValueError("Previous scanner reports differ from the pinned static baseline")
    old_signals = {signal_key(row): row for row in before.get("findings") or [] if isinstance(row, dict)}
    current_signals = {signal_key(row): row for row in current.get("findings") or [] if isinstance(row, dict)}
    if len(old_signals) != len(before.get("findings") or []) or any(
            old_signals.get(key) != row for key, row in current_signals.items()):
        raise ValueError("Previous scanner findings differ from the pinned static baseline")

    addenda = old.get("scanner_execution_addenda") or []
    if not isinstance(addenda, list):
        raise ValueError("Malformed scanner execution addenda")
    seen_responses = set()
    expected_new = 0
    for entry in addenda:
        if (not isinstance(entry, dict) or
                (entry.get("source_repository"), entry.get("source_commit")) != identity or
                not isinstance(entry.get("response_id"), str) or
                not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("baseline_sha256") or "")) or
                entry["response_id"] in seen_responses):
            raise ValueError("Scanner execution addendum lacks pinned provenance")
        seen_responses.add(entry["response_id"])
        count = entry.get("imported_unique_signals") or 0
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("Invalid scanner addendum import count")
        expected_new += count
        if count:
            name = "verified remote baseline " + entry["response_id"]
            key = ("codeql", name)
            row = old_reports.get(key)
            if (not row or row.get("imported_unique") != count or
                    not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("corrected_baseline_sha256") or ""))):
                raise ValueError("Scanner addendum is missing its imported report receipt")
            if key not in current_reports:
                current.setdefault("reports", []).append(deepcopy(row))
                current_reports[key] = row
    extra = [row for key, row in old_signals.items() if key not in current_signals]
    if len(extra) != expected_new or any(row.get("tool") != "codeql" for row in extra):
        raise ValueError("Later scanner signals do not match pinned addendum receipts")
    current.setdefault("findings", []).extend(deepcopy(extra))
    if set(current_reports) != set(old_reports):
        raise ValueError("Previous scanner reports have unaccounted additions")
    current["count"] = len(current["findings"])

    extra_keys = {signal_key(row) for row in extra}
    old_review_rows = {row.get("id"): row for row in old.get("findings") or []
        if isinstance(row, dict) and row.get("category") != "perplexity_source_audit"}
    current_rows = review.setdefault("findings", [])
    present = {row.get("id"): index for index, row in enumerate(current_rows)
        if isinstance(row, dict) and row.get("category") != "perplexity_source_audit"}
    for identifier, row in old_review_rows.items():
        if identifier in present:
            if current_rows[present[identifier]].get("evidence") != row.get("evidence"):
                raise ValueError("Prior scanner triage refers to different evidence")
            current_rows[present[identifier]] = deepcopy(row)
            continue
        matching = any((e.get("tool"), e.get("rule"),
            (e.get("location") or {}).get("file"),
            (e.get("location") or {}).get("line")) in extra_keys
            for e in row.get("evidence") or [] if isinstance(e, dict))
        if not matching:
            raise ValueError("Prior scanner review has no pinned import receipt")
        present[identifier] = len(current_rows)
        current_rows.append(deepcopy(row))

    review["scanner_execution_addenda"] = deepcopy(addenda)
    for key in ("breachloom_validation", "manual_runtime_review"):
        if key in old:
            review[key] = deepcopy(old[key])
    if old.get("coverage", {}).get("runtime", {}).get("state") not in (None, "not_performed"):
        review.setdefault("coverage", {})["runtime"] = deepcopy(old["coverage"]["runtime"])
    source_addenda = []
    current_key = _source_run_key(review["perplexity_audit"])
    for row in [previous_audit, *(old.get("audit_addenda") or [])]:
        if not isinstance(row, dict):
            raise ValueError("Malformed source audit addendum")
        if (row.get("repo") or row.get("source_repository"),
                row.get("commit") or row.get("source_commit")) != identity:
            raise ValueError("Source audit addendum belongs to another pinned snapshot")
        key = _source_run_key(row)
        if key != current_key and not any(_source_run_key(existing) == key for existing in source_addenda):
            saved = deepcopy(row)
            saved.setdefault("repo", identity[0])
            saved.setdefault("commit", identity[1])
            source_addenda.append(saved)
        elif key == current_key:
            for gap_key in ("resolved_coverage_gaps", "revised_coverage_gaps"):
                if row.get(gap_key):
                    review["perplexity_audit"][gap_key] = deepcopy(row[gap_key])
    review["audit_addenda"] = source_addenda
    review.setdefault("scope", {})["imported_reports"] = deepcopy(current["reports"])
    review.setdefault("coverage", {})["scanner"] = {"reports": len(current["reports"]),
        "findings": current["count"], "per_tool": deepcopy(current["reports"])}
    audit = review["perplexity_audit"]
    audit["coverage"]["runtime_validation"] = review.get("coverage", {}).get("runtime", {}).get("state", "not_performed")
    severities = {}
    for row in current_rows:
        if row.get("category") != "perplexity_source_audit" and row.get("status") == "unverified":
            level = row.get("severity") or "unknown"
            severities[level] = severities.get(level, 0) + 1
    triaged = sum((row.get("triage") or {}).get("disposition") == "dismissed_after_source_review"
        for row in current_rows if row.get("category") != "perplexity_source_audit")
    pending = current["count"] - triaged
    risk = review.setdefault("risk_summary", {})
    risk["unverified_by_reported_severity"] = severities
    risk["scanner_triage"] = {"raw": current["count"],
        "dismissed_after_source_review": triaged, "pending_triage": pending}
    source_count = len(report_query.records(report, "cyberplexity-report")[3])
    risk["source_supported_candidates"] = source_count
    confirmed = sum(row.get("status") == "confirmed" for row in
        (review.get("breachloom_validation") or {}).get("findings") or [])
    review["executive_summary"] = (f"{confirmed} runtime-confirmed findings; "
        f"{source_count} source candidates; {current['count']} raw scanner signals "
        f"({triaged} source-dismissed, {pending} pending triage) across "
        f"{len(current['reports'])} reports. Continue source waves and validate leads.")
    actions = review.setdefault("next_actions", [])
    actions[:] = [item for item in actions if not
        (isinstance(item, str) and item.startswith("Triage ") and "scanner signals" in item)]
    if pending:
        actions.insert(1 if actions else 0,
            f"Triage {pending} pending scanner signals against reachable source paths and affected versions.")
    if current["count"] or source_count or confirmed:
        report["decision"] = "review_required"
    return report


def merge(baseline: dict, campaign: dict, baseline_commit: str) -> dict:
    if baseline.get("schema_version") != 8 or not isinstance(baseline.get("security_review"), dict):
        raise ValueError("Expected a Cyberplexity schema 8 baseline")
    if campaign.get("schema_version") != "perplexity-cloud-audit-v1":
        raise ValueError("Expected a Perplexity cloud audit ledger")
    commit = campaign.get("commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Cloud audit has no pinned Git commit")
    if baseline_commit != commit:
        raise ValueError("Baseline commit declaration does not match the cloud audit")
    report = deepcopy(baseline)
    review = report["security_review"]
    if report.get("project") in (None, "", "repository", "project"):
        report["project"] = campaign.get("repo") or report.get("project")
    snapshot = review.get("snapshot")
    if isinstance(snapshot, dict) and snapshot.get("project") in (None, "", "repository", "project"):
        snapshot["project"] = campaign.get("repo") or snapshot.get("project")
    areas = campaign.get("areas") or []
    catalog = campaign.get("areas_catalog") or []
    if not isinstance(areas, list) or not isinstance(catalog, list):
        raise ValueError("Invalid cloud area ledger")
    touched = {row.get("prefix") for row in areas if isinstance(row, dict)
        and row.get("prefix")
        and bool(row.get("source_paths_mentioned_in_sandbox"))
        and (row.get("source_read_or_search_commands") or 0) > 0
        and row.get("state") not in ("failed", "not_started")}
    no_gaps = {row.get("prefix") for row in areas if isinstance(row, dict)
        and row.get("prefix") and row.get("state") == "source_sampled_no_recorded_gaps"}
    paths = {path for row in areas if isinstance(row, dict)
        for path in row.get("repository_paths_mentioned_in_sandbox",
            row.get("source_paths_mentioned_in_sandbox", [])) if isinstance(path, str)}
    area_paths = {path for row in areas if isinstance(row, dict)
        for path in row.get("source_paths_mentioned_in_sandbox", []) if isinstance(path, str)}
    prefixes = [row.get("prefix") for row in catalog if isinstance(row, dict) and isinstance(row.get("prefix"), str)]
    coverage = {"areas_discovered": len(prefixes), "areas_touched": len(touched),
        "areas_attempted": len({row.get("prefix") for row in areas if isinstance(row, dict)
            and row.get("prefix") and row.get("state") != "not_started"}),
        "areas_without_recorded_gaps": len(no_gaps),
        "source_paths_mentioned_in_sandbox": len(area_paths),
        "repository_paths_mentioned_in_sandbox": len(paths),
        "source_files_in_scope": campaign.get("source_files"),
        "source_read_or_search_commands_executed": sum(row.get("source_read_or_search_commands", 0)
            for row in areas if isinstance(row, dict)),
        "untouched_areas": [prefix for prefix in prefixes if prefix not in touched],
        "runtime_validation": review.get("coverage", {}).get("runtime", {}).get("state", "not_performed")}
    supported = campaign.get("source_supported_candidates") or []
    needed = ("id", "title", "severity", "impact", "next_test", "area", "invariant",
        "attacker", "preconditions", "entry_to_effect", "violating_condition", "counterevidence")
    if not isinstance(supported, list) or any(not isinstance(row, dict)
            or any(not isinstance(row.get(key), str) for key in needed)
            or not isinstance(row.get("references"), list) or not row["references"]
            or any(not isinstance(ref, dict) or any(key not in ref for key in ("path", "line", "quote", "role"))
                for ref in row["references"])
            or not isinstance(row.get("verification"), dict)
            or not isinstance(row["verification"].get("reason"), str) for row in supported):
        raise ValueError("Cloud audit has a malformed source-supported candidate")
    audit = {"schema_version": "perplexity-audit-campaign-v1", "execution_environment": "perplexity_agent_sandbox",
        "source_commit": commit, "source_repository": campaign.get("repo"),
        "started_at": campaign.get("started_at"),
        "baseline_commit_basis": "operator_declared",
        "state": campaign.get("status", "unknown"), "wave": campaign.get("wave", 0),
        "coverage": coverage, "areas_catalog": catalog, "areas": areas,
        "source_supported_candidates": supported,
        "unresolved_hypotheses": campaign.get("unresolved_hypotheses", []),
        "rejected_candidates": campaign.get("rejected_candidates", []),
        "candidate_history": campaign.get("candidate_history", []),
        "analogy_leads": campaign.get("analogy_leads", []),
        "api_events": campaign.get("api_events", []), "errors": campaign.get("errors", []),
        "validation": {"engine": "none", "state": "not_performed"}}
    review["perplexity_audit"] = audit
    review.setdefault("coverage", {})["perplexity_source_audit"] = coverage
    review.setdefault("risk_summary", {})["source_supported_candidates"] = len(supported)
    existing = {finding.get("id") for finding in review.get("findings", []) if isinstance(finding, dict)}
    for case in supported:
        if case["id"] not in existing:
            review.setdefault("findings", []).append(deep_audit.format_finding(case))
            existing.add(case["id"])
    runtime_state = coverage["runtime_validation"]
    scanner_count = (report.get("security_scanners") or {}).get("count") or 0
    threat_engine = ((review.get("threat_model") or {}).get("engine") or {})
    semgrep_errors = threat_engine.get("error_count") or 0
    review["executive_summary"] = (f"Perplexity Sandbox sampled {len(touched)}/{len(prefixes)} source areas "
        f"at commit {commit[:12]}. {len(supported)} source-supported candidates, "
        f"{scanner_count} scanner signals and {semgrep_errors} Semgrep errors; "
        f"runtime validation: {runtime_state}.")
    actions = []
    if supported:
        actions.append("Validate source-supported candidates with their recorded next checks in the authorized environment.")
    if scanner_count:
        actions.append(f"Triage {scanner_count} scanner signals: verify affected installed versions, advisory ranges and reachable use before prioritizing fixes.")
    if semgrep_errors:
        actions.append(f"Inspect and rerun the {semgrep_errors} Semgrep parse errors before relying on coverage in those files.")
    open_gaps = sum(len(row.get("gaps") or []) for row in areas if isinstance(row, dict))
    if open_gaps:
        actions.append(f"Revisit {open_gaps} recorded source gaps and opposing guards.")
    if len(prefixes) > len(touched):
        actions.append(f"Continue source-audit waves across {len(prefixes)-len(touched)} untouched areas.")
    for action in review.get("next_actions") or []:
        if not isinstance(action, str):
            continue
        lower = action.lower()
        if (("source-audit waves" in lower and len(prefixes) > len(touched))
                or ("scanner signals" in lower and scanner_count)
                or (("semgrep" in lower or "threat-query engine errors" in lower) and semgrep_errors)):
            continue
        if action not in actions and len(actions) < 6:
            actions.append(action)
    if not actions:
        actions.append("Select a focused runtime or source check and record its evidence and limits.")
    review["next_actions"] = actions
    limits = review.setdefault("limitations", [])
    cloud_limit = "Cloud path counts are names in successful Sandbox commands; they do not establish full file or line coverage."
    if cloud_limit not in limits:
        limits.append(cloud_limit)
    report["mode"] = "agent"
    if supported:
        report["decision"] = "review_required"
    elif report.get("decision") != "review_required":
        report["decision"] = "incomplete"
    report["generated_at"] = campaign.get("updated_at") or deep_audit.now()
    return report


def load_and_merge(baseline_path: Path, campaign: dict, baseline_commit: str) -> dict:
    return merge(json.loads(baseline_path.read_text(encoding="utf-8")), campaign, baseline_commit)
