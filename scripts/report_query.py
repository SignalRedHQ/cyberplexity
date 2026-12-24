#!/usr/bin/env python3
"""Query a Cyberplexity snapshot without losing its full evidence in chat.

The input is either a schema-8 CLI report or a Perplexity cloud audit ledger.
Every view is derived from that unchanged snapshot. Stable IDs and JSON pointers
let an agent request more detail on a later turn without pasting the entire file.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import gzip
import hashlib
import html
import json
from pathlib import Path
import re
import sys

SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024


def severity_rank(row):
    qualifier = str(row.get("severity") or "").lower().split("(", 1)[0]
    words = re.findall(r"\bcritical\b|\bhigh\b|\bmedium\b|\blow\b|\binfo\b", qualifier)
    return min((SEVERITY[word] for word in words), default=SEVERITY["unknown"]), str(row.get("id"))


def compact(value, limit=220):
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[:limit-1].rstrip() + "…"


def path_coverage_phrase(area_paths, repository_paths, inventory):
    """Path observations and file inventory have different denominators."""
    area = area_paths if area_paths is not None else "unknown"
    repo = repository_paths if repository_paths is not None else area_paths
    observed = (f"{area} area {'path' if area_paths == 1 else 'paths'}; "
        f"{repo} repository {'path' if repo == 1 else 'paths'}" if
        repo is not None and repo != area_paths else
        f"{area} source {'path' if area_paths == 1 else 'paths'}")
    scope = f"; inventory: {inventory} source files" if inventory is not None else ""
    return observed + " observed in Sandbox commands" + scope


def load(path):
    if path.suffix == ".gz":
        with gzip.open(path, "rb") as stream:
            raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
        if len(raw) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Compressed snapshot exceeds 128 MiB after decompression")
    else:
        raw = path.read_bytes()
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    if data.get("schema_version") == 8 and isinstance(data.get("security_review"), dict):
        kind = "cyberplexity-report"
    elif data.get("schema_version") == "perplexity-cloud-audit-v1":
        kind = "perplexity-cloud-audit"
    elif data.get("ledger_version") == "cyberplexity-task-ledger-v1" and isinstance(data.get("findings"), dict):
        kind = "perplexity-computer-ledger"
    else:
        raise ValueError("Expected Cyberplexity schema 8, Perplexity cloud audit v1, or Computer task ledger v1")
    return data, kind, hashlib.sha256(raw).hexdigest()


def _run_token(run):
    """Stable short name for a source run, independent of its report position."""
    events = run.get("api_events") or []
    inventory = next((event.get("response_id") for event in events
        if isinstance(event, dict) and event.get("stage") == "inventory"), None)
    marker = (run.get("ledger_sha256") or inventory or run.get("started_at")
        or run.get("source_digest"))
    if not marker:
        marker = json.dumps(run, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(str(marker).encode()).hexdigest()[:12]


def _qualify_colliding_ids(rows):
    """Keep same-ID observations from different runs separately queryable."""
    counts = Counter(str(row.get("id")) for row, _ in rows)
    output = []
    used = set()
    for row, token in rows:
        item = deepcopy(row)
        original = str(row.get("id"))
        if counts[original] > 1:
            item["original_id"] = row.get("id")
            item["run_token"] = token
            item["id"] = original + "@" + token
            if item["id"] in used:
                digest = hashlib.sha256(json.dumps(row, sort_keys=True,
                    ensure_ascii=False, default=str).encode()).hexdigest()[:12]
                item["id"] += "-" + digest
        used.add(str(item.get("id")))
        output.append(item)
    return output


def records(data, kind):
    if kind == "perplexity-computer-ledger":
        findings = data["findings"]
        objects = lambda value: [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []
        return {}, data, objects(findings.get("confirmed_runtime")), \
            objects(findings.get("source_supported_candidates")), [], \
            objects(findings.get("unresolved_hypotheses"))
    review = data.get("security_review", {}) if kind == "cyberplexity-report" else data
    audit = review.get("perplexity_audit") or review
    if not isinstance(audit, dict):
        audit = {}
    objects = lambda value: [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []
    validation = review.get("breachloom_validation") or {}
    runtime = objects(validation.get("findings")) if isinstance(validation, dict) else []
    source_rows = [(row, _run_token(audit)) for row in
        objects(audit.get("source_supported_candidates"))]
    for addendum in objects(review.get("audit_addenda")):
        for row in objects(addendum.get("source_supported_candidates")):
            source_rows.append((row, _run_token(addendum)))
    source_ids = {row.get("id") for row, _ in source_rows}
    findings = objects(review.get("findings"))
    for row in findings:
        if row.get("category") == "perplexity_source_audit" and row.get("id") not in source_ids:
            source_rows.append((row, _run_token(row)))
            source_ids.add(row.get("id"))
    source = _qualify_colliding_ids(source_rows)
    scanner = [row for row in findings
        if row.get("category") != "perplexity_source_audit"]
    unresolved_rows = [(row, _run_token(audit)) for row in
        objects(audit.get("unresolved_hypotheses"))]
    for addendum in objects(review.get("audit_addenda")):
        for row in objects(addendum.get("unresolved_hypotheses")):
            unresolved_rows.append((row, _run_token(addendum)))
    unresolved_ids = {str(row.get("id")) for row, _ in unresolved_rows}
    used_ids = {str(row.get("id")) for row, _ in unresolved_rows}
    next_idea_id = 1
    for idea in objects(((review.get("threat_model") or {}).get("agent_analysis") or {}).get("attack_ideas")):
        while f"H{next_idea_id}" in used_ids:
            next_idea_id += 1
        idea_id = f"H{next_idea_id}"
        used_ids.add(idea_id)
        next_idea_id += 1
        unresolved_rows.append(({"id": idea_id, "title": idea.get("statement"),
            "next_test": idea.get("validation_step"), "state": "unverified_hypothesis"},
            _run_token(idea)))
    for idea in objects(review.get("hypothesis_registry")):
        if str(idea.get("id")) in used_ids:
            continue
        used_ids.add(str(idea.get("id")))
        item = deepcopy(idea)
        item.setdefault("title", item.get("claim"))
        item.setdefault("next_test", item.get("next_check"))
        unresolved_rows.append((item, _run_token(item)))
    unresolved = _qualify_colliding_ids(unresolved_rows)
    return review, audit, runtime, source, scanner, unresolved


def card(row, category):
    location = row.get("location") or {}
    reference = row.get("references") or []
    if isinstance(reference, list) and reference and isinstance(reference[0], dict) and not location:
        location = {"file": reference[0].get("path"), "line": reference[0].get("line")}
    family = category.split("_", 1)[0]
    return {"id": row.get("id"), "selector": f"{family}:{row.get('id')}",
        "title": compact(row.get("title") or row.get("statement"), 180),
        "category": category, "severity": row.get("severity") or "unknown",
        "state": row.get("status") or row.get("state") or (
            "source_supported_candidate" if category == "source_candidate" else "unverified"),
        "location": location,
        "impact": compact(row.get("impact") or row.get("impact_if_true"), 300),
        "next_check": compact(row.get("next_test") or row.get("next_validation")
            or row.get("validation_step") or row.get("remediation"), 320)}


def open_idea(row):
    return (row.get("state") != "duplicate_candidate"
            and not str(row.get("status") or row.get("state") or "").startswith("source_supported"))


def priorities(runtime, source, scanner, unresolved, limit):
    confirmed = [card(row, "runtime_confirmed") for row in runtime if row.get("status") == "confirmed"]
    proposed = [card(row, "runtime_proposed") for row in runtime if row.get("status") == "proposed"]
    candidates = [card(row, "source_candidate") for row in source]
    signals = [card(row, "scanner_signal") for row in scanner
        if (row.get("triage") or {}).get("disposition") != "dismissed_after_source_review"]
    ideas = [card(row, "hypothesis") for row in unresolved if open_idea(row)]
    groups = (confirmed, candidates, proposed, signals, ideas)
    for group in groups:
        group.sort(key=severity_rank)
    return [row for group in groups for row in group][:limit]


def static_analysis(review, data=None):
    scope = review.get("scope") or {}
    source = (review.get("coverage") or {}).get("source") or {}
    threat = review.get("threat_model") or {}
    engine = threat.get("engine") or {}
    specs = review.get("api_specs") or {}
    spec_files = [row for row in specs.get("files") or [] if isinstance(row, dict)]
    inferred_files = [row for row in spec_files if str(row.get("format", "")).startswith("inferred_")]
    errors = engine.get("errors") or []
    inventory = (data or {}).get("inventory") or {}
    summary = (data or {}).get("summary") or {}
    return {"source_files_inventoried": inventory.get("source_files"),
        "source_files_checked": source.get("checked", scope.get("source_files_checked")),
        "source_files_parsed": source.get("parsed", scope.get("files_parsed")),
        "source_files_text_only": summary.get("text_only_files"),
        "source_files_unreadable": source.get("unreadable", scope.get("unreadable_files")),
        "threat_state": threat.get("state") or "not_run",
        "engine": engine.get("name"), "engine_errors": engine.get("error_count", len(errors)),
        "entry_points": len(threat.get("entry_points") or []),
        "inputs": len(threat.get("inputs") or []),
        "role_guards": len((threat.get("role_model") or {}).get("guard_indicators") or []),
        "sinks": len(threat.get("sinks") or []),
        "data_flows": len(threat.get("data_flows") or []),
        "api_contract_files": len(spec_files) - len(inferred_files),
        "api_inferred_route_files": len(inferred_files),
        "api_operations": len(specs.get("operations") or [])}


def comparison_evidence(run, review=None):
    """Count saved receipts for one run without inferring completion from a lead."""
    review = review or {}
    def rows(items):
        return [row for row in items if isinstance(row, dict)] if isinstance(items, list) else []

    saved = review.get("coverage") or run.get("coverage") or {}
    history = saved.get("historical_fix_review") or {}
    comparisons = saved.get("cross_project_equivalence") or {}
    scanner = saved.get("scanner_findings") or {}
    log = (run.get("supply_chain_review") or {}).get("historical_fix_review") or {}
    cases = run.get("source_supported_candidates")
    if cases is None and isinstance(run.get("findings"), dict):
        cases = run["findings"].get("source_supported_candidates")
    events = [e for e in rows(run.get("api_events")) if e.get("stage") == "tracker:search"]
    tracker_ok = sum(e.get("status") == 200 for e in events)
    return {
        "patches": {"collection": history.get("state") or log.get("state") or "unrecorded",
            "diffs": history.get("fixes_in_current_source", len(rows(log["fixes"])) if isinstance(log.get("fixes"), list) else None),
            "with_source_check": history.get("fixes_source_reviewed"),
            "patched_path_checks": history.get("fixes_bypass_checked"),
            "similar_path_checks": history.get("fixes_similar_paths_checked"),
            "both_checks": history.get("fixes_both_checks_complete"),
            "patch_completeness": "not_established"},
        "scanner_triage": {key: scanner.get(key) for key in ("total", "triaged", "complete")},
        "tracker": {"recorded_requests": len(events), "successful_requests": tracker_ok,
            "candidates_with_tracker_references": sum(bool(rows((case.get("triage") or {}).get("tracker_items")))
                for case in rows(cases))},
        "comparable_projects": {"recorded_hypotheses": len(rows(review.get("analog_hypotheses"))),
            "recorded_references": len(rows(run.get("analogy_leads"))),
            "assessments": comparisons.get("assessments"),
            "areas_with_assessment": comparisons.get("areas_with_assessment"),
            "equivalent_found": comparisons.get("equivalent_found"),
            "not_applicable": comparisons.get("not_applicable"),
            "unknown": comparisons.get("unknown"),
            "equivalence": "not_established"}}


def coverage(review, audit, kind, data=None):
    if kind == "perplexity-computer-ledger":
        projection = audit.get("baseline_projection") or {}
        execution = audit.get("scanner_execution") or {}
        waves = audit.get("waves") or []
        areas = [area for wave in waves if isinstance(wave, dict)
            for area in wave.get("areas") or [] if isinstance(area, dict)]
        paths = {row.get("path") for area in areas for row in area.get("paths_read") or []
            if isinstance(row, dict) and row.get("path")}
        def number(pattern, value):
            match = re.search(pattern, str(value or ""))
            return int(match.group(1)) if match else None
        indicators = projection.get("indicators") or {}
        api_specs = projection.get("api_specs") or {}
        scope_rows = []
        for tool in ("npm_audit", "pnpm_audit"):
            for row in (execution.get(tool) or {}).get("runs") or []:
                retry = ((audit.get("followup_1") or {}).get("pnpm_audit_retry") or {})
                recovered = (tool == "pnpm_audit" and row.get("json_valid") is False
                    and row.get("lockfile") == "platform/pnpm-lock.yaml"
                    and retry.get("valid_json") is True)
                scope_rows.append({"tool": tool.replace("_", " "), "lockfile": row.get("lockfile"),
                    "state": "recovered_on_retry" if recovered else "nonzero_exit" if row.get("exit_code") else "completed",
                    "json_valid": True if recovered else row.get("json_valid"),
                    "reason": retry.get("result") if recovered else row.get("gap")})
        for tool in ("codeql", "snyk", "cargo_audit"):
            row = execution.get(tool) or {}
            scope_rows.append({"tool": tool, "state": row.get("state", "unknown"),
                "reason": row.get("reason")})
        return {"areas_touched": len(areas), "areas_attempted": len(areas),
            "areas_discovered": None, "source_paths_observed": len(paths),
            "area_paths_observed": len(paths), "repository_paths_observed": None,
            "source_files_in_scope": number(r"(\d+) files inventoried", projection.get("inventory")),
            "path_count_meaning": "distinct paths listed in the Computer task ledger; read spans vary by area",
            "area_sampling_state": "recorded" if areas else "not_run",
            "static_analysis": {"source_files_inventoried": number(r"(\d+) files inventoried", projection.get("inventory")),
                "source_files_checked": number(r"(\d+) checked", projection.get("inventory")),
                "source_files_parsed": number(r"(\d+) parsed", projection.get("inventory")),
                "source_files_text_only": number(r"(\d+) text-only", projection.get("inventory")),
                "source_files_unreadable": number(r"(\d+) incomplete", projection.get("inventory")),
                "threat_state": "incomplete", "engine": "semgrep",
                "engine_errors": (execution.get("semgrep") or {}).get("error_count", 0),
                "entry_points": indicators.get("entry_points", 0),
                "inputs": indicators.get("inputs", 0),
                "role_guards": indicators.get("role_guards", 0),
                "sinks": indicators.get("sinks", 0),
                "data_flows": indicators.get("traced_flows", 0),
                "api_contract_files": len(api_specs.get("files") or []),
                "api_operations": api_specs.get("operations", 0)},
            "scanner_execution": {"scanner_scopes": scope_rows},
            "open_gap_records": len(audit.get("uncovered_areas") or []) +
                sum(len(area.get("gaps") or []) for area in areas),
            "resolved_gap_records": len(audit.get("resolved_coverage_gaps") or []),
            "untouched_areas_count": None,
            "runtime_validation": (audit.get("budgets") or {}).get("runtime_validation", "not_run"),
            "comparison_evidence": comparison_evidence(audit),
            "audit_state": "bounded_task_completed", "wave": len(waves)}
    raw = audit.get("coverage") or {}
    source = review.get("scope") or {}
    static = static_analysis(review, data) if kind == "cyberplexity-report" else {}
    campaign_present = (kind == "perplexity-cloud-audit"
        or isinstance(review.get("perplexity_audit"), dict)
        or bool(review.get("audit_addenda")))
    computer_sandbox = audit.get("execution_environment") == "perplexity_computer_sandbox"
    cloud_sandbox = kind == "perplexity-cloud-audit" or audit.get("execution_environment") == "perplexity_agent_sandbox"
    areas = audit.get("areas") or []
    attempted = len({row.get("prefix") for row in areas if isinstance(row, dict)
        and row.get("prefix") and row.get("state") != "not_started"})
    sampled = len({row.get("prefix") for row in areas if isinstance(row, dict)
        and row.get("prefix") and row.get("state") not in ("failed", "not_started")
        and (not cloud_sandbox or (row.get("source_paths_mentioned_in_sandbox")
            and (row.get("source_read_or_search_commands") or 0) > 0))})
    touched = sampled if areas else raw.get("areas_touched", 0)
    discovered = raw.get("areas_discovered")
    if discovered is None:
        discovered = len(audit.get("areas_catalog") or []) or None
    if not isinstance(discovered, int) or isinstance(discovered, bool) or discovered < max(touched, attempted, 1):
        discovered = None
    files = raw.get("source_files_in_scope", raw.get("source_files", source.get("source_files_checked")))
    paths = raw.get("source_paths_read")
    if paths is None:
        paths = raw.get("source_paths_mentioned_in_sandbox")
    gaps = len(audit.get("uncovered_areas") or []) + sum(
        len(row.get("gaps") or []) for row in areas if isinstance(row, dict))
    untouched = raw.get("untouched_areas") or []
    scanner_execution = review.get("scanner_execution") or {}
    scanner_addenda = []
    for entry in review.get("scanner_execution_addenda") or []:
        if not isinstance(entry, dict):
            continue
        execution = entry.get("scanner_execution") or {}
        scopes = [row for row in execution.get("scanner_scopes") or [] if isinstance(row, dict)]
        completed = [row for row in scopes if row.get("state") in
            ("completed", "nonzero_exit") and row.get("json_valid") is True]
        completed.sort(key=lambda row: (row.get("tool") != "codeql", row.get("tool") or ""))
        incomplete = [row for row in scopes if row.get("state") not in
            ("completed", "nonzero_exit") or row.get("json_valid") is not True]
        incomplete.sort(key=lambda row: (row.get("state") == "skipped_budget",
            row.get("tool") or "", row.get("language") or ""))
        scanner_addenda.append({"response_id": entry.get("response_id"),
            "source_commit": entry.get("source_commit"),
            "state": execution.get("state"),
            "valid_scopes": len(completed),
            "total_scopes": len(scopes),
            "completed_scopes": completed,
            "raw_codeql_signals": entry.get("raw_codeql_signals"),
            "imported_unique_signals": entry.get("imported_unique_signals"),
            "overlapping_existing_signals": entry.get("overlapping_existing_signals"),
            "incomplete_scopes": incomplete})
    scanner_paths = sum(bool(row.get("flow_steps")) for row in
        (data.get("security_scanners") or {}).get("findings") or []
        if isinstance(row, dict))
    addenda = []
    for row in review.get("audit_addenda") or []:
        if not isinstance(row, dict):
            continue
        extra_areas = row.get("areas") or []
        extra_coverage = row.get("coverage") or {}
        agent_run = row.get("execution_environment") == "perplexity_agent_sandbox"
        touched_prefixes = {area.get("prefix") for area in extra_areas
            if isinstance(area, dict) and area.get("state") not in ("failed", "not_started")
            and (not agent_run or (area.get("source_paths_mentioned_in_sandbox")
                and (area.get("source_read_or_search_commands") or 0) > 0))}
        untouched_catalog = [area for area in row.get("areas_catalog") or []
            if isinstance(area, dict) and area.get("prefix") not in touched_prefixes]
        untouched_catalog.sort(key=lambda area: (-float(area.get("priority_score") or 0),
            str(area.get("prefix") or "")))
        api_events = [event for event in row.get("api_events") or [] if isinstance(event, dict)]
        costs = [((event.get("usage") or {}).get("cost") or {}).get("total_cost")
            for event in api_events]
        area_paths = {path for area in extra_areas if isinstance(area, dict)
            for path in area.get("source_paths_mentioned_in_sandbox") or []
            if isinstance(path, str)}
        addenda.append({"execution_environment": row.get("execution_environment"),
            "comparison_evidence": comparison_evidence(row),
            "source_commit": row.get("commit"),
            "areas_discovered": extra_coverage.get("areas_discovered"),
            "areas_touched": len(touched_prefixes) if agent_run else extra_coverage.get("areas_touched"),
            "source_paths_observed": extra_coverage.get("repository_paths_mentioned_in_sandbox",
                extra_coverage.get("source_paths_mentioned_in_sandbox")),
            "area_paths_observed": len(area_paths) if area_paths else
                extra_coverage.get("source_paths_mentioned_in_sandbox"),
            "repository_paths_observed": extra_coverage.get("repository_paths_mentioned_in_sandbox"),
            "source_files_in_scope": row.get("source_files"),
            "source_commands_executed": extra_coverage.get("source_read_or_search_commands_executed"),
            "open_gap_records": len(row.get("uncovered_areas") or []) +
                sum(len(area.get("gaps") or []) for area in extra_areas if isinstance(area, dict)),
            "ranked_untouched_areas": [area.get("prefix") for area in untouched_catalog[:3]
                if area.get("prefix")],
            "api_requests_recorded": len(api_events),
            "reported_api_cost_usd": round(sum(cost for cost in costs
                if isinstance(cost, (int, float)) and not isinstance(cost, bool)), 5),
            "api_cost_unreported_events": sum(not isinstance(cost, (int, float))
                or isinstance(cost, bool) for cost in costs)})
    latest_source_audit = next((row for row in reversed(addenda)
        if isinstance(row.get("areas_discovered"), int)), None)
    area_paths = {path for area in areas if isinstance(area, dict)
        for path in area.get("source_paths_mentioned_in_sandbox") or []
        if isinstance(path, str)}
    return {"areas_touched": touched, "areas_attempted": attempted, "areas_discovered": discovered,
        "source_paths_observed": paths, "source_files_in_scope": files,
        "area_paths_observed": len(area_paths) if area_paths else raw.get("source_paths_mentioned_in_sandbox", paths),
        "repository_paths_observed": raw.get("repository_paths_mentioned_in_sandbox"),
        "path_count_meaning": "distinct paths listed in Computer ledger; read spans vary, so this does not verify full file reads" if computer_sandbox
            else "paths named in successful Sandbox source commands; not verified file reads" if cloud_sandbox
            else "files read through local campaign tools" if kind == "cyberplexity-report" and campaign_present
            else "no iterative source-read ledger; static checks are listed separately" if kind == "cyberplexity-report"
            else "paths named in Sandbox transcript; not verified file reads",
        "area_sampling_state": "recorded" if campaign_present else "not_run",
        "static_analysis": static,
        "scanner_path_signals": scanner_paths,
        "scanner_execution": scanner_execution,
        "scanner_execution_addenda": scanner_addenda,
        "open_gap_records": gaps,
        "resolved_gap_records": len(audit.get("resolved_coverage_gaps") or []),
        "untouched_areas_count": (max(0, discovered-touched) if cloud_sandbox else
            len(untouched) or max(0, discovered-touched))
            if campaign_present and discovered is not None else None,
        "runtime_validation": raw.get("runtime_validation") or (review.get("coverage") or {}).get("runtime", {}).get("state") or "not_run",
        "audit_state": audit.get("state") or audit.get("status") or "not_run",
        "wave": audit.get("wave", 0), "additional_source_audits": addenda,
        "comparison_evidence": comparison_evidence(audit, review),
        "latest_source_audit": latest_source_audit}


def next_actions(review, runtime, source, scanner, audit, cov, limit):
    actions = []
    for finding in runtime:
        if finding.get("status") != "confirmed":
            continue
        action = finding.get("remediation") or finding.get("next_test")
        if action:
            actions.append({"why": "Address confirmed runtime finding " + str(finding.get("id")),
                "action": compact(action, 320), "record_id": finding.get("id")})
    # Candidate cards already appear in Priorities. Reserve room for coverage
    # and scanner work in the short Next view.
    for case in sorted(source, key=severity_rank)[:max(1, limit - 3)]:
        check = case.get("next_test") or case.get("next_validation") or case.get("validation_step")
        if check:
            actions.append({"why": "Validate source candidate " + str(case.get("id")),
                "action": compact(check, 320), "record_id": case.get("id")})
    latest = cov.get("latest_source_audit") or {}
    known = latest.get("areas_discovered") if isinstance(latest.get("areas_discovered"), int) else cov.get("areas_discovered")
    touched = latest.get("areas_touched", 0) if latest else cov.get("areas_touched", 0)
    untouched_count = max(0, known - touched) if isinstance(known, int) else None
    ranked = latest.get("ranked_untouched_areas") or (audit.get("coverage") or {}).get("untouched_areas") or []
    if not ranked:
        sampled_prefixes = {row.get("prefix") for row in audit.get("areas") or []
            if isinstance(row, dict) and row.get("source_paths_mentioned_in_sandbox")
            and (row.get("source_read_or_search_commands") or 0) > 0}
        ranked = [row.get("prefix") for row in audit.get("areas_catalog") or []
            if isinstance(row, dict) and row.get("prefix") not in sampled_prefixes and row.get("prefix")]
    coverage_added = False
    if untouched_count:
        gaps = latest.get("open_gap_records") if latest else cov.get("open_gap_records")
        queue = " Ranked next: " + ", ".join(ranked[:3]) + "." if ranked else ""
        gap_text = f" and revisit {gaps} recorded gaps" if gaps else ""
        actions.append({"why": "Expand source audit coverage",
            "action": f"Continue source-audit waves across {untouched_count} untouched areas{gap_text}.{queue}",
            "area": ranked[0] if ranked else None})
        coverage_added = True
    scanner_count = (len([row for row in scanner if
        (row.get("triage") or {}).get("disposition") != "dismissed_after_source_review"])
        if scanner else (audit.get("scanner_signals") or {}).get("count", 0))
    if scanner_count:
        actions.append({"why": f"{scanner_count} scanner signals need triage",
            "action": "Verify affected installed versions, advisory ranges and reachable use before prioritizing fixes."})
    static = cov.get("static_analysis") or {}
    if cov.get("area_sampling_state") == "not_run" and static.get("source_files_checked"):
        actions.append({"why": "Source audit has not started",
            "action": ("Run threat mapping, then iterative source-audit waves; record routes, roles, paths, guards and open gaps."
                if static.get("threat_state") == "not_run" else
                "Run iterative source-audit waves from the static entry, input, role and sink inventory; record paths, guards and open gaps.")})
    if static.get("engine_errors"):
        actions.append({"why": "Threat query engine left files unparsed",
            "action": f"Investigate {static['engine_errors']} {static.get('engine') or 'analyzer'} errors at /security_review/threat_model/engine/errors; rerun affected queries."})
    if cov["open_gap_records"] and not coverage_added:
        recent = next((row for row in reversed(audit.get("areas") or []) if row.get("gaps")), None)
        if recent:
            actions.append({"why": "Close a recorded source gap", "action": compact(recent["gaps"][0], 320),
                "area": recent.get("prefix")})
        elif audit.get("uncovered_areas"):
            actions.append({"why": "Close a recorded coverage gap",
                "action": compact(audit["uncovered_areas"][0], 320)})
    if cov["untouched_areas_count"] and not coverage_added:
        actions.append({"why": "Expand audit coverage",
            "action": f"Continue source-audit waves across {cov['untouched_areas_count']} untouched areas."})
    for extra in cov.get("additional_source_audits") or []:
        if extra is latest:
            continue
        if extra.get("areas_discovered") and extra.get("areas_touched", 0) < extra["areas_discovered"]:
            actions.append({"why": "Expand supplemental Agent audit coverage",
                "action": f"Continue source-audit waves across {extra['areas_discovered']-extra['areas_touched']} untouched Agent areas."})
    if static.get("source_files_unreadable"):
        actions.append({"why": "Static source coverage has gaps",
            "action": f"Inspect {static['source_files_unreadable']} incomplete source analyses at /unreadable and rerun parsing where relevant."})
    if not actions:
        for item in review.get("next_actions") or []:
            actions.append({"why": "Report recommendation", "action": compact(item, 320)})
    return actions[:limit]


def summary(data, kind, digest, limit):
    review, audit, runtime, source, scanner, unresolved = records(data, kind)
    open_unresolved = [row for row in unresolved if open_idea(row)]
    cov = coverage(review, audit, kind, data)
    project = (review.get("snapshot") or {}).get("project") or data.get("repo") or \
        (data.get("target") or {}).get("repo") or data.get("project") or "project"
    raw_scanner = len(scanner) or (audit.get("scanner_signals") or {}).get("count", 0)
    scanner_runs = (review.get("scanner_triage") or {}).get("runs") or []
    external_raw_alerts = sum(row.get("raw_alerts", 0) or 0 for row in scanner_runs
        if isinstance(row, dict))
    dismissed_scanner = sum((row.get("triage") or {}).get("disposition") ==
        "dismissed_after_source_review" for row in scanner)
    indexed_ideas = sorted(enumerate(open_unresolved), key=lambda item: (
        item[1].get("priority") if isinstance(item[1].get("priority"), int) else 1000,
        -((item[1].get("followup") or {}).get("wave")
            if isinstance((item[1].get("followup") or {}).get("wave"), int) else 0),
        -item[0]))
    open_ideas = []
    for _, row in indexed_ideas[:limit]:
        item = card(row, "hypothesis")
        followup = row.get("followup") or {}
        if followup.get("next_test"):
            item["next_check"] = compact(followup["next_test"], 500)
        item["latest_assessment"] = compact(followup.get("assessment"), 400)
        open_ideas.append(item)
    return {"schema_version": "cyberplexity-conversation-view-v1", "snapshot_sha256": digest,
        "project": project, "audit_state": cov["audit_state"],
        "counts": {"runtime_confirmed": sum(row.get("status") == "confirmed" for row in runtime),
            "runtime_proposed": sum(row.get("status") == "proposed" for row in runtime),
            "runtime_other": sum(row.get("status") not in ("confirmed", "proposed") for row in runtime),
            "source_candidates": len(source), "scanner_signals": raw_scanner,
            "external_scanner_runs": len(scanner_runs),
            "external_scanner_raw_alerts": external_raw_alerts,
            "scanner_dismissed": dismissed_scanner,
            "scanner_pending": raw_scanner - dismissed_scanner,
            "duplicate_candidates": sum(row.get("state") == "duplicate_candidate" for row in unresolved),
            "unresolved_hypotheses": len(open_unresolved)},
        "priorities": priorities(runtime, source, scanner, open_unresolved, limit),
        "open_ideas": open_ideas, "open_ideas_total": len(open_unresolved),
        "coverage": cov, "next_actions": next_actions(review, runtime, source, scanner, audit, cov, limit),
        "follow_up": {"record": "--view record --id CATEGORY:ID", "area": "--view area --id PREFIX",
            "coverage": "--view coverage", "raw_json_pointer": "--view pointer --pointer /path/to/field"}}


def json_pointer(data, pointer):
    if pointer == "":
        return data
    if not pointer.startswith("/"):
        raise ValueError("JSON pointer must start with /")
    value = data
    for part in pointer[1:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            value = value[int(key)]
        elif isinstance(value, dict):
            value = value[key]
        else:
            raise KeyError(pointer)
    return value


def query(data, kind, digest, view, identifier=None, pointer=None, limit=5, offset=0):
    review, audit, runtime, source, scanner, unresolved = records(data, kind)
    if view in ("summary", "chat"):
        return summary(data, kind, digest, limit)
    if view == "coverage":
        return coverage(review, audit, kind, data)
    if view == "priorities":
        return priorities(runtime, source, scanner, unresolved, limit)
    if view == "next":
        cov = coverage(review, audit, kind, data)
        return next_actions(review, runtime, source, scanner, audit, cov, limit)
    if view == "record":
        families = (("runtime", runtime), ("source", source), ("scanner", scanner),
            ("hypothesis", unresolved))
        family_filter = None
        record_id = identifier
        if isinstance(identifier, str) and ":" in identifier:
            prefix, suffix = identifier.split(":", 1)
            if prefix in {name for name, _ in families}:
                family_filter, record_id = prefix, suffix
        matches = [(family, row) for family, rows in families for row in rows
            if (family_filter is None or family == family_filter) and str(row.get("id")) == record_id]
        if not matches:
            raise KeyError("Unknown record ID: " + str(identifier))
        if len(matches) > 1:
            selectors = ", ".join(f"{family}:{row.get('id')}" for family, row in matches)
            raise ValueError("Ambiguous record ID; use a category selector or JSON pointer: " + selectors)
        return matches[0][1]
    if view == "area":
        areas = audit.get("areas") or []
        for addendum in review.get("audit_addenda") or []:
            if isinstance(addendum, dict):
                areas = list(areas) + list(addendum.get("areas") or [])
        if kind == "perplexity-computer-ledger":
            areas = [area for wave in audit.get("waves") or [] for area in wave.get("areas") or []]
        matches = [row for row in areas if row.get("prefix") == identifier or row.get("id") == identifier]
        if not matches:
            raise KeyError("Unknown area: " + str(identifier))
        return matches
    if view == "pointer":
        value = json_pointer(data, pointer or "")
        return value[offset:offset+limit] if isinstance(value, list) else value
    raise ValueError("Unknown view: " + view)


def markdown(view):
    def md(value):
        plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", str(value or ""))
        text = html.escape(" ".join(plain.split()), quote=False)
        for character in ("\\", "`", "*", "_", "[", "]", "|"):
            text = text.replace(character, "\\" + character)
        return text
    cov = view["coverage"]
    counts = view["counts"]
    evidence = cov.get("comparison_evidence") or {}
    triage = evidence.get("scanner_triage") or {}
    scored = type(triage.get("triaged")) is int and type(triage.get("total")) is int
    pending = "not dismissed" if scored else "pending triage"
    lines = [f"# Security review: {md(view['project'])}", "",
        f"{counts['runtime_confirmed']} runtime confirmed · {counts['runtime_proposed']} runtime proposed · "
        f"{counts['runtime_other']} other runtime states · {counts['source_candidates']} source candidates · "
        f"{counts['scanner_signals']} raw scanner signals ({counts['scanner_dismissed']} source-dismissed, "
        f"{counts['scanner_pending']} {pending}) · {counts['unresolved_hypotheses']} unresolved ideas.", "",
        "## Priorities", ""]
    if scored:
        lines[2] += f" Decider scored {triage['triaged']}/{triage['total']} imports."
    if counts.get("external_scanner_runs"):
        lines[2] += (f" Separate scanner triage: {counts['external_scanner_runs']} runs, "
            f"{counts.get('external_scanner_raw_alerts', 0)} raw alerts; these are not verified findings.")
    for row in view["priorities"]:
        lines.append(f"- **{md(row['selector'])} · {md(row['severity'])} · "
            f"{md(row['state'].replace('_', ' '))}**: {md(row['title']).rstrip('.')}. "
            + (f"Next: {md(row['next_check'])}" if row.get("next_check") else ""))
    if not view["priorities"]:
        lines.append("- No confirmed findings or source candidates in this snapshot. Static signals and coverage gaps appear below.")
    if view.get("open_ideas"):
        total = view.get("open_ideas_total", len(view["open_ideas"]))
        suffix = f" (showing {len(view['open_ideas'])} of {total})" if total > len(view["open_ideas"]) else ""
        lines += ["", "## Open ideas" + suffix, ""]
        for row in view["open_ideas"]:
            lines.append(f"- **{md(row['selector'])} · unresolved**: {md(row['title']).rstrip('.')}. "
                + (f"Latest check: {md(row['latest_assessment']).rstrip('.')}. "
                    if row.get("latest_assessment") else "")
                + (f"Next: {md(row['next_check'])}" if row.get("next_check") else ""))
    static = cov.get("static_analysis") or {}
    if static.get("source_files_checked") is not None:
        contracts = static["api_contract_files"]
        inferred = static.get("api_inferred_route_files", 0)
        api_text = (f"API contracts: {contracts} {'file' if contracts == 1 else 'files'}, "
            f"{static['api_operations']} {'operation' if static['api_operations'] == 1 else 'operations'}. "
            if not inferred else
            f"API contracts: {contracts} {'file' if contracts == 1 else 'files'}; "
            f"inferred route sources: {inferred}; {static['api_operations']} operations or inferred actions. ")
        inventoried = (f"{static['source_files_inventoried']} "
            f"{'file' if static['source_files_inventoried'] == 1 else 'files'} inventoried; "
            if static.get("source_files_inventoried") is not None else "")
        text_only = (f"{static['source_files_text_only']} text-only; "
            if static.get("source_files_text_only") is not None else "")
        lines += ["", "## Static analysis", "",
            f"{inventoried}{static['source_files_checked']} "
            f"{'file' if static['source_files_checked'] == 1 else 'files'} checked; "
            f"{static['source_files_parsed']} parsed; {text_only}"
            f"{static['source_files_unreadable']} incomplete analyses. Threat query: {static['threat_state']}; "
            f"{static['engine_errors']} {static['engine'] or 'analyzer'} errors.",
            f"Indicators: {static['entry_points']} entry points, {static['inputs']} inputs, "
            f"{static['role_guards']} role guards, {static['sinks']} sinks, "
            f"{static['data_flows']} paths from bundled threat queries. {api_text}"
            "These counts are leads, not vulnerabilities."]
        if cov.get("scanner_path_signals"):
            count = cov["scanner_path_signals"]
            lines.append(f"Imported scanners recorded {count} path {'signal' if count == 1 else 'signals'} with steps; "
                "their source-to-sink interpretation remains unverified.")
    scanner_execution = cov.get("scanner_execution") or {}
    scopes = scanner_execution.get("scanner_scopes") or []
    if scopes:
        scopes = [row for row in scopes if isinstance(row, dict)]
        def scanner_priority(row):
            good = (row.get("state") in ("completed", "nonzero_exit", "recovered_on_retry")
                and row.get("json_valid") is True and not row.get("reported_errors"))
            return (0 if not good and row.get("state") != "skipped_budget" else
                1 if good and row.get("tool") == "codeql" else
                2 if row.get("state") == "skipped_budget" else 3)
        scopes.sort(key=scanner_priority)
        def scanner_state(row):
            state = row.get("state", "unknown")
            if state == "execution_unknown":
                return "run status unknown"
            if state == "nonzero_exit":
                return f"nonzero exit {row.get('exit_code', '?')}"
            return str(state).replace("_", " ")
        details = [f"{row.get('tool', 'scanner')}: "
            f"{row.get('lockfile') or row.get('language') or row.get('scope') or 'run scope not supplied'} "
            f"({scanner_state(row)}"
            f"{'; valid JSON' if row.get('json_valid') is True else ''}"
            f"{'; version ' + str(row['tool_version']) if row.get('tool_version') else ''}"
            f"{'; operator-supplied receipt' if row.get('receipt_origin') == 'operator_supplied_unverified' else ''}"
            f"{'; ' + str(row['reason']) if row.get('reason') else ''})"
            for row in scopes[:6]]
        omitted = len(scopes) - len(details)
        valid = sum(row.get("state") in ("completed", "nonzero_exit", "recovered_on_retry")
            and row.get("json_valid") is True and not row.get("reported_errors") for row in scopes)
        unknown = sum(row.get("state") == "execution_unknown" for row in scopes)
        label = "Earlier imported scanner scope" if cov.get("scanner_execution_addenda") else "Scanner execution scope"
        lines.append(f"{label}: {valid}/{len(scopes)} scopes have recorded run outcomes with valid scanner output"
            + (f"; {unknown} parsed {'import' if unknown == 1 else 'imports'} "
                f"{'has' if unknown == 1 else 'have'} unknown run status" if unknown else "") + ". "
            + md("; ".join(details))
            + (f"; {omitted} more in the full snapshot" if omitted > 0 else "") + ".")
    elif scanner_execution.get("imported_reports"):
        lines.append(f"Dependency audit scope: {len(scanner_execution['imported_reports'])} imported scanner "
            "report(s); lockfile scope was not captured in this snapshot.")
    if cov.get("scanner_execution_addenda"):
        recent = cov["scanner_execution_addenda"][-1]
        completed = recent.get("completed_scopes") or []
        completed_details = [f"{row.get('tool', 'scanner')}"
            f" {row.get('language') or row.get('lockfile') or row.get('scope') or ''}"
            f" ({row.get('scope') or row.get('state')})"
            f"{'; ' + str(row['results_count']) + ' raw results' if row.get('results_count') is not None else ''}"
            for row in completed[:4]]
        gaps = recent["incomplete_scopes"]
        details = [f"{row.get('tool', 'scanner')}{' ' + str(row.get('language') or row.get('lockfile')) if row.get('language') or row.get('lockfile') else ''}: "
            f"{row.get('reason') or row.get('state', 'unknown')}" for row in gaps[:4]]
        lines.append(f"Latest pinned static rerun: {recent['valid_scopes']}/{recent['total_scopes']} "
            "scanner scopes produced valid reports. " + md("; ".join(completed_details))
            + (f"; {recent['imported_unique_signals']} new CodeQL signals imported, "
               f"{recent['overlapping_existing_signals']} overlapping signals kept once"
               if recent.get("imported_unique_signals") is not None else "")
            + (". Open scopes: " + md("; ".join(details)) if details else "")
            + (f"; {len(gaps)-len(details)} more {'gap' if len(gaps)-len(details) == 1 else 'gaps'} in the full snapshot"
               if len(gaps) > len(details) else "") + ".")
    lines += ["", "## Coverage", ""]
    patches = evidence.get("patches") or {}
    comparisons = evidence.get("comparable_projects") or {}
    if type(patches.get("both_checks")) is int and type(patches.get("diffs")) is int:
        lines.append(f"Both checks recorded for {patches['both_checks']}/{patches['diffs']} earlier fixes.")
    if type(comparisons.get("assessments")) is int:
        lines.append(f"Cross-project assessments recorded: {comparisons['assessments']}.")
    runtime_text = str(cov["runtime_validation"]).replace("not_performed", "not performed", 1)
    if cov["area_sampling_state"] == "not_run" and not cov.get("latest_source_audit"):
        lines.append(f"Iterative source-audit waves have not run. Runtime validation: {runtime_text}.")
    elif cov.get("latest_source_audit"):
        latest = cov["latest_source_audit"]
        lines.append(f"Latest Agent source run: {latest.get('areas_touched') or 0}/{latest['areas_discovered']} areas sampled; "
            f"{path_coverage_phrase(latest.get('area_paths_observed'), latest.get('repository_paths_observed'), latest.get('source_files_in_scope'))}; "
            f"{latest.get('source_commands_executed') or 0} source commands; "
            f"{latest.get('open_gap_records') or 0} open gaps. These path counts do not establish full file reads.")
        if cov["areas_touched"] or cov["source_paths_observed"]:
            lines.append(f"Earlier source run: {cov['areas_touched']} areas sampled; "
                f"{path_coverage_phrase(cov.get('area_paths_observed'), cov.get('repository_paths_observed'), cov.get('source_files_in_scope'))}; "
                f"{cov['open_gap_records']} open gaps. "
                "Its coverage is tracked separately.")
        lines.append(f"Runtime validation: {runtime_text}.")
    else:
        area_text = (f"{cov['areas_touched']}/{cov['areas_discovered']} areas sampled"
            if cov['areas_discovered'] is not None else
            f"{cov['areas_touched']} areas sampled; repository-wide area count not enumerated")
        lines += [f"{area_text} ({cov['areas_attempted']} attempted); "
            f"{path_coverage_phrase(cov.get('area_paths_observed'), cov.get('repository_paths_observed'), cov.get('source_files_in_scope'))}; "
            f"{cov['open_gap_records']} open gaps"
            + (f"; {cov['resolved_gap_records']} resolved by later evidence" if cov.get('resolved_gap_records') else '')
            + f". Runtime validation: {runtime_text}.",
            f"Path count means: {cov['path_count_meaning']}."]
    for extra in cov.get("additional_source_audits") or []:
        if extra is cov.get("latest_source_audit"):
            continue
        environment = extra.get("execution_environment")
        run_label = ("Earlier Computer run" if environment == "perplexity_computer_sandbox"
            else "Earlier Agent run" if environment == "perplexity_agent_sandbox"
            else "Additional source run")
        extra_areas = (f"{extra.get('areas_touched') or 0}/{extra['areas_discovered']} areas sampled"
            if isinstance(extra.get("areas_discovered"), int) else
            f"{extra.get('areas_touched') or 0} areas sampled; repository-wide area count not enumerated")
        lines.append(f"{run_label}: "
            f"{extra_areas}; "
            f"{path_coverage_phrase(extra.get('area_paths_observed'), extra.get('repository_paths_observed'), extra.get('source_files_in_scope'))}; "
            f"{extra.get('open_gap_records') or 0} open gaps. Coverage is tracked separately from the primary run.")
    lines += ["", "## Next", ""]
    for row in view["next_actions"]:
        lines.append(f"- {md(row['action'])}")
    lines += ["", f"Snapshot SHA-256: `{view['snapshot_sha256']}`. "
        "Attach the full JSON for follow-ups; ask for a category qualified record ID, area, or JSON pointer to retrieve its evidence."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--view", choices=("summary", "chat", "coverage", "priorities", "next", "record", "area", "pointer"), default="summary")
    parser.add_argument("--id")
    parser.add_argument("--pointer")
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 100 or args.offset < 0:
        parser.error("--limit must be 1..100 and --offset must be nonnegative")
    if args.view in ("record", "area") and not args.id:
        parser.error("--id is required for record and area views")
    if args.view == "pointer" and args.pointer is None:
        parser.error("--pointer is required for pointer view")
    try:
        data, kind, digest = load(args.report)
        result = query(data, kind, digest, args.view, args.id, args.pointer, args.limit, args.offset)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        parser.exit(2, f"report_query: {exc}\n")
    if args.view == "chat":
        sys.stdout.write(markdown(result))
    else:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")


if __name__ == "__main__":
    main()
