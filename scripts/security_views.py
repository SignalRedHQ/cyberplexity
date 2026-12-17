#!/usr/bin/env python3
"""Render one Cyberplexity security snapshot for technical, executive, chat or API use."""
import argparse
from collections import Counter
import html
import json
import pathlib
import sys


def clean(value):
    text = html.escape(str(value or "").replace("\n", " ").replace("\r", " "), quote=False)
    for marker in ("\\", "`", "*", "_", "[", "]", "|"):
        text = text.replace(marker, "\\" + marker)
    return text.strip()


def brief(value, limit=230, sentence=False):
    """Keep the chat projection readable without changing the underlying case file."""
    raw = " ".join(str(value or "").split())
    if len(raw) > limit:
        boundary = raw.rfind(". ", 0, limit)
        if sentence and boundary >= limit // 2:
            raw = raw[:boundary + 1]
        else:
            raw = raw[:limit - 1].rsplit(" ", 1)[0].rstrip() + "…"
    return clean(raw)


def ranked(findings):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    return sorted(findings, key=lambda f: (order.get(f.get("severity"), 5), f["id"]))


def review_focus(threat):
    analysis = threat.get("agent_analysis") or {}
    ids = {basis for item in analysis.get("attack_ideas", []) + analysis.get("invariants", [])
           for basis in item.get("basis_ids", [])}
    files = {ref["path"] for item in (threat.get("source_trace") or {}).get("traces", [])
             for ref in item.get("references", []) if isinstance(ref.get("path"), str)}
    return ids, files


def evidence_priority(item, focus_ids, focus_files):
    location = item.get("location") or {}
    path = str(item.get("path") or item.get("route") or "").lower()
    score = 100 * (item.get("id") in focus_ids or item.get("route_id") in focus_ids)
    score += 40 * (location.get("file") in focus_files)
    score += 30 * bool(item.get("scanner_leads")) + 25 * bool(item.get("flow_ids"))
    score += 12 * bool(item.get("sink_ids")) + 5 * bool(item.get("input_ids"))
    score += 4 * any(term in path for term in ("auth", "admin", "proxy", "mcp", "a2a", "agent", "workspace", "credential"))
    return score


def selected(rows, limit, focus_ids, focus_files):
    return sorted(rows, key=lambda row: (-evidence_priority(row, focus_ids, focus_files),
        str(row.get("path") or row.get("route") or row.get("id") or "")))[:limit]


def render(review, audience):
    if review.get("schema_version") != "security-review-v2":
        raise ValueError("Expected security-review-v2")
    if audience == "partner":
        return json.dumps(review, indent=2, ensure_ascii=False) + "\n"
    snapshot = review["snapshot"]
    findings = ranked(review["findings"])
    audit = review.get("perplexity_audit") or {}
    source_cases = list(audit.get("source_supported_candidates", []))
    source_ids = {case.get("id") for case in source_cases}
    for addendum in review.get("audit_addenda") or []:
        for case in addendum.get("source_supported_candidates") or []:
            if case.get("id") not in source_ids:
                source_cases.append(case)
                source_ids.add(case.get("id"))
    def candidate_rank(case):
        severity = str(case.get("severity") or "").split("(", 1)[0].lower()
        return next((rank for word, rank in (("critical", 0), ("high", 1),
            ("medium", 2), ("low", 3)) if word in severity), 4)
    source_cases.sort(key=candidate_rank)
    scanner_findings = [finding for finding in findings if finding.get("category") != "perplexity_source_audit"]
    pending_scanner = [finding for finding in scanner_findings if
                       (finding.get("triage") or {}).get("disposition") != "dismissed_after_source_review"]
    dismissed_scanner = len(scanner_findings) - len(pending_scanner)
    hypothesis_triage = {row["idea_index"]: row for row in review.get("hypothesis_triage", [])
                         if isinstance(row.get("idea_index"), int)}
    counts = review["risk_summary"]["unverified_by_reported_severity"]
    lines = [f"# Security review — {clean(snapshot['project'])}", "",
             f"Snapshot: {clean(snapshot['generated_at'])} · Static review" + (" + external validation" if review.get("breachloom_validation") else ""), ""]
    external = review.get("breachloom_validation") or {}
    confirmed_findings = [finding for finding in external.get("findings", [])
                          if finding.get("status") == "confirmed"]
    if audience != "chat" and confirmed_findings:
        lines.extend(["## Confirmed runtime vulnerabilities", "",
                      f"Breachloom reports {len(confirmed_findings)} confirmed finding{'s' if len(confirmed_findings) != 1 else ''} in its {clean(external.get('audit_status'))} audit. Status is source-reported; a vulnerability type shown here may come from local review.", ""])
        for finding in confirmed_findings:
            manual = review.get("manual_runtime_review") or {}
            classification = ((manual.get("classification") if manual.get("finding_id") == finding.get("id")
                               else None) or finding.get("classification"))
            label = f"{clean(classification)} · " if classification else ""
            lines.append(f"### {clean(finding.get('severity', 'unknown').capitalize())} · {label}{clean(finding['title'])}")
            lines.append("")
            if audience == "technical":
                if finding.get("locations"):
                    lines.append(f"Affected: {clean(', '.join(finding['locations']))}.")
                if finding.get("description"):
                    lines.append(f"Observed: {clean(finding['description'])}")
            if finding.get("impact"):
                lines.append(f"Impact: {clean(finding['impact'])}")
            if audience == "technical" and finding.get("remediation"):
                lines.append(f"Fix: {clean(finding['remediation'])}")
            lines.append("")
    lines.extend([clean(review["executive_summary"]), "",
                  "Raw scanner severity: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), ""])
    if audience == "chat":
        lines = [f"# Security review — {clean(snapshot['project'])}", "",
                 f"Snapshot: {clean(snapshot['generated_at'])}", ""]
        queue = []
        threat = review.get("threat_model") or {}
        traces = {row["idea_index"]: row for row in (threat.get("source_trace") or {}).get("traces", [])}
        external = review.get("breachloom_validation")
        if external:
            confirmed = sum(f.get("status") == "confirmed" for f in external["findings"])
            proposed = sum(f.get("status") == "proposed" for f in external["findings"])
            outcome = (external.get("audit_outcome") or "outcome pending").replace("_", " ")
            lines.append(f"Breachloom: {clean(external['audit_status'])} ({clean(outcome)}); {confirmed} confirmed and {proposed} proposed findings. Runtime statuses are source-reported.")
            lines.append("")
            for finding in external["findings"]:
                manual = review.get("manual_runtime_review") or {}
                classification = ((manual.get("classification") if manual.get("finding_id") == finding.get("id")
                                   else None) or finding.get("classification"))
                label = f"{clean(classification)} · " if classification else ""
                item = f"**Runtime {clean(finding['status'])} · {clean(finding.get('severity') or 'severity unknown')}** — {label}{brief(finding['title'], 120)}."
                if finding.get("description"):
                    item += f" {brief(finding['description'], 220, sentence=True)}"
                if finding.get("impact"):
                    item += f" Impact: {brief(finding['impact'], 180, sentence=True)}"
                queue.append(item)
        for case in source_cases:
            path = case.get("entry_to_effect")
            if isinstance(path, list):
                first = str(path[0]) if path else "source path not recorded"
                path = first + (f" (+{len(path)-1} steps)" if len(path) > 1 else "")
            next_test = (case.get("next_test") or case.get("next_validation")
                         or case.get("validation_step") or "Trace the source path and validate the condition")
            queue.append(f"**{clean(case['id'])} · source-supported candidate, runtime unverified** — "
                         f"{brief(case.get('title'), 170)} Entry: {brief(path, 125)} "
                         f"Next test: {brief(next_test, 230, sentence=True)}")
        for index, idea in enumerate((threat.get("agent_analysis") or {}).get("attack_ideas", [])):
            note = hypothesis_triage.get(index, {})
            if external and note.get("status") == "externally_confirmed":
                continue
            trace = traces.get(index)
            trace_label = (f" Source trace: {clean(trace['assessment'].replace('_', ' '))}, "
                           f"{len(trace['references'])} checked lines." if trace else "")
            triage = f" Local triage: {clean(note['status'].replace('_', ' '))}." if note.get("status") else ""
            queue.append(f"**H{index+1} · unverified** — "
                         f"{brief(idea.get('statement'), 200)} Check: "
                         f"{brief(note.get('next_check') or idea.get('validation_step'), 160)}{triage}{trace_label}")
        for lead in review.get("analog_hypotheses", []):
            queue.append(f"**{clean(lead['id'])} · comparable-product lead** — "
                         f"{brief(lead.get('question') or next((value for key, value in lead.items() if key.endswith('_question')), ''), 180)} "
                         f"Source: {clean(lead['source_product'])} {clean(lead['source_id'])}.")
        for finding in pending_scanner:
            queue.append(f"**{clean(finding['id'])} · unverified {clean(finding['severity'])}** — "
                         f"{brief(finding['title'], 140)} Check: {brief(finding['validation_step'], 150)}")
        lines.extend(["## Priority queue", ""])
        lines.extend(f"- {item}" for item in queue[:5])
        if not queue:
            lines.append("No validated findings or queued static leads.")
        lines.extend(["", "## Coverage and limits", ""])
        scope = review.get("scope") or {}
        specs = review.get("api_specs") or {}
        parts = [f"{len(scanner_findings)} raw scanner signals ({dismissed_scanner} source-dismissed; {len(pending_scanner)} pending triage)"]
        hypothesis_count = len((threat.get('agent_analysis') or {}).get('attack_ideas', []))
        if hypothesis_count:
            parts.append(f"{hypothesis_count} source hypotheses")
        if audit or review.get("audit_addenda"):
            parts.append(f"{len(source_cases)} source-supported candidates; {len(confirmed_findings)} runtime-confirmed")
            addenda = review.get("audit_addenda") or []
            latest = next((item.get("coverage") or {} for item in reversed(addenda)
                           if isinstance((item.get("coverage") or {}).get("areas_discovered"), int)), None)
            coverage = latest or (audit.get("coverage") or {})
            areas = coverage.get("areas_discovered")
            paths = coverage.get("source_files") or coverage.get("source_files_in_scope")
            if latest and not paths:
                paths = next((item.get("source_files") for item in reversed(addenda)
                              if item.get("coverage") == latest), None)
            observed = coverage.get("source_paths_read", coverage.get("source_paths_mentioned_in_sandbox", 0))
            if isinstance(areas, int):
                parts.append(f"latest Agent run sampled {coverage.get('areas_touched', 0)}/{areas} areas and observed {observed}/{paths or 'unknown'} source paths")
            else:
                parts.append(f"Agent source review sampled {coverage.get('areas_touched', 0)} areas and observed {observed} paths; total areas unknown")
        if specs.get("files"):
            operations = len(specs.get("operations", []))
            parts.append(f"{len(specs['files'])} API contract {'file' if len(specs['files']) == 1 else 'files'} with {operations} {'operation' if operations == 1 else 'operations'}")
        if scope.get("unreadable_files"):
            parts.append(f"{scope['unreadable_files']} unreadable files")
        if review.get("scanner_execution_addenda"):
            latest_run = review["scanner_execution_addenda"][-1].get("scanner_execution") or {}
            rows = latest_run.get("scanner_scopes") or []
            valid = sum(row.get("state") in ("completed", "nonzero_exit")
                and row.get("json_valid") is True for row in rows if isinstance(row, dict))
            failed_codeql = [row for row in rows if isinstance(row, dict)
                and row.get("tool") == "codeql" and row.get("state") not in
                ("completed", "skipped_budget")]
            detail = (f"; CodeQL {failed_codeql[0].get('language')} {failed_codeql[0].get('state')}"
                if failed_codeql else "")
            parts.append(f"latest pinned static rerun {valid}/{len(rows)} valid scanner scopes{detail}")
        focused = review.get("research", {}).get("targeted_refreshes", [])
        accepted = sum(run.get("context", {}).get("accepted", 0) for run in focused)
        if accepted:
            parts.append(f"{accepted} Context-checked public write-ups")
        lines.append("; ".join(parts) + ".")
        next_steps = []
        if source_cases:
            next_steps.append("validate the top candidates in an isolated test")
        if audit or review.get("audit_addenda"):
            next_steps.append("continue source review of untouched areas")
        if (review.get("scanner_execution") or {}).get("state") == "partial":
            next_steps.append("retry incomplete scanner scopes")
        if next_steps:
            lines.append("Next: " + "; ".join(next_steps) + ".")
        areas = [area["path"] for area in review.get("repository_areas", [])
                 if "not presumed" in area.get("live_target_relation", "")]
        if areas:
            lines.append(f"{clean(', '.join(areas))} was reviewed as repository content; deployment on the target is unverified.")
        lines.append("The technical report and partner JSON retain the full evidence, source traces, and omitted queue items.")
        return "\n".join(lines) + "\n"
    scope = review["scope"]
    lines.extend(["## Scope and coverage", "",
                  f"{scope['source_files_checked']} files checked; {scope['files_parsed']} parsed; {scope['unreadable_files']} unreadable. "
                  f"{len(scope['imported_reports'])} scanner reports imported. Runtime testing: {review['coverage']['runtime']['state']}.", ""])
    if audit:
        coverage = audit.get("coverage") or {}
        validation = audit.get("validation") or {}
        observed = coverage.get("source_paths_read", coverage.get("source_paths_mentioned_in_sandbox", 0))
        open_gaps = len(audit.get("uncovered_areas") or []) + sum(
            len(area.get("gaps") or []) for area in audit.get("areas") or [])
        lines.extend(["## Perplexity source audit", "",
            f"Wave {audit.get('wave', 0)} · {clean(audit.get('state'))}. "
            f"Observed {observed}/{coverage.get('source_files_in_scope', 0)} source paths; "
            f"touched {coverage.get('areas_touched', 0)} areas" +
            (f" of {coverage['areas_discovered']} discovered" if isinstance(coverage.get('areas_discovered'), int) else "; repository-wide total not enumerated") + "; " +
            f"{open_gaps} open coverage gaps. "
            f"Validation: {clean(validation.get('engine') or 'none')} / {clean(validation.get('state') or 'not run')}.", ""])
        for extra in review.get("audit_addenda") or []:
            c = extra.get("coverage") or {}
            lines.extend([f"Additional Agent run: {c.get('areas_touched', 0)}/{c.get('areas_discovered', 'unknown')} areas sampled; "
                f"{c.get('source_paths_mentioned_in_sandbox', 0)}/{extra.get('source_files', 'unknown')} paths observed. "
                "Its coverage is tracked separately.", ""])
        if source_cases:
            lines.extend(["### Source-supported candidates", "",
                "These survived a separate source challenge and still require runtime validation.", ""])
            for case in source_cases:
                refs = ", ".join(f"{ref.get('path')}:{ref.get('line')}" for ref in case.get("references", [])[:5])
                path = case.get("entry_to_effect")
                if not refs and isinstance(path, list):
                    refs = str(path[0]) if path else ""
                elif not refs and isinstance(path, str):
                    refs = path
                next_test = (case.get("next_test") or case.get("next_validation")
                             or case.get("validation_step") or "Trace and validate the source path")
                lines.append(f"- **{clean(case['id'])} · {clean(case.get('severity') or 'unknown')}** — {clean(case['title'])}. "
                    f"Source: {brief(refs, 240)}. Next test: {clean(next_test)}")
            lines.append("")
    if review.get("repository_areas"):
        lines.extend(["## Repository areas", "", "| Path | Purpose | Live target relation |", "| --- | --- | --- |"])
        for area in review["repository_areas"]:
            lines.append(f"| {clean(area['path'])} | {clean(area['purpose'])} | {clean(area['live_target_relation'])} |")
        lines.append("")
    if review.get("analog_hypotheses"):
        lines.extend(["## Comparable-product test leads", "", "Public issues suggest checks; they are not findings in this project.", ""])
        for lead in review["analog_hypotheses"]:
            url = lead.get("source_url", "")
            source = clean(lead["source_product"] + " " + lead["source_id"])
            source = f"[{source}]({url})" if url.startswith("https://") else source
            question = lead.get('question') or next((value for key, value in lead.items() if key.endswith('_question')), '')
            lines.append(f"- {clean(lead['id'])} · {source}: {clean(question)} {clean(lead['source_review'])} Next check: {clean(lead['next_check'])}")
        lines.append("")
    if review.get("source_guard_checks"):
        lines.extend(["## Source guards to verify", "", "These controls were observed in source; their deployed behavior is untested.", ""])
        for check in review["source_guard_checks"]:
            lines.append(f"- {clean(check['title'])}: {clean(check['guard'])} Expected: {clean(check['expected_runtime_result'])} Code: {clean(', '.join(check['code_refs']))}.")
        lines.append("")
    if audience == "executive":
        threat = review.get("threat_model")
        if threat:
            analysis = threat.get("agent_analysis") or {}
            lines.extend(["## Static threat model", "",
                          f"{len(threat.get('entry_points', []))} route indicators and {len(threat.get('audit_cases', []))} route audit cases; "
                          f"{len(analysis.get('invariants', []))} proposed invariants and {len(analysis.get('attack_ideas', []))} unverified attack ideas. "
                          "The code review has not established runtime exploitability.", ""])
            if hypothesis_triage:
                lines.extend(["## Hypothesis triage", ""])
                for index, idea in enumerate(analysis.get("attack_ideas", [])):
                    note = hypothesis_triage.get(index)
                    if note:
                        lines.append(f"- H{index+1} · {clean(note['status'])}: {clean(idea['statement'])} {clean(note.get('reason'))}")
                lines.append("")
            traced = threat.get("source_trace", {}).get("traces", [])
            if traced:
                counts_by_state = {}
                for trace in traced:
                    counts_by_state[trace["assessment"]] = counts_by_state.get(trace["assessment"], 0) + 1
                lines.append("Agent source traces: " + ", ".join(f"{name.replace('_', ' ')} {count}" for name, count in sorted(counts_by_state.items())) + ". Their line quotes were checked locally; the interpretations remain unverified.")
                lines.append("")
        external = review.get("breachloom_validation")
        if external:
            confirmed = sum(f.get("status") == "confirmed" for f in external["findings"])
            proposed = sum(f.get("status") == "proposed" for f in external["findings"])
            lines.extend(["## External validation", "",
                          f"Breachloom audit {clean(external['audit_id'])} is {clean(external['audit_status'])}; confirmed: {confirmed}, proposed: {proposed}. Outcome: {clean(external.get('audit_outcome') or 'pending')}; {len(external.get('audit_limitations', []))} audit limitations. Cyberplexity did not independently reproduce them.", ""])
            lines.extend(["| Severity | Reported state | Impact |", "| --- | --- | --- |"])
            for finding in external["findings"]:
                lines.append(f"| {clean(finding.get('severity'))} | {clean(finding['status'])} | {clean(finding.get('impact') or 'Not supplied')} |")
            lines.append("")
        lines.extend(["## Priority queue", "",
                      "| Finding | Reported severity | Validation |", "| --- | --- | --- |"])
        for f in findings[:10]:
            dependency = next((e.get("dependency") for e in f.get("evidence", []) if e.get("dependency")), None)
            package = dependency.get("package") if isinstance(dependency, dict) else None
            label = (f"Dependency: {clean(package)}" if package else "Dependency signal") if f.get("category") == "sca" else "Code signal"
            lines.append(f"| {clean(f['id'])} · {label} | {clean(f['severity'])} | {clean(f['validation']['state'])} |")
        lines.extend(["", "## Next actions", ""])
        lines.extend(f"- {clean(a)}" for a in review["next_actions"])
    else:
        threat = review.get("threat_model") or {}
        focus_ids, focus_files = review_focus(threat)
        specs = review.get("api_specs")
        if specs:
            lines.extend(["## Repository API contracts", "",
                          f"{len(specs['files'])} files · {len(specs['operations'])} extracted operations. Route matches compare path shapes only.", ""])
            for file in specs["files"]:
                lines.append(f"- {clean(file.get('file'))} · {clean(file.get('format', 'unknown'))} · {clean(file.get('parse_state', 'unknown'))} · {file.get('operations', 0)} operations")
            lines.append("")
            operations = selected(specs["operations"], 25, focus_ids, focus_files)
            for op in operations:
                inputs = ", ".join(str(i.get("name") or i.get("message_type") or i.get("schema_ref") or "") for i in op.get("inputs", []))
                lines.append(f"- {clean(op['method'])} {clean(op['path'])} · {clean(op['file'])} · auth {clean(op['auth_declaration'])} · inputs {clean(inputs)} · {clean(op['match_state'])} · method {clean(op.get('method_assessment', 'unknown'))}")
            if len(specs["operations"]) > len(operations):
                lines.append(f"- {len(specs['operations'])-len(operations)} additional operations are in the JSON and dashboard; the examples above favor hypothesis evidence and security-relevant paths.")
            lines.append("")
        if threat:
            lines.extend(["## Threat model from local code queries", "",
                          f"{threat['engine']['scanned_files']} files scanned with {clean(threat['engine']['name'])}; "
                          f"{len(threat['entry_points'])} route indicators, {len(threat.get('inputs', []))} input indicators, {len(threat['role_model']['guard_indicators'])} role checks, "
                          f"{len(threat['data_assets'])} data access points, {len(threat['data_flows'])} input-to-sink paths.", "",
                          "Observed roles are partial; static paths require validation.", ""])
            shared = threat.get("shared_code_context")
            if shared:
                lines.extend([f"Perplexity received {shared['windows']} source windows ({shared['source_bytes']} bytes) and {shared['overview_chars']} README characters; {shared['omitted']} excerpts were omitted. Raw excerpts are absent from the trace.", ""])
            investigation = threat.get("repository_investigation")
            if investigation:
                lines.extend([f"Repository investigation: {clean(investigation.get('state'))}; {investigation.get('tool_calls', 0)} read-only calls, {investigation.get('shared_bytes', 0)} context bytes shared.",
                              clean(investigation.get("summary")), ""])
                for lead in investigation.get("leads", []):
                    lines.append(f"- Unverified source lead {clean(lead['path'])}:{lead['line']}: {clean(lead['question'])}")
            routes = selected(threat["entry_points"], 25, focus_ids, focus_files)
            for p in routes:
                lines.append(f"- Route {clean(p['route'])} · {clean(p['location']['file'])}:{p['location']['line']} · {clean(p['handler'])}")
            if len(threat["entry_points"]) > len(routes):
                lines.append(f"- {len(threat['entry_points'])-len(routes)} additional route indicators are in the JSON and dashboard.")
            input_counts = Counter(p.get("query_id") or "unknown" for p in threat.get("inputs", []))
            if input_counts:
                lines.append("Input indicators by query: " + ", ".join(f"{clean(name)} {count}" for name, count in input_counts.most_common(8)) + ".")
            focused_inputs = selected(threat.get("inputs", []), 12, focus_ids, focus_files)
            for p in focused_inputs:
                lines.append(f"- Input {clean(p['id'])} · {clean(p['location']['file'])}:{p['location']['line']} · {clean(p['query_id'])}")
            if len(threat.get("inputs", [])) > len(focused_inputs):
                lines.append(f"- {len(threat['inputs'])-len(focused_inputs)} additional input indicators are in the JSON and dashboard.")
            sink_counts = Counter(p.get("query_id") or "unknown" for p in threat.get("sinks", []))
            if sink_counts:
                lines.append("Sink indicators by query: " + ", ".join(f"{clean(name)} {count}" for name, count in sink_counts.most_common(8)) + ".")
            focused_sinks = selected(threat.get("sinks", []), 12, focus_ids, focus_files)
            for p in focused_sinks:
                lines.append(f"- Sink {clean(p['id'])} · {clean(p['location']['file'])}:{p['location']['line']} · {clean(p['query_id'])}")
            if len(threat.get("sinks", [])) > len(focused_sinks):
                lines.append(f"- {len(threat['sinks'])-len(focused_sinks)} additional sink indicators are in the JSON and dashboard.")
            for p in selected(threat["data_flows"], 20, focus_ids, focus_files):
                trace = p.get("flow_trace") or {}
                lines.append(f"- Path {clean(p['id'])}: {clean(trace.get('source'))} → {clean(trace.get('sink'))} · {clean(p['location']['file'])}:{p['location']['line']}")
            if len(threat["data_flows"]) > 20:
                lines.append(f"- {len(threat['data_flows'])-20} additional static paths are in the JSON and dashboard.")
            for p in selected(threat.get("query_observations", []), 20, focus_ids, focus_files):
                lines.append(f"- Query {clean(p['id'])}: {clean(p['message'])} · {clean(p['location']['file'])}:{p['location']['line']}")
            if len(threat.get("query_observations", [])) > 20:
                lines.append(f"- {len(threat['query_observations'])-20} additional query observations are in the JSON and dashboard.")
            query_plan = threat.get("agent_query_plan", {})
            if query_plan:
                lines.append(f"- Agent query execution: {clean(query_plan.get('execution'))}; {len(query_plan.get('queries', []))} selected queries. Suggested gaps are unverified.")
            for gap in query_plan.get("gaps", []):
                lines.append(f"- Suggested investigation gap: {clean(gap)}")
            for adjustment in query_plan.get("adjustments", []):
                lines.append(f"- Query adjustment: {clean(adjustment)}")
            if threat.get("audit_cases"):
                cases = selected(threat["audit_cases"], 25, focus_ids, focus_files)
                lines.extend(["", "### Route audit cases", "",
                              f"{len(cases)} selected cases of {len(threat['audit_cases'])}; selection favors cited hypotheses and observed static signals. A missing guard indicator is not evidence of missing authorization.", ""])
                for case in cases:
                    lines.append(f"- **{clean(case['id'])} · {clean(case['method'])} {clean(case['path'])}** — {clean(case['evidence_association'])}; {len(case['guard_ids'])} guard indicators, {len(case.get('input_ids', []))} input indicators, {len(case['flow_ids'])} static paths, {len(case.get('scanner_leads', []))} scanner leads.")
                    for idea in case["attack_ideas"]:
                        lines.append(f"  - {clean(idea['class'])}: {clean(idea['step'])}")
                    for lead in case.get("scanner_leads", []):
                        lines.append(f"  - Scanner lead {clean(lead['finding_id'])}: {clean(lead['association'])}; unverified.")
                    for unknown in case["unknowns"]:
                        lines.append(f"  - Unknown: {clean(unknown)}")
                if len(threat["audit_cases"]) > len(cases):
                    lines.append(f"- {len(threat['audit_cases'])-len(cases)} additional route cases are searchable in the JSON and dashboard.")
            analysis = threat.get("agent_analysis")
            if analysis:
                lines.extend(["", "### Audit hypotheses", "", clean(analysis["summary"]), ""])
                for item in analysis["invariants"]:
                    lines.append(f"- {clean(item['statement'])} [basis: {clean(', '.join(item['basis_ids']))}] — {clean(item['validation_step'])}")
                for index, item in enumerate(analysis["attack_ideas"]):
                    note = hypothesis_triage.get(index, {})
                    lines.append(f"- H{index+1} · {clean(note.get('status', 'needs validation'))}: {clean(item['statement'])} [basis: {clean(', '.join(item['basis_ids']))}] — {clean(note.get('next_check') or item['validation_step'])}")
                    if note.get("reason"):
                        lines.append(f"  - Source review: {clean(note['reason'])}")
            traced = threat.get("source_trace", {}).get("traces", [])
            if traced:
                lines.extend(["", "### Agent source traces", "",
                              "Line quotes were checked against the selected checkout. These are static interpretations, not runtime findings.", ""])
                for trace in traced:
                    lines.append(f"- H{trace['idea_index']+1} · {clean(trace['assessment'])} · {len(trace['references'])} checked lines, {trace['references_rejected']} rejected references. {clean(trace.get('assessment_reason'))}")
                    for field, label in (("flow", "Flow"), ("guard", "Guard"), ("bypass_condition", "Candidate condition"), ("next_check", "Next check")):
                        if trace.get(field):
                            lines.append(f"  - {label}: {clean(trace[field])}")
                    for ref in trace["references"]:
                        lines.append(f"  - {clean(ref['path'])}:{ref['line']} — {clean(ref['source_line'])}")
            lines.append("")
        external = review.get("breachloom_validation")
        if external:
            lines.extend(["## Breachloom validation", "",
                          f"Audit {clean(external['audit_id'])} · {clean(external['audit_status'])} · {clean(external.get('audit_outcome') or 'outcome pending')} · source-reported statuses · {'partial' if external['partial'] else 'complete'} export.", ""])
            for limitation in external.get("audit_limitations", []):
                lines.append(f"- Audit limit: {clean(limitation)}")
            for finding in external["findings"]:
                linked = ", ".join(finding.get("case_ids", []) + finding.get("signal_ids", [])) or "unlinked"
                lines.append(f"- {clean(finding['id'])} · {clean(finding['title'])} · {clean(finding['status'])} · source IDs {clean(linked)} · proof {'present' if finding['proof_present'] else 'not in export'}")
                if finding.get("description"):
                    lines.append(f"  - Observed: {clean(finding['description'])}")
                if finding.get("impact"):
                    lines.append(f"  - Impact: {clean(finding['impact'])}")
                if finding.get("remediation"):
                    lines.append(f"  - Remediation: {clean(finding['remediation'])}")
                manual = review.get("manual_runtime_review", {})
                if manual.get("finding_id") == finding["id"]:
                    lines.append(f"  - Manual source correlation: {clean(manual.get('source_path'))}. {clean(manual.get('exposure_limit'))} Link basis: {clean(manual.get('link_basis'))}.")
            lines.append("")
        lines.extend(["## Finding index", "", "| ID | Title | Severity | State | Location |", "| --- | --- | --- | --- | --- |"])
        for f in findings:
            loc = f["location"]
            lines.append(f"| {clean(f['id'])} | {clean(f['title'])} | {clean(f['severity'])} | {clean(f['validation']['state'])} | {clean(loc['file'])}:{loc['line']} |")
        for f in findings:
            lines.extend(["", f"## {clean(f['id'])} — {clean(f['title'])}", "",
                          f"Reported severity: {clean(f['reported_severity'])} · Validation: {clean(f['validation']['state'])} · Impact: {clean(f['impact'])}", "",
                          "Evidence:", ""])
            for e in f["evidence"]:
                loc=e["location"]
                lines.append(f"- {clean(e['id'])}: {clean(e['tool'])} / {clean(e['rule'])}, {clean(loc['file'])}:{loc['line']} — {clean(e['message'])}")
                if e.get("flow_steps"):
                    lines.append("  Static path: " + " → ".join(f"{clean(step.get('file'))}:{step.get('line')}" for step in e["flow_steps"]))
            lines.extend(["", f"Validation plan: {clean(f['validation_step'])}", "",
                          f"Remediation status: {clean(f['remediation'])}"])
        focused = review.get("research", {}).get("targeted_refreshes", [])
        if focused:
            lines.extend(["", "## Focused public write-up research", "",
                          "These disclosed cases and techniques suggest validation steps; they do not prove a finding in this project.", ""])
            for run in focused:
                lines.append("Queries: " + "; ".join(clean(q) for q in run.get("queries", [])))
                pages = [page for page in run.get("context", {}).get("pages", []) if page.get("accepted")]
                context = run.get("context", {})
                lines.append(f"Context accepted {len(pages)} of {context.get('candidates', len(context.get('pages', [])))} reviewed pages; {context.get('requested', 0)} fetched and {context.get('cache_hits', 0)} reused locally.")
                for page in pages[:6]:
                    url = page.get("source_url") or page.get("url", "")
                    label = clean(page.get("title") or url)
                    title = f"[{label}]({url})" if url.startswith("https://") else label
                    verification = (page.get("scores") or {}).get("verification")
                    score = f" · verification {verification:.2f}" if isinstance(verification, (float, int)) else ""
                    lines.append(f"- {title} · {clean(page.get('source_kind'))}{score}")
                lines.append("")
        local = review.get("research", {}).get("local_sources")
        if local:
            lines.extend(["", "## Local report research", "",
                          f"Query: {clean(local['query'])}", "",
                          "Retrieved passages are reference material, not finding proof.", ""])
            for hit in local["hits"]:
                page = f" · page {hit['page']}" if hit.get("page") else ""
                lines.extend([f"### {clean(hit['source'])}{page}", "",
                              f"Similarity: {hit['score']}", "", clean(hit['text']), ""])
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {clean(item)}" for item in review["limitations"])
    return "\n".join(lines) + "\n"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=pathlib.Path, help="Cyberplexity JSON output")
    parser.add_argument("--format", choices=["technical", "executive", "chat", "partner"], default="technical")
    args=parser.parse_args()
    review=json.loads(args.report.read_text())["security_review"]
    sys.stdout.write(render(review,args.format))


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError) as exc:
        print(f"security_views: {exc}", file=sys.stderr)
        sys.exit(2)
