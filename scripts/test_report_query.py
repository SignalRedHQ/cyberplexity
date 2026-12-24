#!/usr/bin/env python3
"""Contract tests for concise, drillable report views."""
import unittest

import report_query


class ReportQueryTests(unittest.TestCase):
    def test_chat_leads_with_latest_enumerated_agent_coverage(self):
        data = self.sample()
        data["security_review"]["audit_addenda"] = [{"execution_environment": "perplexity_agent_sandbox",
            "source_files": 40, "coverage": {"areas_discovered": 10, "areas_touched": 3,
                "source_paths_mentioned_in_sandbox": 6,
                "repository_paths_mentioned_in_sandbox": 12,
                "source_read_or_search_commands_executed": 20},
            "areas": [{"prefix": "src/new", "gaps": ["Check owner boundary"],
                "source_paths_mentioned_in_sandbox": ["src/new/route.py"],
                "source_read_or_search_commands": 1}],
            "areas_catalog": [{"prefix": "src/new", "priority_score": 20},
                {"prefix": "src/auth", "priority_score": 15},
                {"prefix": "src/routes", "priority_score": 10}],
            "api_events": [{"stage": "audit", "usage": {"cost": {"total_cost": 0.12}}},
                {"stage": "search"}]}]
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["coverage"]["latest_source_audit"]["areas_discovered"], 10)
        self.assertEqual(view["coverage"]["latest_source_audit"]["reported_api_cost_usd"], 0.12)
        self.assertEqual(view["coverage"]["latest_source_audit"]["api_cost_unreported_events"], 1)
        chat = report_query.markdown(view)
        self.assertLess(chat.index("Latest Agent source run"), chat.index("Earlier source run"))
        self.assertIn("1/10 areas sampled; 1 area path; 12 repository paths observed in Sandbox commands; inventory: 40 source files", chat)
        self.assertIn("20 source commands", chat)
        self.assertIn("Continue source-audit waves across 9 untouched areas", chat)
        self.assertIn("Ranked next: src/auth, src/routes", chat)

    def test_later_static_execution_is_separate_from_imported_scanner_signals(self):
        data = self.sample()
        data["security_review"]["scanner_execution_addenda"] = [{
            "response_id": "resp_1", "source_commit": "a" * 40,
            "scanner_execution": {"state": "partial", "scanner_scopes": [
                {"tool": "npm audit", "state": "nonzero_exit", "json_valid": True},
                {"tool": "codeql", "language": "javascript-typescript", "state": "analysis_failed"},
                {"tool": "snyk", "state": "missing_prerequisites"}]}}]
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["counts"]["scanner_signals"], 1)
        self.assertEqual(view["coverage"]["scanner_execution_addenda"][0]["valid_scopes"], 1)
        chat = report_query.markdown(view)
        self.assertIn("Latest pinned static rerun: 1/3 scanner scopes", chat)
        self.assertIn("codeql javascript-typescript: analysis\\_failed", chat)

    def test_supplemental_run_counts_review_wide_gaps(self):
        data = self.sample()
        data["security_review"]["audit_addenda"] = [{"execution_environment": "perplexity_computer_sandbox",
            "coverage": {"areas_touched": 1}, "areas": [{"prefix": "src/auth", "gaps": ["Read guard"]}],
            "uncovered_areas": ["Check unvisited routes"]}]
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["coverage"]["additional_source_audits"][0]["open_gap_records"], 2)
        self.assertIn("Earlier Computer run:", report_query.markdown(view))

    def test_duplicate_records_are_retrievable_but_omitted_from_open_counts(self):
        data = self.sample()
        run = data["security_review"]["perplexity_audit"]
        run["unresolved_hypotheses"] = [{"id": "D1", "title": "Repeated entry",
            "state": "duplicate_candidate", "duplicate_of": "P-1"}]
        args = (data, "cyberplexity-report", "hash")
        result = report_query.summary(*args, 8)
        self.assertEqual(result["counts"]["duplicate_candidates"], 1)
        self.assertEqual(result["counts"]["unresolved_hypotheses"], 0)
        self.assertEqual(result["open_ideas"], [])
        self.assertNotIn("Repeated entry", str(report_query.query(*args, "priorities", limit=8)))
        self.assertEqual(report_query.query(*args, "record", "hypothesis:D1")["duplicate_of"], "P-1")

    def test_comparison_evidence_distinguishes_collected_material_from_conclusions(self):
        data = self.sample()
        review = data["security_review"]
        review["coverage"] = {"historical_fix_review": {"state": "complete",
            "fixes_in_current_source": 2, "fixes_source_reviewed": 1}}
        review["analog_hypotheses"] = [{"id": "A1"}]
        review["audit_addenda"] = [{"analogy_leads": [{"title": "Example"}]}]
        review["perplexity_audit"]["api_events"] = [{"stage": "tracker:search", "status": code}
            for code in (200, 429)]
        cov = report_query.query(data, "cyberplexity-report", "hash", "coverage")
        evidence = cov["comparison_evidence"]
        self.assertEqual(evidence["patches"]["with_source_check"], 1)
        self.assertEqual(evidence["patches"]["patch_completeness"], "not_established")
        self.assertEqual(evidence["tracker"]["successful_requests"], 1)
        self.assertEqual(evidence["tracker"]["recorded_requests"], 2)
        self.assertEqual(evidence["comparable_projects"]["recorded_hypotheses"], 1)
        self.assertEqual(evidence["comparable_projects"]["equivalence"], "not_established")
        extra = cov["additional_source_audits"][0]["comparison_evidence"]
        self.assertEqual(extra["comparable_projects"]["recorded_references"], 1)
        self.assertIsNone(extra["patches"]["diffs"])

    def test_coverage_reports_saved_counts_without_upgrading_verdicts(self):
        data = self.sample()
        data["security_review"]["coverage"] = {
            "historical_fix_review": {"state": "complete", "fixes_in_current_source": 3,
                "fixes_bypass_checked": 2, "fixes_similar_paths_checked": 1, "fixes_both_checks_complete": 1},
            "cross_project_equivalence": {"assessments": 2, "unknown": 1, "equivalent_found": 1},
            "scanner_findings": {"triaged": 1, "total": 1, "complete": True}}
        result = report_query.summary(data, "cyberplexity-report", "hash", 5)
        evidence = result["coverage"]["comparison_evidence"]
        self.assertEqual(evidence["patches"]["both_checks"], 1)
        self.assertEqual(evidence["patches"]["patch_completeness"], "not_established")
        self.assertEqual(evidence["comparable_projects"]["equivalent_found"], 1)
        self.assertEqual(evidence["scanner_triage"]["triaged"], 1)
        chat = report_query.markdown(result)
        self.assertIn("Decider scored 1/1", chat)
        self.assertNotIn("pending triage", chat)
        self.assertIn("1/3 earlier fixes", chat)
        self.assertIn("Cross-project assessments recorded: 2", chat)

    def sample(self):
        return {"schema_version": 8, "security_review": {
            "snapshot": {"project": "demo"}, "findings": [
                {"id": "P-1", "category": "perplexity_source_audit", "title": "Access path", "severity": "medium",
                    "validation_step": "Test two roles", "location": {"file": "app.py", "line": 4}},
                {"id": "S-1", "category": "sca", "title": "Old package", "severity": "high",
                    "validation_step": "Check reachability"}],
            "breachloom_validation": {"findings": [{"id": "B-1", "status": "confirmed", "title": "Admin SSRF",
                "severity": "medium", "impact": "Request to internal service",
                "remediation": "Restrict outbound destinations"}]},
            "perplexity_audit": {"state": "paused_request_budget", "wave": 2,
                "coverage": {"areas_touched": 1, "areas_discovered": 5, "source_paths_read": 2,
                    "source_files_in_scope": 20, "runtime_validation": "not_run"},
                "areas": [{"prefix": "src/auth", "gaps": ["Check guard"]}],
                "source_supported_candidates": [{"id": "P-1", "title": "Access path", "severity": "medium",
                    "next_test": "Test two roles", "references": [{"path": "app.py", "line": 4}]}],
                "unresolved_hypotheses": []}},
            "a/b": [{"x": 1}, {"x": 2}]}

    def test_priorities_separate_runtime_source_and_scanner(self):
        result = report_query.summary(self.sample(), "cyberplexity-report", "a" * 64, 5)
        self.assertEqual(result["counts"]["source_candidates"], 1)
        self.assertEqual(result["counts"]["scanner_signals"], 1)
        self.assertEqual([row["category"] for row in result["priorities"][:3]],
            ["runtime_confirmed", "source_candidate", "scanner_signal"])
        self.assertEqual(result["coverage"]["untouched_areas_count"], 4)
        self.assertEqual(result["next_actions"][0]["record_id"], "B-1")

    def test_chat_names_recent_unresolved_idea_separately_from_candidates(self):
        data = self.sample()
        data["security_review"]["perplexity_audit"]["unresolved_hypotheses"] = [{
            "id": "H-1", "title": "Unproven outbound path", "next_test": "Read the writer",
            "followup": {"wave": 3, "assessment": "No cross-actor boundary established"}}]
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        chat = report_query.markdown(view)
        self.assertIn("## Open ideas", chat)
        self.assertIn("hypothesis:H-1 · unresolved", chat)
        self.assertIn("No cross-actor boundary established", chat)
        self.assertLess(chat.index("source:P-1"), chat.index("hypothesis:H-1"))

    def test_open_ideas_use_latest_action_and_disclose_view_limit(self):
        data = self.sample()
        data["security_review"]["perplexity_audit"]["unresolved_hypotheses"] = [
            {"id": f"H-{n}", "title": f"Idea {n}", "next_test": "Old source read",
                "followup": {"wave": n, "assessment": f"Assessment {n}",
                    "next_test": f"Next check {n}"}} for n in range(3)]
        view = report_query.summary(data, "cyberplexity-report", "hash", 2)
        chat = report_query.markdown(view)
        self.assertEqual(view["open_ideas_total"], 3)
        self.assertIn("## Open ideas (showing 2 of 3)", chat)
        self.assertIn("Next check 2", chat)
        self.assertNotIn("Old source read", chat)
        self.assertNotIn("hypothesis:H-0", chat)

    def test_source_dismissed_scanner_remains_queryable_but_is_not_a_priority(self):
        data = self.sample()
        data["security_review"]["findings"][1]["triage"] = {
            "disposition": "dismissed_after_source_review", "reason": "Pinned source guard"}
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual((view["counts"]["scanner_signals"], view["counts"]["scanner_dismissed"],
            view["counts"]["scanner_pending"]), (1, 1, 0))
        self.assertFalse(any(row["category"] == "scanner_signal" for row in view["priorities"]))
        self.assertFalse(any("scanner signals need triage" in row["why"] for row in view["next_actions"]))
        self.assertEqual(report_query.query(data, "cyberplexity-report", "hash", "record", "scanner:S-1")["triage"]["disposition"],
            "dismissed_after_source_review")

    def test_imported_scanner_paths_are_separate_from_threat_query_paths(self):
        data = self.sample()
        data["security_scanners"] = {"findings": [
            {"tool": "codeql", "flow_steps": [{"file": "a.ts", "line": 1}]},
            {"tool": "codeql", "flow_steps": []}]}
        data["security_review"]["threat_model"] = {"data_flows": [],
            "engine": {"name": "semgrep", "error_count": 0},
            "entry_points": [], "inputs": [], "role_model": {"guard_indicators": []},
            "sinks": []}
        data["security_review"]["scope"] = {"source_files_checked": 2,
            "files_parsed": 2, "unreadable_files": 0}
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["coverage"]["scanner_path_signals"], 1)
        rendered = report_query.markdown(view)
        self.assertIn("0 paths from bundled threat queries", rendered)
        self.assertIn("Imported scanners recorded 1 path signal", rendered)

    def test_record_and_area_drill_down(self):
        data = self.sample()
        self.assertEqual(report_query.query(data, "cyberplexity-report", "hash", "record", "P-1")["next_test"],
            "Test two roles")
        self.assertEqual(report_query.query(data, "cyberplexity-report", "hash", "area", "src/auth")[0]["gaps"],
            ["Check guard"])

    def test_record_selector_prevents_cross_source_collision(self):
        data = self.sample()
        data["security_review"]["breachloom_validation"]["findings"][0]["id"] = "P-1"
        with self.assertRaisesRegex(ValueError, "Ambiguous record ID"):
            report_query.query(data, "cyberplexity-report", "hash", "record", "P-1")
        self.assertEqual(report_query.query(data, "cyberplexity-report", "hash", "record",
            "source:P-1")["next_test"], "Test two roles")

    def test_json_pointer_unescapes_and_paginates(self):
        self.assertEqual(report_query.query(self.sample(), "cyberplexity-report", "hash", "pointer",
            pointer="/a~1b", limit=1, offset=1), [{"x": 2}])

    def test_cloud_ledger_is_supported_without_inventing_runtime_findings(self):
        ledger = {"schema_version": "perplexity-cloud-audit-v1", "repo": "owner/repo",
            "status": "wave_complete_continue_available", "wave": 1, "source_files": 20,
            "areas_catalog": [{"prefix": "src"}], "areas": [{"prefix": "src", "gaps": ["Run tests"]}],
            "coverage": {"areas_touched": 1, "areas_discovered": 1,
                "source_paths_mentioned_in_sandbox": 0, "source_files": 20},
            "source_supported_candidates": [], "unresolved_hypotheses": []}
        result = report_query.summary(ledger, "perplexity-cloud-audit", "hash", 5)
        self.assertEqual(result["counts"]["runtime_confirmed"], 0)
        self.assertIn("Sandbox source commands", result["coverage"]["path_count_meaning"])
        self.assertEqual(result["next_actions"][0]["area"], "src")

    def test_inferred_routes_are_not_counted_as_api_contracts(self):
        review = {"api_specs": {"files": [
            {"file": "server.go", "format": "inferred_rpc_routes"},
            {"file": "openapi.yaml", "format": "openapi"}],
            "operations": [{"path": "/a"}]}}
        static = report_query.static_analysis(review)
        self.assertEqual(static["api_contract_files"], 1)
        self.assertEqual(static["api_inferred_route_files"], 1)

    def test_prioritized_handoff_hypotheses_are_queryable(self):
        data = {"security_review": {"hypothesis_registry": [
            {"id": "H-2", "priority": 2, "claim": "Check market ownership", "next_check": "Compare users"},
            {"id": "H-1", "priority": 1, "claim": "Check example claim", "next_check": "Compare records"},
            {"id": "H-3", "priority": 1, "status": "source_supported_runtime_unverified",
                "claim": "Already a source candidate"}]}}
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["open_ideas"][0]["id"], "H-1")
        self.assertEqual(view["open_ideas"][0]["next_check"], "Compare records")
        self.assertEqual(view["counts"]["unresolved_hypotheses"], 2)

    def test_external_scanner_triage_is_visible_without_promoting_alerts(self):
        data = {"security_review": {"scanner_triage": {"runs": [
            {"tool": "codeql", "raw_alerts": 8}]}}}
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["counts"]["scanner_signals"], 0)
        self.assertEqual(view["counts"]["external_scanner_raw_alerts"], 8)
        self.assertIn("not verified findings", report_query.markdown(view))

    def test_computer_ledger_preserves_candidates_and_unknown_repository_coverage(self):
        ledger = {"ledger_version": "cyberplexity-task-ledger-v1",
            "target": {"repo": "owner/repo"},
            "baseline_projection": {"inventory": "100 files inventoried; 80 checked; 70 parsed; 10 text-only; 20 incomplete analyses",
                "indicators": {"entry_points": 2, "inputs": 3, "role_guards": 1,
                    "sinks": 2, "traced_flows": 0}, "api_specs": {"files": [], "operations": 0}},
            "scanner_execution": {"semgrep": {"error_count": 1},
                "pnpm_audit": {"runs": [{"lockfile": "pnpm-lock.yaml", "exit_code": 1,
                    "json_valid": False, "gap": "empty output"}]}},
            "scanner_signals": {"count": 4}, "budgets": {"runtime_validation": "not_performed"},
            "waves": [{"wave": 1, "areas": [{"id": "W1", "paths_read": [{"path": "src/a.ts"}]}]}],
            "findings": {"confirmed_runtime": [], "source_supported_candidates": [
                {"id": "C1", "title": "Candidate", "severity": "medium (conditional)",
                    "next_validation": "Test two organizations"}], "unresolved_hypotheses": []},
            "uncovered_areas": ["Check other routes"]}
        view = report_query.summary(ledger, "perplexity-computer-ledger", "hash", 5)
        self.assertEqual(view["project"], "owner/repo")
        self.assertEqual(view["counts"]["source_candidates"], 1)
        self.assertEqual(view["counts"]["scanner_signals"], 4)
        self.assertIsNone(view["coverage"]["areas_discovered"])
        self.assertEqual(view["coverage"]["open_gap_records"], 1)
        self.assertEqual(view["priorities"][0]["next_check"], "Test two organizations")
        self.assertIn("repository-wide area count not enumerated", report_query.markdown(view))
        self.assertEqual(report_query.query(ledger, "perplexity-computer-ledger", "hash",
            "area", "W1")[0]["id"], "W1")

    def test_qualified_severity_and_recovered_lockfile(self):
        ledger = {"ledger_version": "cyberplexity-task-ledger-v1",
            "target": {"repo": "owner/repo"},
            "findings": {"confirmed_runtime": [], "unresolved_hypotheses": [],
                "source_supported_candidates": [
                    {"id": "C1", "title": "Tenant issue", "severity": "low (medium if multi tenant)",
                        "next_validation": "Test multi tenant"},
                    {"id": "C3", "title": "Webhook issue", "severity": "low-medium (conditional)",
                        "next_validation": "Test webhook"}]},
            "scanner_execution": {"pnpm_audit": {"runs": [{"lockfile": "platform/pnpm-lock.yaml",
                "exit_code": 1, "json_valid": False, "gap": "empty output"}]}},
            "followup_1": {"pnpm_audit_retry": {"valid_json": True, "result": "24 advisories"}}}
        view = report_query.summary(ledger, "perplexity-computer-ledger", "hash", 5)
        self.assertEqual(view["priorities"][0]["id"], "C3")
        self.assertEqual(view["coverage"]["scanner_execution"]["scanner_scopes"][0]["state"],
            "recovered_on_retry")

    def test_combined_computer_path_count_does_not_claim_command_verification(self):
        report = self.sample()
        audit = report["security_review"]["perplexity_audit"]
        audit["execution_environment"] = "perplexity_computer_sandbox"
        audit["coverage"].pop("source_paths_read", None)
        audit["coverage"]["source_paths_mentioned_in_sandbox"] = 3
        view = report_query.summary(report, "cyberplexity-report", "hash", 5)
        self.assertIn("Computer ledger", view["coverage"]["path_count_meaning"])

    def test_failed_area_is_attempted_not_sampled(self):
        ledger = {"schema_version": "perplexity-cloud-audit-v1", "repo": "owner/repo",
            "areas_catalog": [{"prefix": "src"}], "areas": [{"prefix": "src", "state": "failed",
                "gaps": ["Sandbox checkout failed"]}], "coverage": {"areas_touched": 1,
                "areas_discovered": 1}, "source_supported_candidates": [], "unresolved_hypotheses": []}
        result = report_query.summary(ledger, "perplexity-cloud-audit", "hash", 5)
        self.assertEqual(result["coverage"]["areas_attempted"], 1)
        self.assertEqual(result["coverage"]["areas_touched"], 0)
        self.assertEqual(result["coverage"]["untouched_areas_count"], 1)

    def test_not_started_area_is_not_attempted(self):
        ledger = {"schema_version": "perplexity-cloud-audit-v1", "repo": "owner/repo",
            "areas_catalog": [{"prefix": "src"}], "areas": [{"prefix": "src", "state": "not_started"}],
            "coverage": {"areas_discovered": 1}, "source_supported_candidates": [],
            "unresolved_hypotheses": []}
        result = report_query.summary(ledger, "perplexity-cloud-audit", "hash", 5)
        self.assertEqual(result["coverage"]["areas_attempted"], 0)
        self.assertEqual(result["coverage"]["areas_touched"], 0)

    def test_area_total_below_sampled_count_is_unknown(self):
        ledger = {"schema_version": "perplexity-cloud-audit-v1", "repo": "owner/repo",
            "areas": [{"prefix": "src", "state": "sampled_with_gaps", "gaps": []}],
            "coverage": {"areas_discovered": 0}, "source_supported_candidates": [],
            "unresolved_hypotheses": []}
        result = report_query.summary(ledger, "perplexity-cloud-audit", "hash", 5)
        self.assertIsNone(result["coverage"]["areas_discovered"])
        self.assertIsNone(result["coverage"]["untouched_areas_count"])

    def test_resolved_gap_is_reported_separately(self):
        data = self.sample()
        audit = data["security_review"]["perplexity_audit"]
        audit["resolved_coverage_gaps"] = [{"gap": "Cargo.lock not audited",
            "resolution": "RustSec report imported"}]
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["coverage"]["resolved_gap_records"], 1)
        self.assertIn("resolved by later evidence", report_query.markdown(view))

    def test_generated_ideas_have_unique_drill_down_selectors(self):
        data = self.sample()
        review = data["security_review"]
        review["perplexity_audit"]["unresolved_hypotheses"] = [{"id": "H1", "title": "Stored"}]
        review["threat_model"] = {"agent_analysis": {"attack_ideas": [{"statement": "Generated"}]}}
        cards = report_query.query(data, "cyberplexity-report", "hash", "priorities", limit=10)
        selectors = [row["selector"] for row in cards if row["category"] == "hypothesis"]
        self.assertEqual(selectors, ["hypothesis:H1", "hypothesis:H2"])
        self.assertEqual(report_query.query(data, "cyberplexity-report", "hash", "record",
            "hypothesis:H2")["title"], "Generated")

    def test_chat_escapes_literal_html_in_titles(self):
        data = self.sample()
        data["security_review"]["perplexity_audit"]["source_supported_candidates"][0]["title"] = "Use <em>text</em>"
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        rendered = report_query.markdown(view)
        self.assertIn("Use &lt;em&gt;text&lt;/em&gt;", rendered)
        self.assertNotIn("Use <em>text</em>", rendered)

    def test_chat_names_scanner_execution_and_missing_prerequisites(self):
        data = self.sample()
        data["security_review"]["scanner_execution"] = {"scanner_scopes": [
            {"tool": "pnpm audit", "lockfile": "packages/ui/pnpm-lock.yaml", "state": "completed"},
            {"tool": "codeql", "language": "javascript-typescript", "state": "missing_tool",
                "reason": "CodeQL bundle was not installed in this sandbox"},
            {"tool": "snyk", "state": "missing_credentials", "reason": "SNYK_TOKEN unavailable"}]}
        rendered = report_query.markdown(report_query.summary(
            data, "cyberplexity-report", "hash", 5))
        self.assertIn("Scanner execution scope:", rendered)
        self.assertIn("codeql: javascript-typescript (missing tool", rendered)
        self.assertIn("snyk: run scope not supplied (missing credentials", rendered)
        self.assertNotIn("Dependency audit scope:", rendered)

    def test_chat_marks_parsed_scanner_import_with_unknown_execution(self):
        data = self.sample()
        data["security_review"]["scanner_execution"] = {"scanner_scopes": [{
            "tool": "semgrep", "state": "execution_unknown", "json_valid": True,
            "results_count": 1, "tool_version": "1.189.0"}]}
        rendered = report_query.markdown(report_query.summary(
            data, "cyberplexity-report", "hash", 5))
        self.assertIn("1 parsed import has unknown run status", rendered)
        self.assertIn("semgrep: run scope not supplied (run status unknown; valid JSON; version 1.189.0)", rendered)

    def test_chat_receipts_keep_exit_code_and_clean_scanner_message(self):
        data = self.sample()
        data["security_review"]["scanner_execution"] = {"scanner_scopes": [{
            "tool": "npm-audit", "state": "nonzero_exit", "exit_code": 1,
            "json_valid": True, "scope": "package-lock.json",
            "receipt_origin": "operator_supplied_unverified"}]}
        data["security_review"]["findings"] = [{"id":"S-1","title":
            "Depends on a [user-provided value](1).", "severity":"high",
            "category":"sast","location":{"file":"app.py","line":1},
            "evidence":[],"validation":{"state":"not_tested"}}]
        rendered = report_query.markdown(report_query.summary(
            data, "cyberplexity-report", "hash", 5))
        self.assertIn("nonzero exit 1; valid JSON; operator-supplied receipt", rendered)
        self.assertNotIn("\\[user-provided value\\](1)", rendered)
        self.assertNotIn("user-provided value..", rendered)

    def test_chat_keeps_completed_codeql_visible_with_other_scopes(self):
        data = self.sample()
        data["security_review"]["scanner_execution"] = {"scanner_scopes": [
            {"tool": "npm audit", "state": "nonzero_exit", "json_valid": True},
            {"tool": "pnpm audit", "state": "nonzero_exit", "json_valid": True},
            {"tool": "codeql", "language": "python", "state": "missing_tool"},
            {"tool": "snyk", "state": "missing_tool"},
            {"tool": "cargo audit", "state": "nonzero_exit", "json_valid": True},
            {"tool": "cargo audit", "state": "nonzero_exit", "json_valid": True},
            {"tool": "codeql", "language": "javascript-typescript", "state": "completed",
                "json_valid": True}]}
        rendered = report_query.markdown(report_query.summary(
            data, "cyberplexity-report", "hash", 5))
        self.assertIn("codeql: javascript-typescript (completed; valid JSON)", rendered)
        self.assertIn("codeql: python (missing tool)", rendered)

    def test_static_baseline_shows_real_coverage_without_inventing_area_waves(self):
        data = {"schema_version": 8, "project": "demo",
            "inventory": {"source_files": 100}, "summary": {"text_only_files": 10},
            "security_review": {
            "scope": {"source_files_checked": 90, "files_parsed": 80, "unreadable_files": 10},
            "coverage": {"source": {"checked": 90, "parsed": 80, "unreadable": 10},
                "runtime": {"state": "not_performed"}},
            "threat_model": {"state": "incomplete", "engine": {"name": "semgrep",
                "error_count": 2, "errors": ["parse a", "parse b"]},
                "entry_points": [{"id": "E1"}], "inputs": [{"id": "I1"}],
                "role_model": {"guard_indicators": []}, "sinks": [{"id": "S1"}],
                "data_flows": []},
            "api_specs": {"files": [{"path": "openapi.yaml"}], "operations": [{"id": "GET /a"}]},
            "findings": [], "next_actions": ["Generic recommendation"]}}
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["coverage"]["area_sampling_state"], "not_run")
        self.assertIsNone(view["coverage"]["untouched_areas_count"])
        self.assertEqual(view["coverage"]["static_analysis"]["engine_errors"], 2)
        self.assertIn("Run iterative source-audit waves", view["next_actions"][0]["action"])
        rendered = report_query.markdown(view)
        self.assertIn("100 files inventoried; 90 files checked; 80 parsed; 10 text-only; 10 incomplete analyses", rendered)
        self.assertIn("2 semgrep errors", rendered)
        self.assertIn("1 file, 1 operation", rendered)
        self.assertIn("Iterative source-audit waves have not run", rendered)
        self.assertNotIn("0/0 areas sampled", rendered)
        self.assertNotIn("Generic recommendation", rendered)

    def test_unknown_runtime_status_is_not_proposed(self):
        data = self.sample()
        data["security_review"]["breachloom_validation"]["findings"].append(
            {"id": "B-2", "status": "rejected", "title": "Ruled out"})
        result = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertEqual(result["counts"]["runtime_proposed"], 0)
        self.assertEqual(result["counts"]["runtime_other"], 1)

    def test_short_view_is_bounded_but_record_is_full(self):
        data = self.sample()
        long_fix = "Restrict access. " * 100
        data["security_review"]["breachloom_validation"]["findings"][0]["remediation"] = long_fix
        view = report_query.summary(data, "cyberplexity-report", "hash", 5)
        self.assertLessEqual(len(view["next_actions"][0]["action"]), 320)
        raw = report_query.query(data, "cyberplexity-report", "hash", "record", "runtime:B-1")
        self.assertEqual(raw["remediation"], long_fix)


if __name__ == "__main__":
    unittest.main()
