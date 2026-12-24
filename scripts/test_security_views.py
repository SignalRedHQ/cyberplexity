import json
import unittest

from security_views import owner_questions, public_exposure, render, repeated_reviews, report_runs


class SecurityViewsTest(unittest.TestCase):
    def test_repeated_import_is_distinct_from_another_run_of_same_revision(self):
        run = {"source_digest": "same", "ledger_sha256": "first"}
        second = dict(run, ledger_sha256="second")
        review = {"perplexity_audit": run, "audit_addenda": [run, second]}
        self.assertEqual(list(report_runs(review)), [run, second])

    def test_conditions_and_owner_questions_are_separate(self):
        cases = [{"id": "A", "preconditions": "Signed in"},
                 {"id": "B", "holds_if": "Feature enabled"},
                 {"id": "C", "holds_if": "unknown"},
                 {"id": "D", "verification": {"missing_check": "Resolved?"}},
                 {"id": "E", "_unresolved": True, "verification": {"missing_check": "Which region?"}}]
        self.assertEqual(owner_questions(cases), {
            "Does this condition apply? Feature enabled": ["B"], "Which region?": ["E"]})

    def test_public_exposure_shows_score_and_source_links(self):
        case = {"id": "C1", "triage": {"public_checked": True, "publicly_known": 0.9958,
            "public_sources": [{"title": "[Security]: Cached admin keys bypass block", "url": "https://github.com/x/y/issues/35535"}],
            "tracker_items": [{"kind": "pull request", "number": 52888, "title": "validate grants",
                               "url": "https://github.com/x/y/pull/52888"}]}}
        notes = "\n".join(public_exposure(case))
        self.assertIn("**Public exposure** &gt;99% estimated likelihood of a prior report", notes)
        self.assertIn("(https://github.com/x/y/issues/35535)", notes)
        self.assertIn("pull request #52888: validate grants", notes)
        # No lookup, or no signal: nothing is emitted.
        self.assertEqual(public_exposure({"id": "C2"}), [])
        self.assertEqual(public_exposure({"id": "C3", "triage": {"public_checked": False, "publicly_known": 0.9}}), [])

    def test_history_keeps_run_outcomes_and_ignores_id_collisions(self):
        case = {"id": "C1", "title": "Shared record"}
        history = repeated_reviews([
            {"source_commit": "abc", "source_supported_candidates": [case]},
            {"source_commit": "def", "rejected_candidates": [dict(case, final_review={"verdict": "rejected", "reason": "Different scope"})]},
            {"unresolved_hypotheses": [dict(case, title="Unrelated")]},
        ])
        text = "\n".join(history)
        self.assertIn("Run 1 · source supported", text)
        self.assertIn("Run 2 · rejected", text)
        self.assertIn("Source versions differ", text)
        self.assertIn("commit abc", text)
        self.assertIn("Different scope", text)
        self.assertNotIn("Unrelated", text)

    def test_chat_uses_latest_enumerated_coverage_and_runtime_count(self):
        review = {"schema_version": "security-review-v2",
            "snapshot": {"project": "sample", "generated_at": "2026-12-16T00:00:00Z"},
            "executive_summary": "Review pending.",
            "risk_summary": {"unverified_by_reported_severity": {}},
            "scope": {"unreadable_files": 0}, "findings": [],
            "perplexity_audit": {"source_supported_candidates": [{"id": "C1",
                "title": "Candidate", "entry_to_effect": "POST /items", "next_test": "Check role"}],
                "coverage": {"areas_touched": 7, "areas_discovered": None,
                    "source_paths_mentioned_in_sandbox": 8, "source_files_in_scope": 50}},
            "audit_addenda": [{"source_files": 40,
                "coverage": {"areas_touched": 3, "areas_discovered": 10,
                    "source_paths_mentioned_in_sandbox": 6}}],
            "scanner_execution_addenda": [{"scanner_execution": {"scanner_scopes": [
                {"tool": "npm audit", "state": "nonzero_exit", "json_valid": True},
                {"tool": "codeql", "language": "javascript-typescript", "state": "analysis_failed"}]}}]}
        chat = render(review, "chat")
        self.assertIn("1 source-supported candidates; 0 runtime-confirmed", chat)
        self.assertIn("3/10 areas and observed 6/40 source paths", chat)
        self.assertIn("latest pinned static rerun 1/2 valid scanner scopes; CodeQL javascript-typescript analysis_failed", chat)
        self.assertNotIn("8/50", chat)

    def test_large_contract_and_case_inventory_is_bounded_in_markdown(self):
        operations = [{"id": f"A-{i}", "method": "GET", "path": f"/items/{i}",
            "file": "openapi.json", "auth_declaration": "declared", "inputs": [],
            "match_state": "route_match"} for i in range(200)]
        operations[-1].update({"id": "A-focus", "method": "POST", "path": "/auth/private"})
        cases = [{"id": f"C-{i}", "method": "GET", "path": f"/items/{i}",
            "evidence_association": "contract_only", "guard_ids": [], "input_ids": [],
            "flow_ids": [], "scanner_leads": [], "attack_ideas": [], "unknowns": []}
            for i in range(200)]
        review = {"schema_version": "security-review-v2",
            "snapshot": {"project": "sample", "generated_at": "2026-12-14T00:00:00Z"},
            "executive_summary": "Review pending.", "risk_summary": {"unverified_by_reported_severity": {}},
            "scope": {"source_files_checked": 1, "files_parsed": 1, "unreadable_files": 0, "imported_reports": []},
            "coverage": {"runtime": {"state": "not_performed"}}, "findings": [],
            "next_actions": [], "limitations": [],
            "api_specs": {"files": [{"file": "openapi.json", "operations": 200}], "operations": operations},
            "threat_model": {"engine": {"name": "semgrep", "scanned_files": 1},
                "entry_points": [], "inputs": [], "sinks": [], "data_assets": [], "data_flows": [],
                "role_model": {"guard_indicators": []}, "audit_cases": cases,
                "agent_analysis": {"summary": "Focus auth", "actors": [], "assets": [],
                    "invariants": [], "attack_ideas": [{"statement": "Check auth", "basis_ids": ["A-focus"],
                        "validation_step": "Test access"}]}}}
        technical = render(review, "technical")
        self.assertIn("POST /auth/private", technical)
        self.assertIn("175 additional operations", technical)
        self.assertIn("175 additional route cases", technical)
        self.assertLess(len(technical.split()), 3000)

    def test_audience_projection_keeps_one_case_and_redacts_executive(self):
        review = {
            "schema_version": "security-review-v2",
            "snapshot": {"project": "sample", "generated_at": "2026-12-14T00:00:00Z"},
            "executive_summary": "One unverified signal.",
            "risk_summary": {"unverified_by_reported_severity": {"medium": 1}},
            "scope": {"source_files_checked": 2, "files_parsed": 2, "unreadable_files": 0, "imported_reports": [{}]},
            "coverage": {"runtime": {"state": "not_performed"}},
            "findings": [{
                "id": "S-stable", "category": "sast", "title": "private scanner message",
                "severity": "medium", "reported_severity": "WARNING", "impact": "not_established",
                "validation": {"state": "not_tested"}, "location": {"file": "private/path.py", "line": 8},
                "validation_step": "Trace input.", "remediation": "Pending validation.",
                "evidence": [{"id": "E1", "tool": "semgrep", "rule": "rule", "message": "secret detail",
                              "location": {"file": "private/path.py", "line": 8}}],
            }],
            "next_actions": ["Validate the signal."], "limitations": ["No runtime test."],
            "manual_runtime_review": {"finding_id": "finding-1", "classification": "SSRF"},
            "perplexity_audit": {"source_supported_candidates": [{"id": "C1",
                "title": "Source candidate", "severity": "medium", "entry_to_effect": ["POST /items", "service call"],
                "next_validation": "Test a second account"}, {"id": "C2", "title": "Higher priority candidate",
                "severity": "high", "entry_to_effect": ["POST /admin"],
                "next_validation": "Test admin boundary"}], "coverage": {}},
            "research": {"targeted_refreshes": [{"queries": ["HackerOne access bypass report"],
                "context": {"accepted": 1, "requested": 1, "pages": [{"accepted": True,
                    "title": "Public report", "url": "https://hackerone.com/reports/123",
                    "source_kind": "disclosed_case", "passage": "A related trust boundary was crossed."}]}}]},
            "breachloom_validation": {"audit_id": "audit-1", "audit_status": "completed", "partial": False,
                "unlinked_findings": 0, "findings": [{"id": "finding-1", "title": "Confirmed access issue",
                    "description": "runtime proof detail", "status": "confirmed", "case_ids": ["C-1"],
                    "signal_ids": ["S-stable"], "proof_present": True}]},
            "api_specs": {"files": [{"file": "openapi.yaml"}], "operations": [{"id": "A-1", "method": "GET",
                "path": "/private/users/{id}", "file": "openapi.yaml", "auth_declaration": "declared", "match_state": "route_match"}]},
            "threat_model": {"engine": {"scanned_files": 2, "name": "semgrep"},
                "entry_points": [{"route": "/private/users/{id}", "location": {"file": "private/path.py", "line": 3}, "handler": "get_user"}],
                "role_model": {"guard_indicators": []}, "data_assets": [],
                "data_flows": [{"id": "T-1", "flow_trace": {"source": "request.args.get('private')", "sink": "os.system(x)"},
                    "location": {"file": "private/path.py", "line": 8}}],
                "agent_analysis": {"summary": "Review role invariant", "invariants": [{"statement": "Only owners read records",
                    "basis_ids": ["A-1"], "validation_step": "Test two accounts"}],
                    "attack_ideas": [{"statement": "An owner check may be skipped", "basis_ids": ["A-1"],
                        "validation_step": "Compare owner and non-owner access"}]}},
        }
        review["threat_model"]["source_trace"] = {"traces": [{"idea_index": 0,
            "assessment": "candidate_bypass", "assessment_reason": "Checked lines support a static lead",
            "flow": "Caller to sink", "guard": "Conditional validation",
            "bypass_condition": "Caller selects trusted origin", "next_check": "Retest on target",
            "references": [{"path": "private/path.py", "line": 8, "source_line": "if not trusted: validate(url)"}],
            "references_rejected": 0}]}
        audit = review["perplexity_audit"]
        first, second = audit["source_supported_candidates"]
        first.update(holds_if="Shared workspace enabled", owner_question="Which workspace is active?")
        second.update(owner_questions=["Which workspace is active?"], preconditions="N/A")
        audit["rejected_candidates"] = [{"id": "C3", "title": "Prior interpretation",
            "verification": {"verdict": "supported", "reason": "First opinion"},
            "final_review": {"verdict": "rejected", "reason": "Corrected interpretation"}}]
        review["coverage"]["dependency_review"] = {"checked_versions": 91, "exact_versions": 96,
            "advisory_matched_versions": 4, "advisory_leads_with_source_check": 1,
            "advisory_leads_without_source_check": 3, "unparsed_lockfiles": 1}
        review["coverage"]["historical_fix_review"] = {"fixes_in_current_source": 2,
            "fixes_source_reviewed": 1, "state": "partial"}
        technical = render(review, "technical")
        self.assertIn("Dependency versions checked: 91/96", technical)
        self.assertIn("Earlier security-fix diffs in current source: 2", technical)
        self.assertIn("History collection was partial", technical)
        self.assertIn("Separate check counts were not recorded", technical)
        newer = dict(review, coverage={**review["coverage"],
            "historical_fix_review": dict(review["coverage"]["historical_fix_review"],
                fixes_bypass_checked=1, fixes_similar_paths_checked=0, fixes_both_checks_complete=0),
            "scanner_findings": {"triaged": 2, "total": 3},
            "cross_project_equivalence": {"assessments": 1, "unknown": 1}})
        refreshed = render(newer, "technical")
        self.assertIn("Both checks recorded: 0", refreshed)
        self.assertIn("Cross-project assessments recorded: 1", refreshed)
        self.assertIn("Decider scored 2/3", refreshed)
        self.assertIn("Decider scored 2/3", render(newer, "chat"))
        history_only = dict(review, coverage={k: v for k, v in review["coverage"].items() if k != "dependency_review"})
        self.assertNotIn("Dependency versions checked", render(history_only, "technical"))
        self.assertIn("**Holds if** Shared workspace enabled", technical)
        self.assertNotIn("**Holds if** N/A", technical)
        self.assertEqual(technical.count("Which workspace is active?"), 1)
        self.assertIn("(C1, C2)", technical)
        self.assertIn("Rejected after final review", technical)
        self.assertIn("First opinion", technical)
        self.assertIn("Corrected interpretation", technical)
        executive = render(review, "executive")
        chat = render(review, "chat")
        partner = json.loads(render(review, "partner"))
        self.assertNotIn("Corrected interpretation", executive)
        self.assertIn("Which workspace is active?", chat)
        self.assertIn("secret detail", technical)
        self.assertIn("Only owners read records", technical)
        self.assertIn("request.args.get", technical)
        self.assertIn("Caller selects trusted origin", technical)
        self.assertIn("Focused public write-up research", technical)
        self.assertIn("1 Context-checked public write-ups", chat)
        self.assertIn("Source trace: candidate bypass", chat)
        self.assertIn("Agent source traces: candidate bypass 1", executive)
        self.assertIn("runtime proof detail", technical)
        self.assertIn("SSRF · Confirmed access issue", executive)
        self.assertIn("SSRF · Confirmed access issue", chat)
        self.assertLess(executive.index("Confirmed access issue"), executive.index("Static threat model"))
        self.assertLess(technical.index("Confirmed access issue"), technical.index("Repository API contracts"))
        self.assertIn("1 confirmed and 0 proposed findings", chat)
        self.assertNotIn("secret detail", executive)
        self.assertNotIn("runtime proof detail", executive)
        self.assertNotIn("/private/users", executive)
        self.assertNotIn("private/path.py", executive)
        self.assertNotIn("private scanner message", executive)
        self.assertIn("S-stable", chat)
        self.assertIn("Entry: POST /items (+1 steps) Next test: Test a second account", chat)
        self.assertLess(chat.index("C2 · source-supported"), chat.index("C1 · source-supported"))
        self.assertEqual(partner, review)


if __name__ == "__main__":
    unittest.main()
