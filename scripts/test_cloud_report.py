import copy
import unittest

import cloud_report
import report_query


class CloudReportTests(unittest.TestCase):
    def sample(self):
        commit = "c" * 40
        baseline = {"schema_version": 8, "project": "service", "mode": "offline",
            "decision": "incomplete", "inventory": {"source_files": 10},
            "security_review": {"snapshot": {"project": "service"}, "findings": [],
                "risk_summary": {}, "limitations": [], "scope": {"source_files_checked": 8,
                    "files_parsed": 7, "unreadable_files": 1},
                "coverage": {"source": {"checked": 8, "parsed": 7, "unreadable": 1},
                    "runtime": {"state": "not_performed"}},
                "threat_model": {"entry_points": [{"id": "E1"}], "inputs": [], "sinks": [],
                    "data_flows": [], "role_model": {"guard_indicators": []}}}}
        candidate = {"id": "P-1", "title": "Owner check path", "severity": "medium",
            "impact": "Other account data may be read", "next_test": "Test two owners",
            "area": "src/auth", "invariant": "Only owner reads record", "attacker": "member",
            "preconditions": "Valid session", "entry_to_effect": "Route to record lookup",
            "violating_condition": "Owner differs", "counterevidence": "No downstream guard found",
            "references": [{"path": "src/auth/route.py", "line": 12, "quote": "load(id)",
                "role": "sink"}], "verification": {"reason": "Cited source checked"}}
        campaign = {"schema_version": "perplexity-cloud-audit-v1", "repo": "owner/service",
            "commit": commit, "source_files": 10, "status": "paused_request_budget",
            "wave": 2, "areas_catalog": [{"prefix": "src/auth"}, {"prefix": "src/jobs"}],
            "areas": [{"prefix": "src/auth", "state": "sampled_with_gaps", "gaps": ["Trace caller"],
                "source_paths_mentioned_in_sandbox": ["src/auth/route.py"],
                "source_read_or_search_commands": 2}],
            "source_supported_candidates": [candidate], "unresolved_hypotheses": [],
            "rejected_candidates": [], "candidate_history": [{"id": "P-1",
                "disposition": "source_supported_candidates", "case": candidate}],
            "api_events": [{"stage": "audit:src/auth"}],
            "errors": []}
        return baseline, campaign, commit

    def test_merge_preserves_static_evidence_and_marks_cloud_coverage(self):
        baseline, campaign, commit = self.sample()
        original = copy.deepcopy(baseline)
        report = cloud_report.merge(baseline, campaign, commit)
        self.assertEqual(baseline, original)
        self.assertEqual(report["security_review"]["threat_model"],
            baseline["security_review"]["threat_model"])
        self.assertEqual(report["decision"], "review_required")
        self.assertEqual(report["security_review"]["findings"][0]["category"],
            "perplexity_source_audit")
        self.assertEqual(report["security_review"]["findings"][0]["validation"]["state"],
            "source_reviewed")
        view = report_query.summary(report, "cyberplexity-report", "hash", 5)
        self.assertEqual(view["counts"]["runtime_confirmed"], 0)
        self.assertEqual(view["counts"]["source_candidates"], 1)
        self.assertEqual(report["security_review"]["perplexity_audit"]["candidate_history"],
            campaign["candidate_history"])
        self.assertIn("Sandbox source commands", view["coverage"]["path_count_meaning"])
        self.assertEqual(view["coverage"]["untouched_areas_count"], 1)

    def test_attempted_area_without_observed_source_is_not_sampled(self):
        baseline, campaign, commit = self.sample()
        campaign["areas"].append({"prefix": "src/jobs", "state": "sampled_with_gaps",
            "source_paths_mentioned_in_sandbox": [],
            "repository_paths_mentioned_in_sandbox": ["src/auth/route.py"],
            "source_read_or_search_commands": 3,
            "gaps": ["No area path appeared in successful source commands"]})
        report = cloud_report.merge(baseline, campaign, commit)
        coverage = report["security_review"]["perplexity_audit"]["coverage"]
        self.assertEqual((coverage["areas_attempted"], coverage["areas_touched"]), (2, 1))
        self.assertEqual(coverage["untouched_areas"], ["src/jobs"])

    def test_area_and_repository_path_counts_remain_separate(self):
        baseline, campaign, commit = self.sample()
        campaign["areas"][0]["repository_paths_mentioned_in_sandbox"] = [
            "src/auth/route.py", "src/jobs/worker.py"]
        coverage = cloud_report.merge(baseline, campaign, commit)["security_review"]["perplexity_audit"]["coverage"]
        self.assertEqual((coverage["source_paths_mentioned_in_sandbox"],
            coverage["repository_paths_mentioned_in_sandbox"]), (1, 2))

    def test_merge_rejects_unmatched_commit_and_malformed_candidate(self):
        baseline, campaign, commit = self.sample()
        with self.assertRaisesRegex(ValueError, "commit declaration"):
            cloud_report.merge(baseline, campaign, "d" * 40)
        campaign["source_supported_candidates"][0]["references"] = []
        with self.assertRaisesRegex(ValueError, "malformed"):
            cloud_report.merge(baseline, campaign, commit)

    def test_generic_sandbox_checkout_name_uses_repository_identity(self):
        baseline, campaign, commit = self.sample()
        baseline["project"] = "repository"
        baseline["security_review"]["snapshot"]["project"] = "repository"
        report = cloud_report.merge(baseline, campaign, commit)
        self.assertEqual(report["project"], "owner/service")
        self.assertEqual(report["security_review"]["snapshot"]["project"], "owner/service")
        self.assertEqual(baseline["project"], "repository")

    def test_merge_preserves_scanner_and_parser_priorities(self):
        baseline, campaign, commit = self.sample()
        baseline["security_scanners"] = {"count": 3, "reports": [], "findings": []}
        baseline["security_review"]["threat_model"]["engine"] = {"error_count": 2}
        baseline["security_review"]["next_actions"] = ["Review API contract drift."]
        report = cloud_report.merge(baseline, campaign, commit)
        actions = report["security_review"]["next_actions"]
        self.assertTrue(any("3 scanner signals" in action for action in actions))
        self.assertTrue(any("2 Semgrep parse errors" in action for action in actions))
        self.assertIn("Review API contract drift.", actions)

    def test_later_source_wave_preserves_pinned_post_scan_imports(self):
        baseline, campaign, commit = self.sample()
        baseline["security_scanners"] = {"count": 0, "reports": [], "findings": []}
        prior = cloud_report.merge(baseline, campaign, commit)
        prior["security_scanners"] = {"count": 1,
            "reports": [{"tool": "codeql", "file": "scan.sarif", "reported": 1}],
            "findings": [{"tool": "codeql", "rule": "js/test", "file": "src/a.ts",
                "line": 4, "report_file": "scan.sarif", "severity": "high"}]}
        old = prior["security_review"]
        old["scanner_imports"] = {"source_repository": campaign["repo"],
            "source_commit": commit, "reports": [{"tool": "codeql", "file": "scan.sarif",
                "sha256": "f" * 64}]}
        old["scanner_execution"] = {"scanner_scopes": [{"tool": "codeql",
            "language": "javascript-typescript", "state": "completed", "json_valid": True,
            "report_file": "scan.sarif", "source_sha256": "f" * 64}]}
        old["findings"].append({"id": "S-1", "category": "sast", "status": "unverified",
            "severity": "high", "evidence": [{"report_file": "scan.sarif"}],
            "triage": {"disposition": "dismissed_after_source_review", "reason": "source guard"}})
        old["breachloom_validation"] = {"findings": [{"id": "B-1", "status": "confirmed"}]}
        old["coverage"]["runtime"] = {"state": "external_completed"}
        original = copy.deepcopy(prior)
        campaign["wave"] += 1
        updated = cloud_report.carry_post_scan_evidence(
            cloud_report.merge(baseline, campaign, commit), prior, campaign)
        self.assertEqual(prior, original)
        self.assertEqual(updated["security_scanners"]["count"], 1)
        self.assertEqual(updated["security_review"]["scanner_execution"], old["scanner_execution"])
        self.assertEqual(updated["security_review"]["breachloom_validation"],
            old["breachloom_validation"])
        self.assertEqual(updated["security_review"]["perplexity_audit"]["wave"], 3)
        self.assertEqual([row["id"] for row in updated["security_review"]["findings"]],
            ["P-1", "S-1"])
        self.assertIn("1 raw scanner signals (1 source-dismissed, 0 pending triage)",
            updated["security_review"]["executive_summary"])
        self.assertEqual(updated["security_review"]["risk_summary"]["scanner_triage"]["pending_triage"], 0)
        self.assertFalse(any("Triage 1 scanner" in action for action in
            updated["security_review"]["next_actions"]))
        repeated = cloud_report.carry_post_scan_evidence(
            cloud_report.merge(baseline, campaign, commit), updated, campaign)
        self.assertEqual(repeated["security_scanners"]["count"], 1)
        wrong = copy.deepcopy(prior)
        wrong["security_review"]["scanner_imports"]["source_commit"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "another source snapshot"):
            cloud_report.carry_post_scan_evidence(
                cloud_report.merge(baseline, campaign, commit), wrong, campaign)
        refreshed_baseline = copy.deepcopy(baseline)
        refreshed_baseline["security_scanners"] = {"count": 1,
            "reports": [{"tool": "npm-audit", "file": "npm.json", "reported": 1}],
            "findings": [{"tool": "npm-audit", "rule": "N1", "file": "pkg", "line": 0}]}
        with self.assertRaisesRegex(ValueError, "different static baseline"):
            cloud_report.carry_post_scan_evidence(
                cloud_report.merge(refreshed_baseline, campaign, commit), prior, campaign)

    def test_resume_keeps_later_codeql_triage_and_earlier_source_run(self):
        baseline, campaign, commit = self.sample()
        campaign["started_at"] = "2026-01-01T00:00:00Z"
        baseline["security_scanners"] = {"count": 1,
            "reports": [{"tool": "npm-audit", "file": "base.json", "reported": 1}],
            "findings": [{"tool": "npm-audit", "rule": "N", "file": "lock", "line": 1,
                "report_file": "base.json"}]}
        baseline["security_review"]["findings"] = [{"id": "S-base", "category": "sca",
            "status": "unverified", "evidence": [{"report_file": "base.json"}]}]
        prior = cloud_report.merge(baseline, campaign, commit)
        old = prior["security_review"]
        old["audit_addenda"] = [{**copy.deepcopy(campaign),
            "execution_environment": "perplexity_agent_sandbox"}]
        old["perplexity_audit"] = {"schema_version": "perplexity-computer-task-ledger-v1",
            "execution_environment": "perplexity_computer_sandbox", "ledger_sha256": "c" * 64,
            "source_repository": campaign["repo"], "source_commit": commit,
            "coverage": {"areas_touched": 1, "source_paths_mentioned_in_sandbox": 2},
            "source_supported_candidates": [{"id": "C1", "title": "Earlier source lead"}],
            "unresolved_hypotheses": [], "areas": []}
        old["findings"][0]["triage"] = {"disposition": "dismissed_after_source_review"}
        old["scanner_imports"] = {"source_repository": campaign["repo"],
            "source_commit": commit, "reports": [{"file": "import.sarif", "sha256": "f" * 64}]}
        old["scanner_execution"] = {"scanner_scopes": [{"report_file": "import.sarif",
            "source_sha256": "f" * 64}]}
        old["scanner_execution_addenda"] = [{"response_id": "resp_1",
            "source_repository": campaign["repo"], "source_commit": commit,
            "baseline_sha256": "a" * 64, "corrected_baseline_sha256": "b" * 64,
            "imported_unique_signals": 1, "scanner_execution": {"scanner_scopes": []}}]
        prior["security_scanners"]["reports"].extend([
            {"tool": "codeql", "file": "import.sarif", "reported": 1},
            {"tool": "codeql", "file": "verified remote baseline resp_1", "reported": 2,
                "imported_unique": 1}])
        prior["security_scanners"]["findings"].extend([
            {"tool": "codeql", "rule": "js/old", "file": "src/old.ts", "line": 2,
                "report_file": "import.sarif"},
            {"tool": "codeql", "rule": "js/new", "file": "src/new.ts", "line": 5,
                "report_file": "new.sarif"}])
        prior["security_scanners"]["count"] = 3
        old["findings"].extend([
            {"id": "S-import", "category": "sast", "status": "unverified",
                "evidence": [{"report_file": "import.sarif"}]},
            {"id": "S-new", "category": "sast", "status": "unverified",
                "evidence": [{"tool": "codeql", "rule": "js/new",
                    "location": {"file": "src/new.ts", "line": 5}}]}])
        updated = cloud_report.carry_post_scan_evidence(
            cloud_report.merge(baseline, campaign, commit), prior, campaign)
        view = report_query.summary(updated, "cyberplexity-report", "sha", 5)
        self.assertEqual(updated["security_scanners"]["count"], 3)
        self.assertEqual(len(updated["security_review"]["scanner_execution_addenda"]), 1)
        self.assertEqual(len(updated["security_review"]["audit_addenda"]), 1)
        self.assertEqual(view["counts"]["source_candidates"], 2)
        self.assertEqual((view["counts"]["scanner_dismissed"], view["counts"]["scanner_pending"]),
            (1, 2))
        wrong = copy.deepcopy(prior)
        wrong["security_review"]["scanner_execution_addenda"][0]["source_commit"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "pinned provenance"):
            cloud_report.carry_post_scan_evidence(
                cloud_report.merge(baseline, campaign, commit), wrong, campaign)
        changed = copy.deepcopy(baseline)
        changed["security_scanners"]["findings"][0]["message"] = "changed baseline result"
        with self.assertRaisesRegex(ValueError, "pinned static baseline"):
            cloud_report.carry_post_scan_evidence(
                cloud_report.merge(changed, campaign, commit), prior, campaign)

    def test_resume_keeps_runtime_review_without_scanner_imports(self):
        baseline, campaign, commit = self.sample()
        prior = cloud_report.merge(baseline, campaign, commit)
        prior["security_review"]["manual_runtime_review"] = {"state": "local_test_completed",
            "findings": [{"id": "R1"}]}
        prior["security_review"]["coverage"]["runtime"] = {"state": "local_test_completed"}
        prior["security_review"]["scanner_execution_addenda"] = [{
            "response_id": "resp_scanner", "source_repository": campaign["repo"],
            "source_commit": commit, "baseline_sha256": "a" * 64,
            "scanner_execution": {"scanner_scopes": []}}]
        updated = cloud_report.carry_post_scan_evidence(
            cloud_report.merge(baseline, campaign, commit), prior, campaign)
        self.assertEqual(updated["security_review"]["manual_runtime_review"],
            prior["security_review"]["manual_runtime_review"])
        self.assertEqual(updated["security_review"]["coverage"]["runtime"]["state"],
            "local_test_completed")
        self.assertEqual(len(updated["security_review"]["scanner_execution_addenda"]), 1)


if __name__ == "__main__":
    unittest.main()
