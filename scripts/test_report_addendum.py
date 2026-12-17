import unittest
import hashlib
from copy import deepcopy

import report_addendum
import report_query


class ReportAddendumTests(unittest.TestCase):
    def setUp(self):
        self.report = {"schema_version": 8, "decision": "incomplete",
            "security_scanners": {"reports": [], "findings": [], "count": 0},
            "security_review": {"perplexity_audit": {
                "source_repository": "owner/repo", "source_commit": "a" * 40,
                "source_supported_candidates": [{"id": "C1", "title": "First"}],
                "areas": []}, "findings": [], "snapshot": {"project": "owner/repo"}}}
        self.campaign = {"schema_version": "perplexity-cloud-audit-v1",
            "repo": "owner/repo", "commit": "a" * 40, "source_files": 10,
            "areas_catalog": [{"prefix": "src", "file_count": 2}],
            "areas": [{"prefix": "src", "gaps": ["guard not read"],
                "source_paths_mentioned_in_sandbox": ["src/route.py"],
                "source_read_or_search_commands": 1}],
            "coverage": {"areas_discovered": 1, "areas_touched": 1,
                "source_paths_mentioned_in_sandbox": 1},
            "source_supported_candidates": [{"id": "P-1", "title": "Second",
                "next_test": "Check guard"}], "unresolved_hypotheses": []}

    def test_keeps_both_runs_and_replaces_revised_addendum(self):
        combined = report_addendum.attach(self.report, self.campaign)
        view = report_query.summary(combined, "cyberplexity-report", "sha", 5)
        self.assertEqual(view["counts"]["source_candidates"], 2)
        self.assertEqual(view["coverage"]["additional_source_audits"][0]["areas_touched"], 1)
        self.assertEqual(report_query.query(combined, "cyberplexity-report", "sha", "area", "src")[0]["prefix"], "src")
        self.assertEqual(len(report_addendum.attach(combined, self.campaign)["security_review"]["audit_addenda"]), 1)
        self.assertEqual(len(self.report["security_review"].get("audit_addenda", [])), 0)

    def test_distinct_same_commit_runs_and_colliding_ids_remain_queryable(self):
        first = deepcopy(self.campaign)
        first["started_at"] = "2026-12-16T10:00:00Z"
        first["source_supported_candidates"] = [{"id": "C1", "title": "First Agent lead"}]
        second = deepcopy(first)
        second["started_at"] = "2026-12-16T11:00:00Z"
        second["source_supported_candidates"] = [{"id": "C1", "title": "Second Agent lead"}]
        report = report_addendum.attach(report_addendum.attach(self.report, first), second)
        self.assertEqual(len(report["security_review"]["audit_addenda"]), 2)
        view = report_query.summary(report, "cyberplexity-report", "sha", 5)
        self.assertEqual(view["counts"]["source_candidates"], 3)
        self.assertEqual(report["security_review"]["risk_summary"]["source_supported_candidates"], 3)
        selectors = [row["selector"] for row in view["priorities"]]
        self.assertEqual(len(set(selectors)), 3)
        self.assertEqual({report_query.query(report, "cyberplexity-report", "sha", "record", selector)["title"]
            for selector in selectors}, {"First", "First Agent lead", "Second Agent lead"})
        revised = deepcopy(first)
        revised["source_supported_candidates"][0]["title"] = "Revised first Agent lead"
        replaced = report_addendum.attach(report, revised)
        self.assertEqual(len(replaced["security_review"]["audit_addenda"]), 2)
        self.assertIn("Revised first Agent lead", {row["title"] for row in
            report_query.records(replaced, "cyberplexity-report")[3]})

    def test_rejects_different_commit(self):
        self.campaign["commit"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "pinned commit"):
            report_addendum.attach(self.report, self.campaign)

    def test_replacement_keeps_scanner_triage_in_summary(self):
        self.report["security_review"]["findings"] = [{"id": "S1", "category": "sast",
            "triage": {"disposition": "dismissed_after_source_review"}}]
        self.report["security_scanners"]["findings"] = [{"id": "S1"}]
        self.report["security_scanners"]["count"] = 1
        combined = report_addendum.attach(self.report, self.campaign)
        self.assertIn("1 raw scanner signals (1 source-dismissed, 0 pending triage)",
            combined["security_review"]["executive_summary"])
        self.assertEqual(combined["security_review"]["risk_summary"]["scanner_triage"],
            {"raw": 1, "dismissed_after_source_review": 1, "pending_triage": 0})

    def test_static_execution_addendum_preserves_prior_signals_and_checks_hash(self):
        payload = b'{"schema_version":8}'
        baseline = {"schema_version": 8, "mode": "offline", "decision": "review_required",
            "security_review": {"scanner_execution": {"state": "partial", "scanner_scopes": [
                {"tool": "codeql", "language": "javascript-typescript", "state": "analysis_failed"}]}}}
        state = {"status": "verified", "response_id": "resp_1",
            "receipt": {"repo": "owner/repo", "commit": "a" * 40,
                "report_mode": "offline", "report_decision": "review_required"},
            "files": {"baseline.json": {"sha256": hashlib.sha256(payload).hexdigest()}}}
        result = report_addendum.attach_static_execution(self.report, baseline, state, payload)
        self.assertEqual(result["security_review"]["perplexity_audit"], self.report["security_review"]["perplexity_audit"])
        self.assertEqual(result["security_review"]["scanner_execution_addenda"][0]["scanner_execution"]["state"], "partial")
        self.assertEqual(len(report_addendum.attach_static_execution(result, baseline, state, payload)
            ["security_review"]["scanner_execution_addenda"]), 1)
        state["files"]["baseline.json"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "bytes do not match"):
            report_addendum.attach_static_execution(self.report, baseline, state, payload)

    def test_corrected_static_addendum_imports_only_new_codeql_signal(self):
        payload = b'{"schema_version":8,"raw":true}'
        digest = hashlib.sha256(payload).hexdigest()
        old_signal = {"tool": "codeql", "file": "src/old.ts", "line": 1,
            "rule": "js/test"}
        self.report["security_scanners"]["findings"] = [old_signal]
        self.report["security_scanners"]["count"] = 1
        self.report["security_review"]["findings"] = [{"id": "S-old", "category": "sast",
            "reported_severity": "low", "evidence": [{"tool": "codeql",
                "location": {"file": "src/old.ts", "line": 1}, "rule": "js/test"}]}]
        baseline = {"schema_version": 8, "mode": "offline", "decision": "review_required",
            "security_review": {"scanner_execution": {"scanner_scopes": [{
                "tool": "codeql", "scope": "src", "state": "completed"}]}}}
        state = {"status": "verified", "response_id": "resp_1",
            "receipt": {"repo": "owner/repo", "commit": "a" * 40,
                "report_mode": "offline", "report_decision": "review_required"},
            "files": {"baseline.json": {"sha256": digest}}}
        new_signal = {"tool": "codeql", "file": "src/new.ts", "line": 3,
            "rule": "js/new"}
        corrected = {"schema_version": 8,
            "security_scanners": {"findings": [old_signal, new_signal]},
            "security_review": {"scanner_execution": {"path_repair": {
                "source_baseline_sha256": digest, "repository": "owner/repo",
                "commit": "a" * 40, "unique_paths_verified": 2}},
                "findings": [{"id": "S-new", "category": "sast",
                    "reported_severity": "high", "location": {"file": "src/new.ts", "line": 3},
                    "evidence": [{"tool": "codeql", "location": {
                        "file": "src/new.ts", "line": 3}, "rule": "js/new"}]}]}}
        result = report_addendum.attach_static_execution(self.report, baseline,
            state, payload, corrected, b'corrected')
        self.assertEqual(result["security_scanners"]["count"], 2)
        self.assertEqual(result["security_review"]["scanner_execution_addenda"][0]
            ["imported_unique_signals"], 1)
        self.assertEqual(result["security_review"]["risk_summary"]
            ["unverified_by_reported_severity"]["high"], 1)
        again = report_addendum.attach_static_execution(result, baseline,
            state, payload, corrected, b'corrected')
        self.assertEqual(again["security_scanners"]["count"], 2)


if __name__ == "__main__":
    unittest.main()
