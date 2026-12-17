"""A Computer task ledger can enrich only its verified same-commit baseline."""
import hashlib
import json
import unittest

from combine_computer_static import combine


class CombineComputerStaticTests(unittest.TestCase):
    def fixtures(self):
        commit = "a" * 40
        baseline = {"schema_version": 8, "project": "repository",
            "inventory": {"source_files": 100},
            "security_scanners": {"count": 3},
            "security_review": {"snapshot": {"project": "repository"},
                "findings": [{"id": "S1", "category": "sca"}],
                "threat_model": {"engine": {"error_count": 1}},
                "scanner_execution": {"scanner_scopes": [{"tool": "npm audit", "json_valid": True}]}}}
        raw = json.dumps(baseline).encode()
        state = {"status": "verified", "repo": "owner/repo", "commit": commit,
            "files": {"baseline.json": {"sha256": hashlib.sha256(raw).hexdigest()}}}
        ledger = {"ledger_version": "cyberplexity-task-ledger-v1",
            "target": {"repo": "owner/repo", "commit_requested": commit,
                "commit_checked_out": commit, "commit_match": True},
            "waves": [{"wave": 1, "areas": [{"id": "A1", "paths_read": [{"path": "a.ts"}],
                "gaps": ["Check the opposing guard"]}]}],
            "findings": {"source_supported_candidates": [{"id": "C1", "title": "Candidate",
                "invariant": "Only the owner can change this value", "trace": "a.ts:1 -> a.ts:2",
                "source_refs": [{"path": "a.ts", "line": 1}],
                "counterevidence": [], "impact": "Possible unauthorized change",
                "next_validation": "Test it"}], "unresolved_hypotheses": []},
            "uncovered_areas": ["Other routes"], "budgets": {"runtime_validation": "not_performed"}}
        return baseline, raw, state, ledger

    def test_preserves_scanner_receipts_and_unvalidated_candidate(self):
        baseline, raw, state, ledger = self.fixtures()
        combined = combine(baseline, raw, state, ledger, json.dumps(ledger).encode())
        self.assertEqual(combined["security_scanners"]["count"], 3)
        self.assertEqual(combined["security_review"]["findings"], baseline["security_review"]["findings"])
        self.assertEqual(combined["security_review"]["scanner_execution"],
            baseline["security_review"]["scanner_execution"])
        self.assertEqual(combined["security_review"]["perplexity_audit"]["validation"]["state"],
            "not_performed")
        self.assertIsNone(combined["security_review"]["perplexity_audit"]["coverage"]["areas_discovered"])
        self.assertIn("2 open coverage gaps", combined["security_review"]["executive_summary"])
        self.assertIn("Runtime validation: not performed", combined["security_review"]["executive_summary"])

    def test_rejects_commit_or_baseline_digest_mismatch(self):
        baseline, raw, state, ledger = self.fixtures()
        ledger["target"]["commit_checked_out"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "same pinned repository"):
            combine(baseline, raw, state, ledger, json.dumps(ledger).encode())
        ledger["target"]["commit_checked_out"] = "a" * 40
        with self.assertRaisesRegex(ValueError, "verified remote receipt"):
            combine(baseline, raw + b" ", state, ledger, json.dumps(ledger).encode())

    def test_unsupported_candidate_stays_out_of_source_findings(self):
        baseline, raw, state, ledger = self.fixtures()
        del ledger["findings"]["source_supported_candidates"][0]["source_refs"]
        with self.assertRaisesRegex(ValueError, "C1 lacks source references"):
            combine(baseline, raw, state, ledger, json.dumps(ledger).encode())

    def test_repeated_and_unread_areas_do_not_inflate_sampled_coverage(self):
        baseline, raw, state, ledger = self.fixtures()
        ledger["waves"].append({"wave": 2, "areas": [
            {"id": "A1", "paths_read": [{"path": "a.ts"}], "gaps": ["Review caller"]},
            {"id": "A2", "paths_read": [], "gaps": []}]})
        combined = combine(baseline, raw, state, ledger, json.dumps(ledger).encode())
        audit = combined["security_review"]["perplexity_audit"]
        self.assertEqual(audit["coverage"]["areas_touched"], 1)
        self.assertEqual(audit["coverage"]["areas_attempted"], 2)
        self.assertEqual(audit["coverage"]["areas_without_recorded_gaps"], 0)
        self.assertEqual(audit["areas"][-1]["state"], "failed")


if __name__ == "__main__":
    unittest.main()
