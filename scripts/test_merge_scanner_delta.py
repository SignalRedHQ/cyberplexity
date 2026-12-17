import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import merge_scanner_delta


class MergeScannerDeltaTests(unittest.TestCase):
    def test_import_preserves_source_candidates_and_runtime_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = json.dumps({"vulnerabilities": {"list": [{"advisory": {"id": "RUSTSEC-1"}}]}}).encode()
            (root / "rust.json").write_bytes(raw)
            manifest = {"source_repository": "owner/repo", "source_commit": "a" * 40,
                "reports": [{"file": "rust.json", "lockfile": "Cargo.lock",
                    "sha256": hashlib.sha256(raw).hexdigest(), "vulnerability_count": 1,
                    "tool": "cargo audit", "exit_code": 1}], "resolves_gap_indices": [0]}
            old = {"id": "S-old", "category": "sca", "status": "unverified", "severity": "low"}
            new = {"id": "S-new", "category": "sca", "status": "unverified",
                "severity": "medium", "evidence": [{"report_file": str(root / "rust.json")}]}
            base = {"schema_version": 8, "generated_at": "old",
                "inventory": {"manifests": [{"manifest": "Cargo.lock"}]},
                "security_scanners": {"count": 1, "findings": [{"tool": "npm-audit", "rule": "N1",
                    "file": "pkg", "line": 0}], "reports": [{"tool": "npm-audit", "file": "npm.json"}]},
                "security_review": {"snapshot": {}, "findings": [old],
                    "perplexity_audit": {"source_repository": "owner/repo", "source_commit": "a" * 40,
                        "source_supported_candidates": [{"id": "C1"}],
                        "uncovered_areas": ["Cargo.lock not audited", "Check routes"]},
                    "breachloom_validation": {"findings": [{"status": "confirmed"}]},
                    "scanner_execution": {"scanner_scopes": [{"tool": "npm audit",
                        "exit_code": 1, "json_valid": True}]}, "risk_summary": {}}}
            delta = {"schema_version": 8,
                "security_scanners": {"count": 1, "findings": [{"tool": "cargo-audit",
                    "rule": "RUSTSEC-1", "file": "crate", "line": 0,
                    "report_file": str(root / "rust.json")}],
                    "reports": [{"tool": "cargo-audit", "file": str(root / "rust.json"),
                        "reported": 1}]},
                "security_review": {"findings": [new]}}
            merged = merge_scanner_delta.merge(base, delta, manifest, root)
            self.assertEqual(merged["security_scanners"]["count"], 2)
            self.assertEqual(len(merged["security_review"]["findings"]), 2)
            self.assertEqual(merged["security_review"]["risk_summary"]["unverified_by_reported_severity"],
                {"low": 1, "medium": 1})
            self.assertEqual(merged["security_review"]["perplexity_audit"]["source_supported_candidates"],
                base["security_review"]["perplexity_audit"]["source_supported_candidates"])
            self.assertEqual(merged["security_review"]["perplexity_audit"]["uncovered_areas"],
                ["Check routes"])
            self.assertEqual(merged["security_review"]["perplexity_audit"]["resolved_coverage_gaps"][0]["original_index"], 0)
            without_resolution = {**manifest, "resolves_gap_indices": []}
            first = merge_scanner_delta.merge(base, delta, without_resolution, root)
            resolved = merge_scanner_delta.resolve_gaps(copy.deepcopy(first), manifest)
            self.assertEqual(resolved["security_review"]["perplexity_audit"]["uncovered_areas"],
                ["Check routes"])
            self.assertEqual(merged["security_review"]["breachloom_validation"],
                base["security_review"]["breachloom_validation"])
            with_addendum = copy.deepcopy(base)
            with_addendum["security_review"]["audit_addenda"] = [
                {"source_supported_candidates": [{"id": "P-1"}]}]
            merged_with_addendum = merge_scanner_delta.merge(
                with_addendum, delta, without_resolution, root)
            self.assertIn("2 source candidates", merged_with_addendum["security_review"]["executive_summary"])
            self.assertEqual(merge_scanner_delta.source_candidate_count(
                merged_with_addendum["security_review"]), 2)
            self.assertEqual(merged["security_review"]["scanner_execution"]["completed_scopes"], 2)
            self.assertEqual(merged["security_review"]["findings"][1]["evidence"][0]["report_file"],
                "rust.json")
            self.assertEqual(base["generated_at"], "old")
            manifest["reports"][0]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                merge_scanner_delta.merge(base, delta, manifest, root)
            manifest["reports"][0]["sha256"] = hashlib.sha256(raw).hexdigest()
            manifest["resolves_gap_indices"] = [1]
            with self.assertRaisesRegex(ValueError, "unrelated coverage gap"):
                merge_scanner_delta.resolve_gaps(first, manifest)

    def test_codeql_import_replaces_only_matching_scope_and_revises_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = json.dumps({"runs": [{"results": [{"ruleId": "js/test"}]}]}).encode()
            (root / "scan.sarif").write_bytes(raw)
            old_gap = "CodeQL dataflow for javascript-typescript and python: not executed"
            new_gap = "CodeQL backend javascript-typescript scanned; Python and other trees remain unscanned"
            entry = {"file": "scan.sarif", "sha256": hashlib.sha256(raw).hexdigest(),
                "result_count": 1, "tool": "codeql", "exit_code": 0,
                "language": "javascript-typescript", "scope": "backend/src only"}
            manifest = {"source_repository": "owner/repo", "source_commit": "a" * 40,
                "reports": [entry], "revise_coverage_gaps": [{"old": old_gap, "new": new_gap}]}
            base = {"schema_version": 8, "security_scanners": {"count": 0, "findings": [], "reports": []},
                "security_review": {"snapshot": {}, "findings": [], "risk_summary": {},
                    "perplexity_audit": {"source_repository": "owner/repo",
                        "source_commit": "a" * 40, "uncovered_areas": [old_gap],
                        "source_supported_candidates": []},
                    "scanner_execution": {"scanner_scopes": [
                        {"tool": "codeql", "language": "javascript-typescript", "state": "missing_tool"},
                        {"tool": "codeql", "language": "python", "state": "missing_tool"}]}}}
            delta = {"schema_version": 8, "security_scanners": {"count": 1,
                "findings": [{"tool": "codeql", "rule": "js/test", "file": "a.ts", "line": 2,
                    "report_file": str(root / "scan.sarif")}],
                "reports": [{"tool": "codeql", "file": str(root / "scan.sarif"), "reported": 1}]},
                "security_review": {"findings": [{"id": "S1", "category": "sast", "status": "unverified",
                    "severity": "high", "evidence": [{"report_file": str(root / "scan.sarif")}]}]}}
            merged = merge_scanner_delta.merge(base, delta, manifest, root)
            self.assertEqual(merged["security_review"]["perplexity_audit"]["uncovered_areas"], [new_gap])
            scopes = merged["security_review"]["scanner_execution"]["scanner_scopes"]
            self.assertEqual(len(scopes), 2)
            self.assertEqual(scopes[0]["language"], "python")
            self.assertEqual(scopes[0]["state"], "not_executed")
            self.assertEqual(scopes[0]["previous_state"], "missing_tool")
            self.assertEqual(scopes[1]["state"], "completed")
            self.assertEqual(merged["security_review"]["scanner_execution"]["state"], "partial")
            self.assertEqual(merged["security_review"]["risk_summary"]["unverified_by_reported_severity"], {"high": 1})
            bad = copy.deepcopy(manifest)
            bad["reports"][0]["result_count"] = 2
            with self.assertRaisesRegex(ValueError, "raw result count mismatch"):
                merge_scanner_delta.merge(base, delta, bad, root)
            restored = copy.deepcopy(merged)
            restored["security_review"]["scanner_execution"]["scanner_scopes"][0]["state"] = "missing_tool"
            merge_scanner_delta.reconcile_codeql_scopes(restored, manifest)
            self.assertEqual(restored["security_review"]["scanner_execution"]["scanner_scopes"][0]["state"],
                "not_executed")
            python_entry = {**entry, "language": "python", "file": "python.sarif"}
            (root / "python.sarif").write_bytes(raw)
            python_manifest = {**manifest, "reports": [python_entry], "revise_coverage_gaps": []}
            python_delta = copy.deepcopy(delta)
            python_delta["security_scanners"]["reports"][0]["file"] = str(root / "python.sarif")
            python_delta["security_scanners"]["findings"][0]["report_file"] = str(root / "python.sarif")
            python_delta["security_scanners"]["findings"][0]["rule"] = "py/test"
            python_delta["security_scanners"]["findings"][0]["file"] = "a.py"
            python_delta["security_review"]["findings"][0]["id"] = "S2"
            python_delta["security_review"]["findings"][0]["evidence"][0]["report_file"] = str(root / "python.sarif")
            python_merged = merge_scanner_delta.merge(merged, python_delta, python_manifest, root)
            python_scopes = python_merged["security_review"]["scanner_execution"]["scanner_scopes"]
            self.assertEqual(len(python_scopes), 2)
            self.assertEqual({row["language"] for row in python_scopes},
                {"javascript-typescript", "python"})
            self.assertTrue(all(row["state"] == "completed" for row in python_scopes))
            triaged_manifest = {**python_manifest, "scanner_triage": [{
                "finding_id": "S2", "disposition": "dismissed_after_source_review",
                "reason": "This value is generated inside the test server and cannot contain a response separator.",
                "evidence": [{"file": "tests/http_server.py", "line": 48}]}]}
            triaged = merge_scanner_delta.merge(merged, python_delta, triaged_manifest, root)
            self.assertEqual(triaged["security_review"]["risk_summary"]["scanner_triage"],
                {"raw": 2, "dismissed_after_source_review": 1, "pending_triage": 1})
            self.assertIn("1 source-dismissed", triaged["security_review"]["executive_summary"])
            bad_triage = copy.deepcopy(triaged_manifest)
            bad_triage["scanner_triage"][0]["finding_id"] = "S-old"
            with self.assertRaisesRegex(ValueError, "newly imported"):
                merge_scanner_delta.merge(merged, python_delta, bad_triage, root)


if __name__ == "__main__":
    unittest.main()
