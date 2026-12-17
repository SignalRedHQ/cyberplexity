import unittest

import repair_scoped_sarif_paths as repairer


class ScopePathRepairTests(unittest.TestCase):
    def test_rewrites_scanner_and_review_locations_only_when_pinned_paths_exist(self):
        report = {"schema_version": 8,
            "security_scanners": {"findings": [{"tool": "codeql", "file": "routes/a.ts",
                "flow_steps": [{"file": "services/b.ts", "line": 3}]},
                {"tool": "semgrep", "file": "routes/a.ts"}]},
            "security_review": {"scanner_execution": {"scanner_scopes": [{
                "tool": "codeql", "scope": "platform/backend/src", "state": "completed"}]},
                "findings": [{"location": {"file": "routes/a.ts"}, "evidence": [{
                    "tool": "codeql", "location": {"file": "routes/a.ts"},
                    "flow_steps": [{"file": "services/b.ts"}]}]}]}}
        paths = {"platform/backend/src/routes/a.ts", "platform/backend/src/services/b.ts"}
        count = repairer.repair(report, paths, "owner/repo", "a" * 40,
            "tree-hash", "source-hash")
        self.assertEqual(count, 5)
        self.assertEqual(report["security_scanners"]["findings"][0]["file"],
            "platform/backend/src/routes/a.ts")
        self.assertEqual(report["security_scanners"]["findings"][1]["file"],
            "routes/a.ts")
        self.assertEqual(report["security_review"]["scanner_execution"]["path_repair"]
            ["unique_paths_verified"], 2)

    def test_unresolved_path_rejects_repair(self):
        report = {"schema_version": 8,
            "security_scanners": {"findings": [{"tool": "codeql", "file": "../../escape.ts"}]},
            "security_review": {"scanner_execution": {"scanner_scopes": [{
                "tool": "codeql", "scope": "src", "state": "completed"}]}}}
        with self.assertRaises(ValueError):
            repairer.repair(report, set(), "owner/repo", "a" * 40, "tree", "source")
