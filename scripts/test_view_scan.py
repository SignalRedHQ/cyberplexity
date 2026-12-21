#!/usr/bin/env python3
"""Tests for local scanner reporting."""
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import view_scan

FAKE_SEMGREP = """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
out = args[args.index("--output") + 1]
config = args[args.index("--config") + 1]
json.dump({"results": [
    {"check_id": "rules.example-rule", "path": "src/Pool.sol", "start": {"line": 3},
     "extra": {"message": "example", "severity": "WARNING"}},
    {"check_id": "rules.basic-arithmetic-underflow", "path": "src/Pool.sol", "start": {"line": 4},
     "extra": {"message": "noisy", "severity": "INFO"}},
    {"check_id": "rules.tx-origin", "path": "src/Pool.sol", "start": {"line": 5},
     "extra": {"message": "medium", "severity": "MEDIUM"}}],
    "errors": [], "config": config}, open(out, "w"))
"""


class BuildReportingTests(unittest.TestCase):
    def test_build_failure_is_distinct_from_a_scan_and_keeps_private_output_local(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ):
            root = Path(directory)
            (root / "Cargo.lock").touch()
            build = {"state": "nonzero_exit", "exit_code": 101,
                     "stderr_tail": "error: failed to download https://internal.example/private\n"
                                    "Caused by: No space left on device (os error 28)"}
            log = io.StringIO()
            with patch.object(view_scan, "TOOLS", root / "cache"), patch("sys.stderr", log), \
                    patch.object(view_scan.shutil, "which", side_effect=lambda name: "cargo" if name == "cargo" else None), \
                    patch.object(view_scan.run_static, "run", return_value=build):
                rows = view_scan.cargo_audit(root, root)
            receipt = view_scan.run_static.scanner_execution(rows, [], [])
            self.assertEqual((receipt["attempted_scopes"], receipt["completed_scopes"]), (0, 0))
            scope, = receipt["scanner_scopes"]
            self.assertEqual(scope["state"], "installation_failed")
            self.assertEqual(scope["install_exit_code"], 101)
            self.assertIsNone(scope["exit_code"])
            for text in (log.getvalue(), scope["reason"]):
                self.assertIn("exit 101", text)
                self.assertIn("insufficient disk space", text)
            self.assertNotIn("internal.example", log.getvalue() + json.dumps(rows) + json.dumps(receipt))

    def test_timeout_is_not_reported_as_a_compiler_error(self):
        reason = view_scan.run_static.cargo_build_failure({"state": "timed_out", "exit_code": -9})
        self.assertIn("timed out", reason)
        self.assertNotIn("signal", reason)


class ContractScanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.target, self.out, self.rules = self.root / "target", self.root / "out", self.root / "rules"
        for folder in (self.target / "src", self.target / "node_modules/dep", self.out,
                       self.rules / "solidity/security", self.rules / "rust", self.rules / "cairo"):
            folder.mkdir(parents=True)

    def test_rule_sets_follow_the_code_that_is_present(self):
        (self.target / "src/main.rs").write_text("fn main() {}\n")
        (self.target / "Cargo.toml").write_text('[dependencies]\nserde = "1"\n')
        self.assertEqual(view_scan.contract_rule_sets(self.target), {})  # ordinary Rust is not on-chain code
        self.assertEqual(view_scan.contract_semgrep(self.target, self.out), [])
        (self.target / "src/Pool.sol").write_text("pragma solidity ^0.8.20;\n")
        (self.target / "node_modules/dep/Dep.sol").write_text("pragma solidity ^0.8.20;\n")
        self.assertEqual(view_scan.contract_rule_sets(self.target), {"solidity/security": 1})
        (self.target / "Cargo.toml").write_text('[dependencies]\nanchor-lang = "0.30"\n')
        self.assertEqual(view_scan.contract_rule_sets(self.target), {"solidity/security": 1, "rust": 1})

    def test_scan_records_rules_commit_and_result_count(self):
        (self.target / "src/Pool.sol").write_text("pragma solidity ^0.8.20;\n")
        fake = self.root / "semgrep"
        fake.write_text(FAKE_SEMGREP)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        with patch.dict(os.environ, {"CYBERPLEXITY_SEMGREP_BIN": str(fake),
                                     "CYBERPLEXITY_SMART_CONTRACT_RULES": str(self.rules)}):
            rows = view_scan.contract_semgrep(self.target, self.out)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        # The INFO rule is dropped from the import by default; WARNING and MEDIUM are kept.
        self.assertEqual((row["tool"], row["language"], row["state"], row["json_valid"],
                          row["results_count"], row["info_results_dropped"]),
                         (view_scan.CONTRACT_RULES, "solidity", "completed", True, 2, 1))
        kept = json.loads(Path(row["output_file"]).read_text())
        self.assertEqual(kept["config"], str(self.rules / "solidity/security"))
        self.assertNotIn("INFO", {r["extra"]["severity"] for r in kept["results"]})
        self.assertIn("solidity/security", row["scope"])
        self.assertEqual(view_scan.FLAGS[row["tool"]], "--semgrep")

    def test_info_rules_are_kept_when_opted_in(self):
        (self.target / "src/Pool.sol").write_text("pragma solidity ^0.8.20;\n")
        fake = self.root / "semgrep"
        fake.write_text(FAKE_SEMGREP)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        with patch.dict(os.environ, {"CYBERPLEXITY_SEMGREP_BIN": str(fake),
                                     "CYBERPLEXITY_SMART_CONTRACT_RULES": str(self.rules),
                                     "CYBERPLEXITY_SMART_CONTRACT_INFO": "1"}):
            row = view_scan.contract_semgrep(self.target, self.out)[0]
        self.assertEqual((row["results_count"], row["info_results_dropped"]), (3, 0))

    def test_missing_semgrep_or_rules_is_a_recorded_gap(self):
        (self.target / "src/Pool.sol").write_text("pragma solidity ^0.8.20;\n")
        with patch.dict(os.environ, {"CYBERPLEXITY_SEMGREP_BIN": str(self.root / "absent")}):
            self.assertEqual(view_scan.contract_semgrep(self.target, self.out)[0]["state"], "missing_tool")
        fake = self.root / "semgrep"
        fake.write_text(FAKE_SEMGREP)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        with patch.dict(os.environ, {"CYBERPLEXITY_SEMGREP_BIN": str(fake),
                                     "CYBERPLEXITY_SMART_CONTRACT_RULES": str(self.root / "nowhere")}):
            row = view_scan.contract_semgrep(self.target, self.out)[0]
        self.assertEqual((row["state"], row["reason"]), ("missing_prerequisites", "rules folder not found"))


if __name__ == "__main__":
    unittest.main()
