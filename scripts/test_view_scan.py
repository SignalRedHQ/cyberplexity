#!/usr/bin/env python3
"""Tests for the smart-contract Semgrep stage of the scanner step."""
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
json.dump({"results": [{"check_id": "rules.example-rule", "path": "src/Pool.sol", "start": {"line": 3},
    "extra": {"message": "example", "severity": "WARNING"}}], "errors": [], "config": config}, open(out, "w"))
"""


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
        self.assertEqual((row["tool"], row["language"], row["state"], row["json_valid"], row["results_count"]),
                         (view_scan.CONTRACT_RULES, "solidity", "completed", True, 1))
        self.assertIn("solidity/security", row["scope"])
        self.assertEqual(json.loads(Path(row["output_file"]).read_text())["config"], str(self.rules / "solidity/security"))
        self.assertEqual(view_scan.FLAGS[row["tool"]], "--semgrep")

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
