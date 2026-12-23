#!/usr/bin/env python3
"""Validation runner discovery and evidence state checks."""
from pathlib import Path
import sys
import tempfile
import unittest

import audit_validation


class ValidationTests(unittest.TestCase):
    def test_discovers_go_fuzz_target_without_running_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module example.org/demo\n\ngo 1.22\n")
            (root / "example").mkdir()
            (root / "example" / "sample_test.go").write_text("package example\nfunc FuzzExample(f *testing.F) {}\n")
            modules, targets = audit_validation.go_targets(root, [])
            self.assertEqual(len(modules), 1)
            self.assertEqual([(item[2], item[3]) for item in targets], [("example", "FuzzExample")])

    def test_nonzero_test_exit_is_recorded_without_vulnerability_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            result = audit_validation.command_run([sys.executable, "-c", "raise SystemExit(3)"], Path(directory), 5)
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["exit_code"], 3)

    def test_module_setup_failure_is_environment_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            result = audit_validation.command_run([sys.executable, "-c",
                "print('cannot find package example.org/demo'); raise SystemExit(1)"], Path(directory), 5)
            self.assertEqual(result["state"], "environment_blocked")

    def test_js_test_target_follows_source_to_nearest_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
            (root / "web" / "src").mkdir(parents=True)
            (root / "web" / "package.json").write_text('{"scripts":{"test":"vitest run"}}')
            (root / "web" / "src" / "route.ts").write_text("export const route = 1;")
            cases = [{"references": [{"path": "web/src/route.ts"}]}]
            self.assertEqual(audit_validation.js_test_targets(root, cases), [((root / "web").resolve(), "pnpm")])

    def test_missing_js_test_runner_is_environment_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            result = audit_validation.command_run([sys.executable, "-c",
                "print('Error: spawnSync runner ENOENT'); raise SystemExit(1)"], Path(directory), 5)
            self.assertEqual(result["state"], "environment_blocked")


if __name__ == "__main__":
    unittest.main()
