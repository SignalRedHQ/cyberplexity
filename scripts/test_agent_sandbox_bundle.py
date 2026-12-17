#!/usr/bin/env python3
"""Guard the remote skill transport against missing tests or credential files."""
import io
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile

import agent_sandbox_bundle


class AgentSandboxBundleTests(unittest.TestCase):
    def test_semgrep_version_is_not_treated_as_scan_json(self):
        path = Path(__file__).resolve().parents[1] / "skills" / "cyberplexity-remote-test" / "run_checks.py"
        spec = importlib.util.spec_from_file_location("remote_run_checks", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.object(module.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["semgrep", "--version"], 0, "1.189.0\n", "")):
            result = module.execute(["semgrep", "--version"], Path("."), 15)
        self.assertEqual(result["status"], "passed")
        self.assertNotIn("json_parse_error", result)

    def test_remote_matrix_is_incomplete_when_a_check_fails(self):
        path = Path(__file__).resolve().parents[1] / "skills" / "cyberplexity-remote-test" / "run_checks.py"
        spec = importlib.util.spec_from_file_location("remote_run_checks", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.object(module, "verify", return_value={"project_root": ".", "verified_files": 1}), \
                mock.patch.object(module, "execute", side_effect=lambda command, *_args, **_kwargs:
                    {"command": command, "status": "failed" if command[:2] == ["cargo", "fmt"]
                        else "passed"}):
            result = module.main("source.zip")
        self.assertEqual(result["status"], "incomplete")

    def test_outer_skill_contains_complete_source_snapshot_without_env(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "remote-test.zip"
            details = agent_sandbox_bundle.build(bundle)
            with zipfile.ZipFile(bundle) as outer:
                names = outer.namelist()
                self.assertEqual(sum(name.endswith("/SKILL.md") for name in names), 1)
                self.assertEqual(len(names), 5)
                self.assertIn("cyberplexity-remote-test/run_static.py", names)
                with zipfile.ZipFile(io.BytesIO(outer.read(
                        "cyberplexity-remote-test/source.zip"))) as source:
                    source_names = source.namelist()
                    self.assertIn("cyberplexity/COMPUTER-MANIFEST.json", source_names)
                    self.assertEqual(details["source_manifest_sha256"], hashlib.sha256(
                        source.read("cyberplexity/COMPUTER-MANIFEST.json")).hexdigest())
                    self.assertIn("cyberplexity/scripts/test_report_query.py", source_names)
                    self.assertIn("cyberplexity/scripts/test_perplexity_cloud.py", source_names)
                    self.assertFalse(any(name.endswith("/.env") or "/target/" in name
                        for name in source_names))

    def test_verifier_rejects_traversal_directory_entry(self):
        verifier = Path(__file__).resolve().parents[1] / "skills" / "cyberplexity-remote-test" / "verify_source.py"
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "unsafe.zip"
            with zipfile.ZipFile(archive, "w") as output:
                output.writestr("cyberplexity/COMPUTER-MANIFEST.json",
                    json.dumps({"files": {}}))
                output.writestr("cyberplexity/../escape/", "")
            result = subprocess.run(["python3", str(verifier), str(archive)],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unsafe archive path", result.stderr)


if __name__ == "__main__":
    unittest.main()
