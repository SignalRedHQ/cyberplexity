"""Evidence gates for the remotely executed static baseline."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

import perplexity_remote_static


class RemoteStaticTests(unittest.TestCase):
    def test_receipt_requires_successful_static_sandbox_command(self):
        receipt = {"state": "completed", "repo": "owner/repo", "commit": "a" * 40,
            "report_schema": 8}
        response = {"output": [{"type": "sandbox_results", "code": "python3 run_static.py source.zip owner/repo SHA /tmp/out",
            "results": [{"exit_code": 0, "status": "completed",
                "stdout": perplexity_remote_static.MARKER + json.dumps(receipt)}]}]}
        self.assertEqual(perplexity_remote_static.extract_receipt(response), receipt)
        response["output"][0]["results"][0]["exit_code"] = 2
        with self.assertRaises(ValueError):
            perplexity_remote_static.extract_receipt(response)
        response["output"][0]["results"][0]["exit_code"] = 0
        response["output"][0]["results"][0]["status"] = "timed_out"
        with self.assertRaises(ValueError):
            perplexity_remote_static.extract_receipt(response)

    def test_detail_receipt_retains_lockfile_scopes_from_short_marker(self):
        receipt = {"state": "completed", "repo": "owner/repo", "commit": "a" * 40,
            "report_schema": 8, "max_lockfiles_per_manager": 0,
            "sca": [{"tool": "pnpm audit", "lockfile": "pnpm-lock.yaml",
                "state": "skipped_budget", "json_valid": False}]}
        summary = {"state": "completed", "repo": "owner/repo", "commit": "a" * 40,
            "report_schema": 8, "max_lockfiles_per_manager": 0,
            "scanner_scopes": [{"tool": "pnpm audit", "lockfile": "pnpm-lock.yaml",
                "state": "skipped_budget"}]}
        stdout = ("CYBERPLEXITY_STATIC_SUMMARY=" + json.dumps(summary) + "\n" +
            perplexity_remote_static.MARKER + json.dumps(receipt))
        response = {"output": [{"type": "sandbox_results", "code": "python3 run_static.py source.zip owner/repo SHA /tmp/out 0",
            "results": [{"exit_code": 0, "status": "completed", "stdout": stdout}]}]}
        checked = perplexity_remote_static.extract_receipt(response)
        self.assertEqual(checked["receipt_source"], "runner_detail_and_summary_markers")
        self.assertEqual(checked["scanner_scopes"], summary["scanner_scopes"])
        summary["commit"] = "b" * 40
        response["output"][0]["results"][0]["stdout"] = (
            "CYBERPLEXITY_STATIC_SUMMARY=" + json.dumps(summary) + "\n" +
            perplexity_remote_static.MARKER + json.dumps(receipt))
        with self.assertRaises(ValueError):
            perplexity_remote_static.extract_receipt(response)

    def test_static_prompt_names_pinned_revision_and_artifacts(self):
        value = perplexity_remote_static.prompt("owner/repo", "b" * 40, 0, 1)
        self.assertIn("owner/repo", value)
        self.assertIn("b" * 40, value)
        self.assertIn("baseline.json", value)
        self.assertIn("Pass 0, 1, and 2 as the final", value)
        self.assertIn("/tmp/cyberplexity-static", value)
        self.assertIn("CYBERPLEXITY_SHARE_DIR=/home/user/workspace/cyberplexity-artifacts", value)
        self.assertIn("using share_file", value)
        self.assertIn("Start run_static.py once in the background", value)
        self.assertIn("exit code written to a separate status file", value)
        self.assertIn("CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS=1800", value)
        self.assertIn("CYBERPLEXITY_CODEQL_SCOPE_MODE=auto", value)
        self.assertIn("CYBERPLEXITY_CODEQL_SCOPE_OFFSET=0", value)
        self.assertIn("CYBERPLEXITY_CODEQL_AUTO_INSTALL=1", value)
        self.assertIn("Run CodeQL by default", value)
        self.assertNotIn("Do not set CYBERPLEXITY_CODEQL_ELIGIBLE or install CodeQL", value)
        self.assertIn("do not rerun or repair those scopes", value)
        self.assertIn("about every four minutes", value)

    def test_eligible_prompt_sets_remote_codeql_install_flags(self):
        value = perplexity_remote_static.prompt("owner/repo", "b" * 40, 2, 1, True, "auto")
        self.assertIn("CYBERPLEXITY_CODEQL_ELIGIBLE=1", value)
        self.assertIn("CYBERPLEXITY_CODEQL_AUTO_INSTALL=1", value)
        self.assertIn("CYBERPLEXITY_CARGO_AUDIT_AUTO_INSTALL=1", value)
        self.assertIn("caller established CodeQL eligibility", value)
        disabled = perplexity_remote_static.prompt("owner/repo", "b" * 40, 2, 1, True, "never")
        self.assertIn("CYBERPLEXITY_CODEQL_AUTO_INSTALL=0", disabled)
        next_wave = perplexity_remote_static.prompt("owner/repo", "b" * 40,
            codeql_scope_offset=2)
        self.assertIn("CYBERPLEXITY_CODEQL_SCOPE_OFFSET=2", next_wave)
        opted_out = perplexity_remote_static.prompt("owner/repo", "b" * 40,
            codeql_disabled=True)
        self.assertIn("CYBERPLEXITY_CODEQL_DISABLED=1", opted_out)

    def test_scanner_receipts_must_agree_with_opt_out(self):
        validate = perplexity_remote_static.validate_codeql_receipt
        off = {"tool": "codeql", "state": "disabled_by_user"}
        done = {"tool": "codeql", "state": "completed"}
        validate({"scanner_scopes": [off]}, True)
        with self.assertRaisesRegex(ValueError, "opt-out"):
            validate({"codeql": [off], "scanner_scopes": [done]}, True)
        with self.assertRaisesRegex(ValueError, "opt-out"):
            validate({"scanner_scopes": [off]}, False)
        for malformed in ({"codeql": [None]}, {"codeql": [{}]}, {"scanner_scopes": None}):
            with self.assertRaises(ValueError):
                validate(malformed, False)

    def test_summary_from_sandbox_parsed_marker_is_labeled(self):
        response = {"output": [{"type": "sandbox_results",
            "code": "python3 run_static.py source.zip owner/repo SHA /tmp/out; "
                "t.index('CYBERPLEXITY_STATIC_RESULTS='); json.loads(line[28:])",
            "results": [{"exit_code": 0, "status": "completed", "stdout":
                "rc=0\nstate completed\nrepo owner/repo\ncommit " + "a" * 40 +
                "\nreport_schema 8\nreport_mode offline\nreport_decision review_required\n"}]}]}
        receipt = perplexity_remote_static.extract_receipt(response)
        self.assertEqual(receipt["receipt_source"], "sandbox_parsed_long_marker")
        self.assertEqual(receipt["report_schema"], 8)

    def test_background_runner_receipt_requires_exit_and_parsed_log_marker(self):
        commit = "a" * 40
        launch = {"type": "sandbox_results", "code":
            "python3 run_static.py source.zip owner/repo " + commit +
            " /tmp/out > /tmp/static.log 2>&1; echo $? > /tmp/static.status",
            "results": [{"status": "completed", "exit_code": 1, "stdout": ""}]}
        status = {"type": "sandbox_results", "code": "cat /tmp/static.status",
            "results": [{"status": "completed", "exit_code": 0, "stdout": "0\n"}]}
        parse = {"type": "sandbox_results", "code":
            "grep -a CYBERPLEXITY_STATIC_RESULTS /tmp/static.log | python3 -c '"
            "l=input();d=json.loads(l);for k,v in d.items(): print(k, json.dumps(v))'",
            "results": [{"status": "completed", "exit_code": 0,
                "stdout": "state \"completed\"\nrepo \"owner/repo\"\ncommit \"" + commit +
                    "\"\nreport_schema 8\nreport_decision \"review_required\"\n"
                    "max_lockfiles_per_manager 6\nmax_codeql_languages 1\n"
                    "codeql_eligible true\ncodeql_auto_install true\n"
                    "cargo_audit_auto_install true\n"}]}
        response = {"output": [launch, status, parse]}
        receipt = perplexity_remote_static.extract_receipt(response)
        self.assertEqual(receipt["receipt_source"], "sandbox_parsed_background_marker")
        self.assertEqual(receipt["commit"], commit)
        response["output"][1]["results"][0]["stdout"] = "1\n"
        with self.assertRaises(ValueError):
            perplexity_remote_static.extract_receipt(response)

    def test_background_short_marker_requires_successful_exit_status(self):
        commit = "a" * 40
        summary = {"state": "completed", "repo": "owner/repo", "commit": commit,
            "report_schema": 8, "report_decision": "review_required",
            "max_lockfiles_per_manager": 6, "max_codeql_languages": 1}
        response = {"output": [
            {"type": "sandbox_results", "code": "python3 run_static.py source.zip owner/repo " + commit +
                " /tmp/out > /tmp/static.log 2>&1; echo $? > /tmp/static.status",
                "results": [{"status": "completed", "exit_code": 0, "stdout": ""}]},
            {"type": "sandbox_results", "code": "cat /tmp/static.status",
                "results": [{"status": "completed", "exit_code": 0, "stdout": "0\n"}]},
            {"type": "sandbox_results", "code": "grep CYBERPLEXITY_STATIC_SUMMARY /tmp/static.log",
                "results": [{"status": "completed", "exit_code": 0,
                    "stdout": "CYBERPLEXITY_STATIC_SUMMARY=" + json.dumps(summary)}]}]}
        receipt = perplexity_remote_static.extract_receipt(response)
        self.assertEqual(receipt["receipt_source"], "sandbox_background_summary_marker")
        response["output"][1]["results"][0]["stdout"] = "1\n"
        with self.assertRaises(ValueError):
            perplexity_remote_static.extract_receipt(response)

    def test_truncated_long_marker_uses_verified_launch_and_zero_exit(self):
        commit = "a" * 40
        launch_code = ("CYBERPLEXITY_CARGO_AUDIT_AUTO_INSTALL=1 "
            "CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS=2400 "
            "CYBERPLEXITY_CODEQL_ELIGIBLE=1 CYBERPLEXITY_CODEQL_AUTO_INSTALL=1 "
            "python3 run_static.py source.zip owner/repo " + commit +
            " /tmp/cyberplexity-static 6 1 > /tmp/static.log 2>&1; echo $? > /tmp/static.status")
        marker = ("CYBERPLEXITY_STATIC_RESULTS={\"state\":\"completed\",\"repo\":\"owner/repo\","
            "\"commit\":\"" + commit + "\",\"verified_harness_files\":104,\"report_schema\":8,"
            "\"report_mode\":\"offline\",\"report_decision\":\"review_required\","
            "\"baseline_exit_code\":1,\"receipts\":[")
        response = {"output": [
            {"type": "sandbox_results", "code": launch_code,
                "results": [{"status": "completed", "exit_code": 0, "stdout": ""}]},
            {"type": "sandbox_results", "code": "cat /tmp/static.status",
                "results": [{"status": "completed", "exit_code": 0, "stdout": "0\n"}]},
            {"type": "sandbox_results", "code": "grep -a CYBERPLEXITY_STATIC_RESULTS /tmp/static.log | head -c 6000",
                "results": [{"status": "completed", "exit_code": 0, "stdout": marker}]}]}
        receipt = perplexity_remote_static.extract_receipt(response)
        self.assertEqual(receipt["receipt_source"], "sandbox_truncated_marker_launch_and_exit")
        self.assertEqual(receipt["codeql_step_timeout_seconds"], 2400)
        combined = {"output": [response["output"][0],
            {"type": "sandbox_results",
                "code": "cat /tmp/static.status; grep -a CYBERPLEXITY_STATIC_RESULTS /tmp/static.log | cut -c1-6000",
                "results": [{"status": "completed", "exit_code": 0,
                    "stdout": "0\n" + marker}]}]}
        self.assertEqual(perplexity_remote_static.extract_receipt(combined)["receipt_source"],
            "sandbox_truncated_marker_launch_and_exit")
        response["output"][0]["code"] = launch_code.replace(
            "CYBERPLEXITY_CODEQL_ELIGIBLE=1", "CYBERPLEXITY_CODEQL_SCOPE_MODE=packages CYBERPLEXITY_CODEQL_ELIGIBLE=1"
        ).replace(" 6 1 >", " 6 1 3 >")
        updated = perplexity_remote_static.extract_receipt(response)
        self.assertEqual(updated["max_codeql_scopes_per_language"], 3)
        self.assertEqual(updated["codeql_scope_mode"], "packages")
        response["output"][1]["results"][0]["stdout"] = "1\n"
        with self.assertRaises(ValueError):
            perplexity_remote_static.extract_receipt(response)

    def test_dashboard_transport_beacon_is_removed_only_on_exact_size_match(self):
        original = b"<html>report</html>"
        beacon = (b'<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js/x" '
            b'integrity="sha512-x" data-cf-beacon=\'{"token":"x"}\' crossorigin="anonymous"></script>\n')
        cleaned, adjustment = perplexity_remote_static.normalize_download(
            original + beacon, len(original), "dashboard.html")
        self.assertEqual(cleaned, original)
        self.assertEqual(adjustment, "removed_transport_injected_cloudflare_beacon")
        with self.assertRaises(ValueError):
            perplexity_remote_static.normalize_download(original + beacon, len(original) + 1, "dashboard.html")

    def test_incomplete_agent_response_with_verified_command_and_files_is_accepted(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            commit = "a" * 40
            report = json.dumps({"schema_version": 8, "security_review": {}}).encode()
            dashboard = b"<html>report</html>"
            receipt = {"state": "completed", "repo": "owner/repo", "commit": commit,
                "report_schema": 8, "max_lockfiles_per_manager": 1,
                "max_codeql_languages": 1, "max_codeql_scopes_per_language": 2,
                "codeql_scope_mode": "auto", "codeql_step_timeout_seconds": 1800,
                "cargo_audit_auto_install": True, "codeql_auto_install": True,
                "codeql": [{"tool": "codeql", "state": "no_supported_language"}]}
            response = {"status": "incomplete", "output": [{"type": "sandbox_results",
                "code": "python3 run_static.py source.zip owner/repo SHA /tmp/out",
                "results": [{"exit_code": 0, "status": "completed",
                    "stdout": perplexity_remote_static.MARKER + json.dumps(receipt)}]}]}
            submitted = []
            def fake_api(key, path, payload=None, raw=False):
                if path == "":
                    submitted.append(payload)
                    return {"id": "resp_test", "status": "queued"}
                if path == "/resp_test": return response
                if path == "/resp_test/files": return {"data": [
                    {"id": "file_report", "filename": "baseline.json", "bytes": len(report)},
                    {"id": "file_dashboard", "filename": "dashboard.html", "bytes": len(dashboard)}]}
                if path == "/resp_test/files/file_report/content": return report
                if path == "/resp_test/files/file_dashboard/content": return dashboard
                raise AssertionError(path)
            args = SimpleNamespace(github_repo="owner/repo", github_ref=commit,
                source_skill_id="skill_abc", github_connector=False,
                state=root / "state.json", baseline=root / "baseline.json",
                dashboard=root / "dashboard.html", env_file=root / ".env",
                model="model", max_minutes=1, max_lockfiles_per_manager=1,
                max_codeql_languages=1, codeql_eligible=False, codeql_install="auto",
                cargo_audit_install="auto")
            with mock.patch.object(perplexity_remote_static.deep_audit, "load_env"), \
                    mock.patch.dict(os.environ, {"PERPLEXITY_API_KEY": "test"}), \
                    mock.patch.object(perplexity_remote_static, "api", side_effect=fake_api):
                state = perplexity_remote_static.run(args)
            self.assertEqual(state["status"], "verified")
            self.assertEqual(args.baseline.read_bytes(), report)
            self.assertEqual(submitted[0]["max_steps"], 60)


if __name__ == "__main__":
    unittest.main()
