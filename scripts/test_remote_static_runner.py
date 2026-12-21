"""Tool setup must be verified before a hosted static scan starts."""
import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest import mock


SKILL = Path(__file__).resolve().parents[1] / "skills" / "cyberplexity-remote-test"
sys.path.insert(0, str(SKILL))
spec = importlib.util.spec_from_file_location("remote_static_runner", SKILL / "run_static.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def test_codeql_defaults_to_verified_public_github_and_can_be_disabled(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "remote", "add", "origin",
                "https://github.com/example/public-repo.git"], check=True)
            public = io.BytesIO(b'{"full_name":"example/public-repo","private":false,"license":{"spdx_id":"MIT"}}')
            private = io.BytesIO(b'{"full_name":"example/public-repo","private":true,"license":{"spdx_id":"MIT"}}')
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner.request, "urlopen", return_value=public):
                self.assertEqual(runner.codeql_eligibility(root)["state"], "public_github_open_source")
            subprocess.run(["git", "-C", str(root), "remote", "set-url", "origin",
                "ssh://git@github.com/example/public-repo.git"], check=True)
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(
                        b'{"full_name":"example/public-repo","private":false,"license":{"spdx_id":"MIT"}}')):
                self.assertEqual(runner.codeql_eligibility(root)["state"], "public_github_open_source")
            (root / "source.ts").write_text("export const safe = true;\n")
            subprocess.run(["git", "-C", str(root), "add", "source.ts"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Test",
                "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "fixture"], check=True)
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(
                        b'{"full_name":"example/public-repo","private":false,"license":{"spdx_id":"MIT"}}')), \
                    mock.patch.object(runner.shutil, "which", return_value=None):
                output = root / "scan-output"
                self.assertEqual(runner.codeql_reports(root, output)[0]["state"], "missing_tool")
                self.assertTrue(output.is_dir())
            copy = root.parent / (root.name + "-copy")
            subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", str(root), str(copy)],
                check=True)
            self.addCleanup(lambda: __import__("shutil").rmtree(copy, ignore_errors=True))
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(
                        b'{"full_name":"example/public-repo","private":false,"license":{"spdx_id":"MIT"}}')):
                self.assertEqual(runner.codeql_eligibility(copy)["state"], "public_github_open_source")
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner.request, "urlopen", return_value=private):
                self.assertFalse(runner.codeql_eligibility(root)["eligible"])
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(
                        b'{"full_name":"example/public-repo","private":false,"license":null}')):
                self.assertEqual(runner.codeql_eligibility(root)["state"],
                    "license_eligibility_unverified")
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}, clear=True):
                self.assertEqual(runner.codeql_eligibility(root)["state"], "operator_confirmed")
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1",
                    "CYBERPLEXITY_CODEQL_DISABLED": "1"}, clear=True):
                self.assertEqual(runner.codeql_eligibility(root)["state"], "disabled_by_user")
                self.assertEqual(runner.codeql_reports(root, root)[0]["state"], "disabled_by_user")

    def test_local_checkout_is_copied_and_pinned_without_github(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "local repo"
            source.mkdir()
            subprocess.run(["git", "init", "--quiet", str(source)], check=True)
            (source / "app.ts").write_text("export const ok = true;\n")
            subprocess.run(["git", "-C", str(source), "add", "app.ts"], check=True)
            subprocess.run(["git", "-C", str(source), "-c", "user.name=Test",
                "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "fixture"], check=True)
            commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"],
                text=True).strip()
            spec = runner.repository_spec("local:" + str(source))
            self.assertEqual(spec["kind"], "local_checkout")
            self.assertEqual(spec["label"], "local/local repo")
            target = root / "copy"
            command = runner.clone_command(spec, target)
            self.assertNotIn("github.com", " ".join(command))
            self.assertEqual(runner.run(command, root, 30)["exit_code"], 0)
            self.assertEqual(runner.run(["git", "checkout", "--detach", commit], target, 30)["exit_code"], 0)
            self.assertEqual(subprocess.check_output(["git", "rev-parse", "HEAD"],
                cwd=target, text=True).strip(), commit)

    def test_local_checkout_requires_absolute_root(self):
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            runner.repository_spec("local:")
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            runner.repository_spec("local:relative/path")

    def test_timed_out_command_is_reaped_before_next_stage(self):
        with TemporaryDirectory() as directory:
            receipt = runner.run([sys.executable, "-c", "import time; time.sleep(10)"],
                Path(directory), 0.05)
        self.assertEqual(receipt["state"], "timed_out")
        self.assertLess(receipt["exit_code"], 0)
        self.assertLess(receipt["elapsed_ms"], 2000)

    def test_existing_tools_are_version_checked_without_install(self):
        with TemporaryDirectory() as directory, \
                mock.patch.object(runner.shutil, "which", side_effect=lambda name: "/bin/" + name), \
                mock.patch.object(runner, "run", return_value={"state": "completed"}) as execute:
            receipts, error = runner.ensure_tools(Path(directory))
        self.assertIsNone(error)
        self.assertEqual(len(receipts), 2)
        self.assertEqual([call.args[0][:2] for call in execute.call_args_list],
            [["cargo", "--version"], ["semgrep", "--version"]])

    def test_pnpm_lockfile_uses_corepack_when_binary_is_absent(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
            def execute(command, cwd, seconds, output=None):
                if output is None:
                    return {"state": "completed", "exit_code": 0, "stdout_tail": "v22.13.0"}
                output.write_text('{"vulnerabilities":{}}')
                return {"state": "completed", "exit_code": 0,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner.shutil, "which",
                    side_effect=lambda name: "/bin/" + name if name == "corepack" else None), \
                    mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root)
            self.assertEqual(reports[0]["command"], ["corepack", "pnpm", "audit", "--json"])
            self.assertEqual(reports[0]["lockfile"], "pnpm-lock.yaml")
            self.assertTrue(reports[0]["json_valid"])

    def test_pnpm_12_pin_falls_back_to_npm_exec_when_corepack_crashes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
            (target / "package.json").write_text('{"packageManager":"pnpm@12.23.0"}')
            def execute(command, cwd, seconds, output=None):
                if output is None:
                    return {"state": "completed", "exit_code": 0, "stdout_tail": "v23.11.0"}
                if command[0] == "corepack":
                    output.write_text("")
                    return {"state": "nonzero_exit", "exit_code": 1, "output_file": str(output),
                        "output_bytes": 0, "command": command,
                        "stderr_tail": "Error: Cannot find module '/x/pnpm/12.23.0/bin/pnpm.cjs'\n"}
                output.write_text('{"advisories":{"1":{}},"metadata":{}}')
                return {"state": "nonzero_exit", "exit_code": 1, "output_file": str(output),
                    "output_bytes": 40, "command": command}
            with mock.patch.object(runner.shutil, "which",
                    side_effect=lambda name: "/bin/" + name if name in ("corepack", "npm") else None), \
                    mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root)
            self.assertEqual(reports[0]["command"], ["npm", "exec", "--yes",
                "--package=pnpm@12.23.0", "--", "pnpm", "audit", "--json"])
            self.assertEqual(reports[0]["first_attempt"]["command"][0], "corepack")
            self.assertEqual((reports[0]["state"], reports[0]["json_valid"],
                reports[0]["reported_entries_count"]), ("nonzero_exit", True, 1))

    def test_audit_without_json_is_failed_with_reason(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
            (target / "package.json").write_text('{"packageManager":"pnpm@12.23.0"}')
            def execute(command, cwd, seconds, output=None):
                if output is None:
                    return {"state": "completed", "exit_code": 0, "stdout_tail": "v23.11.0"}
                output.write_text("")
                return {"state": "nonzero_exit", "exit_code": 1, "output_file": str(output),
                    "output_bytes": 0, "command": command,
                    "stderr_tail": "Error: Cannot find module 'pnpm.cjs'\n"}
            with mock.patch.object(runner.shutil, "which",
                    side_effect=lambda name: "/bin/" + name if name in ("corepack", "npm") else None), \
                    mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root)
            self.assertEqual((reports[0]["state"], reports[0]["json_valid"]), ("failed", False))
            self.assertIn("no JSON output: Error: Cannot find module", reports[0]["reason"])
            scope = runner.scanner_execution(reports, [], [])["scanner_scopes"][0]
            self.assertEqual((scope["state"], scope["reason"][:14]), ("failed", "no JSON output"))

    def test_valid_nonzero_audit_receipt_counts_affected_packages(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "package-lock.json").write_text("{}")
            def execute(command, cwd, seconds, output=None):
                output.write_text(json.dumps({"vulnerabilities": {
                    "alpha": {"severity": "high"}, "beta": {"severity": "medium"}}}))
                return {"state": "nonzero_exit", "exit_code": 1,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root)
            self.assertTrue(reports[0]["json_valid"])
            self.assertEqual((reports[0]["reported_entries_count"],
                reports[0]["reported_entries_kind"]), (2, "affected packages"))
            scope = runner.scanner_execution(reports, [], [])["scanner_scopes"][0]
            self.assertEqual((scope["reported_entries_count"], scope["exit_code"]), (2, 1))

    def test_pnpm_on_node_20_uses_compatible_major(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
            def execute(command, cwd, seconds, output=None):
                if output is None:
                    return {"state": "completed", "exit_code": 0, "stdout_tail": "v20.20.2"}
                output.write_text('{"vulnerabilities":{}}')
                return {"state": "completed", "exit_code": 0,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner.shutil, "which",
                    side_effect=lambda name: "/bin/" + name if name in ("npx", "corepack") else None), \
                    mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root)
            self.assertEqual(reports[0]["command"],
                ["npx", "--yes", "pnpm@10", "audit", "--json"])
            self.assertTrue(reports[0]["json_valid"])

    def test_pnpm_11_pin_uses_node_22_when_sandbox_has_node_20(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
            (target / "package.json").write_text('{"packageManager":"pnpm@11.9.0"}')
            def execute(command, cwd, seconds, output=None):
                if output is None:
                    return {"state": "completed", "exit_code": 0, "stdout_tail": "v20.20.2"}
                output.write_text('{"vulnerabilities":{}}')
                return {"state": "completed", "exit_code": 0,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner.shutil, "which",
                    side_effect=lambda name: "/bin/" + name if name in ("npm", "npx", "corepack") else None), \
                    mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root)
            self.assertEqual(reports[0]["command"], ["npm", "exec", "--yes",
                "--package=node@22", "--package=pnpm@11.9.0", "--", "pnpm", "audit", "--json"])

    def test_lockfile_budget_records_every_omitted_scope(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            for name in ("", "packages/api", "packages/ui", "packages/worker",
                    "packages/cli", "packages/sdk", "tests/fixture", "examples/demo",
                    "node_modules/ignored"):
                folder = target / name
                folder.mkdir(parents=True)
                (folder / "package-lock.json").write_text("{}")
            def execute(command, cwd, seconds, output=None):
                output.write_text('{"vulnerabilities":{}}')
                return {"state": "completed", "exit_code": 0,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner, "run", side_effect=execute) as invoked:
                reports = runner.audit_reports(target, root, 6)
            self.assertEqual(invoked.call_count, 6)
            self.assertEqual(len(reports), 8)
            self.assertEqual(reports[0]["lockfile"], "package-lock.json")
            self.assertEqual([row["state"] for row in reports[-2:]],
                ["skipped_budget", "skipped_budget"])
            self.assertTrue(all("node_modules" not in row["lockfile"] for row in reports))

    def test_zero_lockfile_budget_means_unlimited(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            for name in ("", "packages/a", "packages/b"):
                folder = target / name
                folder.mkdir(parents=True)
                (folder / "package-lock.json").write_text("{}")
            def execute(command, cwd, seconds, output=None):
                output.write_text('{"vulnerabilities":{}}')
                return {"state": "completed", "exit_code": 0,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner, "run", side_effect=execute):
                reports = runner.audit_reports(target, root, 0)
            self.assertEqual(len(reports), 3)
            self.assertTrue(all(row["state"] == "completed" for row in reports))

    def test_codeql_uses_bounded_no_build_languages_and_checks_sarif(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            for name in ("a.ts", "b.js", "c.py", "d.rb"):
                (target / name).write_text("pass\n")
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["database", "analyze"]:
                    path = next(arg.split("=", 1)[1] for arg in command if arg.startswith("--output="))
                    Path(path).write_text(json.dumps({"runs": [{"results": [{}],
                        "invocations": [{"toolExecutionNotifications": [{}]}]}]}))
                return {"state": "completed", "exit_code": 0, "command": command}
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.codeql_reports(target, root, 1)
            self.assertEqual([row["language"] for row in rows],
                ["javascript-typescript", "python", "ruby"])
            self.assertEqual(rows[0]["state"], "completed")
            self.assertTrue(rows[0]["json_valid"])
            self.assertEqual(rows[0]["results_count"], 1)
            self.assertEqual(rows[0]["notifications_count"], 1)
            self.assertEqual(rows[0]["step_timeout_seconds"], 1800)
            self.assertEqual(invoked.call_args_list[1].args[2], 1800)
            self.assertEqual(invoked.call_args_list[2].args[2], 1800)
            self.assertEqual([row["state"] for row in rows[1:]],
                ["skipped_budget", "skipped_budget"])
            self.assertEqual(invoked.call_count, 3)
            self.assertIn("--build-mode=none", invoked.call_args_list[1].args[0])

    def test_typescript_module_extensions_count_as_codeql_sources(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.mts").write_text("export {}\n")
            (root / "config.cts").write_text("export {}\n")
            self.assertEqual(runner.codeql_languages(root), ["javascript-typescript"])
            scopes, unassigned = runner.codeql_source_scopes(root,
                "javascript-typescript", "auto")
            self.assertEqual(scopes[0]["source_files_assigned"], 2)
            self.assertEqual(unassigned, 0)

    def test_large_js_monorepo_uses_leaf_package_scope_and_records_gaps(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package.json").write_text("{}")
            backend = root / "backend"
            frontend = root / "frontend"
            backend.mkdir()
            frontend.mkdir()
            (backend / "package.json").write_text("{}")
            (frontend / "package.json").write_text("{}")
            for index in range(3):
                (backend / f"route{index}.ts").write_text("export {}\n")
            (frontend / "app.tsx").write_text("export {}\n")
            (root / "config.ts").write_text("export {}\n")
            scopes, unassigned = runner.codeql_source_scopes(root, "javascript-typescript", "packages")
            self.assertEqual([(row["scope"], row["source_files_assigned"]) for row in scopes],
                [("backend", 3), ("frontend", 1)])
            self.assertEqual(unassigned, 1)
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["database", "analyze"]:
                    Path(next(arg.split("=", 1)[1] for arg in command
                        if arg.startswith("--output="))).write_text('{"runs":[]}')
                return {"state": "completed", "exit_code": 0}
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.codeql_reports(root, root, max_languages=1,
                    max_scopes_per_language=1, scope_mode="packages")
            self.assertEqual([(row.get("scope"), row["state"]) for row in rows],
                [("frontend", "skipped_budget"), ("unassigned_sources", "unscanned_sources"),
                    ("backend", "completed")])
            self.assertIn("--source-root=" + str(backend), invoked.call_args_list[1].args[0])

    def test_scope_offset_moves_to_next_package_wave_without_repeating_first(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name, count in (("first", 3), ("second", 2), ("third", 1)):
                folder = root / name
                folder.mkdir()
                (folder / "package.json").write_text("{}")
                for index in range(count):
                    (folder / f"file{index}.ts").write_text("export {}\n")
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["database", "analyze"]:
                    Path(next(arg.split("=", 1)[1] for arg in command
                        if arg.startswith("--output="))).write_text('{"runs":[]}')
                return {"state": "completed", "exit_code": 0}
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.codeql_reports(root, root, max_languages=1,
                    max_scopes_per_language=1, scope_mode="packages", scope_offset=1)
            self.assertEqual([(row.get("scope"), row["state"]) for row in rows],
                [("first", "skipped_offset"), ("third", "skipped_budget"),
                    ("second", "completed")])
            self.assertIn("--source-root=" + str(root / "second"),
                invoked.call_args_list[1].args[0])
            self.assertEqual(runner.scanner_execution([], rows, [])["attempted_scopes"], 1)

    def test_large_package_prefers_dense_src_tree_and_counts_exterior(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("server", "client"):
                package = root / name
                (package / "src").mkdir(parents=True)
                (package / "package.json").write_text("{}")
            for index in range(500):
                (root / "server/src" / f"route{index}.ts").write_text("export {}\n")
            (root / "server" / "config.ts").write_text("export {}\n")
            (root / "client/src/app.tsx").write_text("export {}\n")
            scopes, unassigned = runner.codeql_source_scopes(root,
                "javascript-typescript", "packages")
            self.assertEqual(scopes[0]["scope"], "server/src")
            self.assertEqual(scopes[0]["source_files_assigned"], 500)
            self.assertEqual(unassigned, 1)

    def test_oversized_package_is_partitioned_and_prioritizes_route_scope(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            server = root / "server"
            client = root / "client"
            for package in (server, client):
                (package / "src").mkdir(parents=True)
                (package / "package.json").write_text("{}")
            for folder, count in ((server / "src/routes", 1700),
                    (server / "src/services", 1400), (client / "src/pages", 2500)):
                folder.mkdir()
                for index in range(count):
                    (folder / f"file{index}.ts").write_text("export {}\n")
            scopes, unassigned = runner.codeql_source_scopes(root,
                "javascript-typescript", "auto")
            self.assertEqual([(row["scope"], row["source_files_assigned"])
                for row in scopes], [("server/src/routes", 1700),
                ("server/src/services", 1400), ("client/src", 2500)])
            self.assertEqual(unassigned, 0)

    def test_codeql_sarif_paths_are_resolved_against_pinned_source(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "backend/src"
            source.mkdir(parents=True)
            (source / "query.ts").write_text("export {}\n")
            (source / "space name.ts").write_text("export {}\n")
            sarif = {"runs": [{"results": [{"locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "query.ts", "uriBaseId": "%SRCROOT%"}}}],
                "codeFlows": [{"threadFlows": [{"locations": [{"location": {
                    "physicalLocation": {"artifactLocation": {"uri": "space%20name.ts"}}}}]}]}]}],
                "artifacts": [{"location": {"uri": "../escape.ts"}}]}]}
            counts = runner.normalize_sarif_paths(sarif, root, source)
            self.assertEqual(counts, {"locations_checked": 3,
                "locations_rewritten": 2, "locations_unresolved": 1})
            self.assertEqual(sarif["runs"][0]["results"][0]["locations"][0]
                ["physicalLocation"]["artifactLocation"]["uri"], "backend/src/query.ts")
            self.assertEqual(sarif["runs"][0]["results"][0]["codeFlows"][0]
                ["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]
                ["artifactLocation"]["uri"], "backend/src/space%20name.ts")

    def test_codeql_auto_install_uses_verified_language_bundle(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "app.ts").write_text("const x = 1\n")
            release = {"tag_name": "codeql-bundle-v2.27.7", "assets": []}
            installed_cli = root / "codeql-tools/javascript-typescript/extracted/codeql/codeql"
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["database", "analyze"]:
                    Path(next(x.split("=", 1)[1] for x in command if x.startswith("--output="))).write_text('{"runs":[]}')
                return {"state": "completed", "exit_code": 0, "command": command}
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value=None), \
                    mock.patch.object(runner, "codeql_release", return_value=release), \
                    mock.patch.object(runner, "install_codeql_bundle", return_value=(installed_cli,
                        {"state": "completed", "release_tag": release["tag_name"]})) as install, \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.codeql_reports(target, root, 1, auto_install=True)
            install.assert_called_once_with("javascript-typescript", root, release)
            self.assertEqual(rows[0]["state"], "completed")
            self.assertEqual(rows[0]["install"]["release_tag"], "codeql-bundle-v2.27.7")
            self.assertTrue(rows[0]["json_valid"])
            self.assertEqual(invoked.call_args_list[0].args[0][0], str(installed_cli))

    def test_codeql_replaces_cli_without_security_query_packs(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.js").write_text("module.exports = 1\n")
            new_cli = root / "codeql-tools/javascript-typescript/extracted/codeql/codeql"
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["resolve", "queries"]:
                    return {"state": "nonzero_exit", "exit_code": 2}
                if command[1:3] == ["database", "analyze"]:
                    Path(next(x.split("=", 1)[1] for x in command if x.startswith("--output="))).write_text('{"runs":[]}')
                return {"state": "completed", "exit_code": 0}
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                    mock.patch.object(runner, "codeql_release", return_value={"tag_name": "codeql-bundle-v2.27.7"}), \
                    mock.patch.object(runner, "install_codeql_bundle", return_value=(new_cli,
                        {"state": "completed"})) as install, \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.codeql_reports(root, root, 1, auto_install=True)
            install.assert_called_once()
            self.assertEqual(rows[0]["state"], "completed")
            self.assertEqual(rows[0]["suite_check"]["state"], "nonzero_exit")
            self.assertEqual(invoked.call_args_list[1].args[0][0], str(new_cli))

    def test_go_codeql_uses_autobuild_and_go_security_suite(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "main.go").write_text("package main\nfunc main() {}\n")
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["database", "analyze"]:
                    Path(next(x.split("=", 1)[1] for x in command if x.startswith("--output="))).write_text('{"runs":[]}')
                return {"state": "completed", "exit_code": 0}
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.codeql_reports(target, root, 1)
            self.assertEqual(rows[0]["state"], "completed")
            self.assertEqual(rows[0]["build_mode"], "autobuild")
            self.assertIn("--build-mode=autobuild", invoked.call_args_list[1].args[0])
            self.assertIn("codeql/go-queries:codeql-suites/go-security-extended.qls",
                invoked.call_args_list[2].args[0])

    def test_codeql_budget_marks_unselected_languages_even_without_tool(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("a.ts", "b.ts", "c.py", "d.rb"):
                (root / name).write_text("x\n")
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}), \
                    mock.patch.object(runner.shutil, "which", return_value=None):
                rows = runner.codeql_reports(root, root, 1, auto_install=False)
            self.assertEqual([row["state"] for row in rows],
                ["missing_tool", "skipped_budget", "skipped_budget"])

    def test_codeql_bundle_digest_checked_before_extracting(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            data = b"invalid archive bytes"
            release = {"tag_name": "codeql-bundle-v2.27.7", "assets": [{
                "name": "codeql-bundle-javascript-linux64.tar.zst", "size": len(data),
                "digest": "sha256:" + "0" * 64,
                "browser_download_url": "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-javascript-linux64.tar.zst"}]}
            with mock.patch.object(runner.sys, "platform", "linux"), \
                    mock.patch.object(runner.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(data)):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    runner.install_codeql_bundle("javascript-typescript", root, release)
            self.assertNotEqual(hashlib.sha256(data).hexdigest(), release["assets"][0]["digest"][7:])

    def test_codeql_bundle_safe_extract_and_version_receipt(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w") as archive:
                payload = b"#!/bin/sh\n"
                info = tarfile.TarInfo("codeql/codeql")
                info.mode = 0o755
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            data = raw.getvalue()
            release = {"tag_name": "codeql-bundle-v2.27.7", "assets": [{
                "name": "codeql-bundle-javascript-linux64.tar.zst", "size": len(data),
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "browser_download_url": "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-javascript-linux64.tar.zst"}]}
            class PlainReader:
                def stream_reader(self, source): return source
            with mock.patch.object(runner.sys, "platform", "linux"), \
                    mock.patch.object(runner.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(data)), \
                    mock.patch.object(runner.importlib, "import_module", return_value=type("Zstd", (), {"ZstdDecompressor": PlainReader})), \
                    mock.patch.object(runner, "run", return_value={"state": "completed", "exit_code": 0}):
                cli, receipt = runner.install_codeql_bundle("javascript-typescript", root, release)
            self.assertTrue(cli.is_file())
            self.assertEqual(receipt["sha256"], release["assets"][0]["digest"][7:])
            self.assertEqual(receipt["state"], "completed")

    def test_codeql_bundle_rejects_archive_path_escape(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w") as archive:
                payload = b"unsafe"
                info = tarfile.TarInfo("../../escape")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            data = raw.getvalue()
            release = {"tag_name": "codeql-bundle-v2.27.7", "assets": [{
                "name": "codeql-bundle-javascript-linux64.tar.zst", "size": len(data),
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "browser_download_url": "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-javascript-linux64.tar.zst"}]}
            class PlainReader:
                def stream_reader(self, source): return source
            with mock.patch.object(runner.sys, "platform", "linux"), \
                    mock.patch.object(runner.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(runner.request, "urlopen", return_value=io.BytesIO(data)), \
                    mock.patch.object(runner.importlib, "import_module", return_value=type("Zstd", (), {"ZstdDecompressor": PlainReader})):
                with self.assertRaises(tarfile.TarError):
                    runner.install_codeql_bundle("javascript-typescript", root, release)
            self.assertFalse((root / "escape").exists())

    def test_cargo_audit_runs_outside_untrusted_checkout_and_validates_json(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            (target / "crate").mkdir(parents=True)
            (target / "crate" / "Cargo.lock").write_text("lock\n")
            def execute(command, cwd, seconds, output=None):
                output.write_text('{"lockfile":{"dependency-count":9},"vulnerabilities":{"count":1,"list":[{}]},"warnings":{"unmaintained":[{}]}}')
                return {"state": "nonzero_exit", "exit_code": 1,
                    "output_file": str(output), "command": command}
            with mock.patch.object(runner.shutil, "which", return_value="/bin/cargo"), \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                reports = runner.cargo_audit_reports(target, root)
            self.assertEqual(reports[0]["lockfile"], "crate/Cargo.lock")
            self.assertTrue(reports[0]["json_valid"])
            self.assertEqual(reports[0]["vulnerabilities_reported"], 1)
            self.assertEqual(reports[0]["warnings_reported"], 1)
            self.assertEqual(reports[0]["dependencies_checked"], 9)
            self.assertEqual(invoked.call_args.args[1], root)
            self.assertEqual(invoked.call_args.args[0][-2:],
                ["--file", str((target / "crate" / "Cargo.lock").resolve())])

    def test_cargo_audit_missing_tool_is_explicit_for_each_lockfile(self):
        with TemporaryDirectory() as directory, \
                mock.patch.object(runner.shutil, "which", return_value=None), \
                mock.patch.object(runner, "run") as invoked:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "Cargo.lock").write_text("lock\n")
            reports = runner.cargo_audit_reports(target, root)
            self.assertEqual(reports[0]["state"], "missing_tool")
            invoked.assert_not_called()

    def test_cargo_audit_auto_install_stays_outside_checkout(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo"
            target.mkdir()
            (target / "Cargo.lock").write_text("lock\n")
            def execute(command, cwd, seconds, output=None):
                if command[1:3] == ["install", "cargo-audit"]:
                    binary = root / "cargo-audit-tool/bin/cargo-audit"
                    binary.parent.mkdir(parents=True)
                    binary.write_text("binary")
                if output is not None:
                    output.write_text('{"lockfile":{"dependency-count":1},"vulnerabilities":{"list":[]}}')
                return {"state": "completed", "exit_code": 0, "command": command}
            with mock.patch.dict(os.environ, os.environ.copy()), \
                    mock.patch.object(runner.shutil, "which",
                        side_effect=lambda name: "/usr/bin/cargo" if name == "cargo" else None), \
                    mock.patch.object(runner, "run", side_effect=execute) as invoked:
                rows = runner.cargo_audit_reports(target, root, 1, auto_install=True)
            self.assertEqual(rows[0]["state"], "completed")
            self.assertTrue(rows[0]["json_valid"])
            self.assertEqual(rows[0]["install"]["state"], "completed")
            self.assertEqual(invoked.call_args_list[0].args[0][:3],
                ["/usr/bin/cargo", "install", "cargo-audit"])
            self.assertEqual(invoked.call_args_list[1].args[0],
                ["/usr/bin/cargo", "audit", "--version"])
            self.assertEqual(invoked.call_args_list[2].args[1], root)

    def test_codeql_rejects_invalid_memory_budget(self):
        with TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1",
                    "CYBERPLEXITY_CODEQL_RAM_MB": "unlimited"}), \
                mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                mock.patch.object(runner, "run") as invoked:
            root = Path(directory)
            (root / "source.ts").write_text("export {}\n")
            self.assertEqual(runner.codeql_reports(root, root)[0]["state"],
                "invalid_memory_budget")
            invoked.assert_not_called()

    def test_codeql_rejects_invalid_step_timeout(self):
        with TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1",
                    "CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS": "unlimited"}), \
                mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                mock.patch.object(runner, "run") as invoked:
            root = Path(directory)
            (root / "source.ts").write_text("export {}\n")
            self.assertEqual(runner.codeql_reports(root, root)[0]["state"],
                "invalid_time_budget")
            invoked.assert_not_called()

    def test_final_artifacts_are_copied_inside_share_workspace(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            report = root / "baseline.json"
            dashboard = root / "dashboard.html"
            report.write_text('{"schema_version":8}')
            dashboard.write_text("<html>report</html>")
            share = workspace / "artifacts"
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_SHARE_DIR": str(share)}):
                delivered = runner.deliver_artifacts(report, dashboard, workspace)
            self.assertEqual(Path(delivered["baseline.json"]).read_bytes(), report.read_bytes())
            self.assertEqual(Path(delivered["dashboard.html"]).read_bytes(), dashboard.read_bytes())
            outside = root / "outside"
            with mock.patch.dict(os.environ, {"CYBERPLEXITY_SHARE_DIR": str(outside)}):
                with self.assertRaises(ValueError):
                    runner.deliver_artifacts(report, dashboard, workspace)

    def test_codeql_install_does_not_imply_license_eligibility(self):
        with TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": ""}), \
                mock.patch.object(runner.shutil, "which", return_value="/usr/bin/codeql"), \
                mock.patch.object(runner, "run") as invoked:
            root = Path(directory)
            (root / "source.ts").write_text("export {}\n")
            rows = runner.codeql_reports(root, root)
            self.assertEqual(rows[0]["state"], "license_eligibility_unverified")
            invoked.assert_not_called()

    def test_snyk_requires_tool_and_credential_without_running(self):
        with TemporaryDirectory() as directory, \
                mock.patch.object(runner, "run") as invoked, \
                mock.patch.dict(os.environ, {}, clear=True):
            root = Path(directory)
            with mock.patch.object(runner.shutil, "which", return_value=None):
                self.assertEqual(runner.snyk_reports(root, root)[0]["state"], "missing_prerequisites")
                with mock.patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}):
                    self.assertEqual(runner.snyk_reports(root, root)[0]["state"], "missing_tool")
            with mock.patch.object(runner.shutil, "which", return_value="/usr/bin/snyk"):
                self.assertEqual(runner.snyk_reports(root, root)[0]["state"], "missing_credentials")
            invoked.assert_not_called()

    def test_scanner_execution_separates_valid_advisory_exit_from_missing_engine(self):
        execution = runner.scanner_execution(
            [{"tool": "npm audit", "state": "nonzero_exit", "json_valid": True}],
            [{"tool": "codeql", "state": "missing_tool"}], [])
        self.assertEqual(execution["attempted_scopes"], 1)
        self.assertEqual(execution["completed_scopes"], 1)
        self.assertEqual(execution["state"], "partial")
        codeql = runner.scanner_execution([], [{"tool": "codeql", "language": "go",
            "build_mode": "autobuild", "state": "completed", "json_valid": True,
            "install": {"state": "completed", "release_tag": "codeql-bundle-v2.27.7",
                "asset": "codeql-bundle-go-linux64.tar.zst", "sha256": "a" * 64}}], [])
        self.assertEqual(codeql["scanner_scopes"][0]["build_mode"], "autobuild")
        self.assertEqual(codeql["scanner_scopes"][0]["bundle_release"], "codeql-bundle-v2.27.7")
        failed = runner.scanner_execution([], [{"tool": "codeql", "language": "javascript-typescript",
            "state": "analysis_failed", "create": {"state": "completed", "elapsed_ms": 4000},
            "analyze": {"state": "timed_out", "elapsed_ms": 2400000,
                "stderr_tail": "query exceeded budget"}}], [])["scanner_scopes"][0]
        self.assertEqual(failed["reason"], "analysis_timed_out")
        self.assertEqual(failed["analyze_elapsed_ms"], 2400000)
        self.assertIn("exceeded budget", failed["stderr_tail"])

    def test_baseline_exit_one_is_expected_only_for_review_required(self):
        self.assertEqual(runner.baseline_exit_state({"exit_code": 1},
            {"decision": "review_required"}), "completed")
        self.assertEqual(runner.baseline_exit_state({"exit_code": 1},
            {"decision": "no_flags_in_checked_evidence"}), "baseline_exit_mismatch")
        self.assertEqual(runner.baseline_exit_state({"exit_code": 2},
            {"decision": "incomplete"}), "baseline_incomplete")



class CodeqlThreadsAndSalvageTest(unittest.TestCase):
    def test_auto_threads_subtract_load_and_never_drop_below_one(self):
        with mock.patch.object(runner.os, "cpu_count", return_value=16), \
                mock.patch.object(runner.os, "getloadavg", return_value=(5.4, 0, 0)):
            self.assertEqual(runner.codeql_threads("auto"), 10)
        with mock.patch.object(runner.os, "cpu_count", return_value=4), \
                mock.patch.object(runner.os, "getloadavg", return_value=(9.0, 0, 0)):
            self.assertEqual(runner.codeql_threads("auto"), 1)
        self.assertEqual(runner.codeql_threads("6"), 6)
        for bad in ("0", "-2", "many"):
            with self.assertRaises(ValueError):
                runner.codeql_threads(bad)

    def test_timed_out_analysis_keeps_finished_query_results(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "db"
            finished = database / "results" / "codeql" / "python-queries" / "Security" / "CWE-089"
            finished.mkdir(parents=True)
            (finished / "SqlInjection.bqrs").write_bytes(b"x")
            sarif = root / "out.sarif"
            cli = root / "codeql"
            cli.write_text("#!/bin/sh\n"
                "if [ \"$1\" = resolve ]; then echo '[\"/q/Security/CWE-089/SqlInjection.ql\", "
                "\"/q/Security/CWE-918/FullServerSideRequestForgery.ql\"]'; exit 0; fi\n"
                "for a; do case $a in --output=*) echo '{\"runs\":[]}' > \"${a#--output=}\";; esac; done\n")
            cli.chmod(0o755)
            row = {"suite": "codeql/python-queries:codeql-suites/python-security-extended.qls",
                   "state": "analysis_failed"}
            runner.salvage_codeql_results(cli, database, row, sarif, root)
            self.assertEqual(row["state"], "partial_results")
            self.assertEqual(row["queries_finished"],
                             ["codeql/python-queries:Security/CWE-089/SqlInjection.ql"])
            self.assertEqual(row["queries_planned"], 2)
            self.assertEqual(row["queries_unfinished"], ["/q/Security/CWE-918/FullServerSideRequestForgery.ql"])
            self.assertTrue(sarif.is_file())

    def test_timed_out_analysis_without_finished_queries_stays_failed(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            row = {"suite": "s", "state": "analysis_failed"}
            runner.salvage_codeql_results(root / "missing-codeql", root / "db", row, root / "o.sarif", root)
            self.assertEqual(row["state"], "analysis_failed")
            self.assertEqual(row["queries_finished"], [])

if __name__ == "__main__":
    unittest.main()
