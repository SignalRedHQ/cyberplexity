import json
import os
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path
from unittest.mock import patch

import view_runs


def wait_for(check, seconds=10):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if check():
            return True
        time.sleep(0.05)
    return False


class RunTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.reports, self.source = root / "reports", root / "source"
        (self.reports / "example").mkdir(parents=True)
        self.source.mkdir()
        self.projects = [{"name": "example", "repository": str(self.source), "order": "newest"}]
        self.binary = root / "cyberplexity"
        patcher = patch.object(view_runs, "BINARY", self.binary)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(view_runs.RUNS.clear)

    def test_history_keeps_older_projects_when_other_projects_have_many_runs(self):
        rows = [(None, {"project": "first", "name": "original", "started": 1})]
        rows.extend((None, {"project": "second", "name": str(i), "started": i}) for i in range(2, 223))
        with patch.object(view_runs, "records", return_value=rows):
            history = view_runs.list_runs(self.reports)
        self.assertEqual(len(history), len(rows))
        self.assertEqual(history[-1]["report"], "first/original.json")

    def fake(self, body):
        self.binary.write_text("#!/bin/sh\n" + body)
        self.binary.chmod(0o700)

    def launch(self, **request):
        return view_runs.launch({"project": "example", "scan": False, **request}, self.reports,
                                self.projects, lambda raw: None)

    def test_arguments_follow_the_option_schema(self):
        options = view_runs.schema()["options"]
        evidence = self.source / "scan.json"
        evidence.write_text("{}")
        argv = view_runs.arguments("full", {
            "threat-analysis": True, "audit-max-minutes": 60, "audit-max-waves": 2,
            "audit-validation": "none", "semgrep": [str(evidence)], "sbom": True,
            "include-extension": ["tpl", "-x"], "audit-quick": False}, Path("/r/p/run"), lambda raw: None, options)
        self.assertEqual(argv, ["--threat-analysis", "--audit-max-waves=2", "--audit-validation=none",
                                f"--semgrep={evidence}", "--include-extension=tpl", "--include-extension=-x",
                                "--sbom=/r/p/run.sbom.json"])
        for mode, values in (("agent", {"audit-quick": True}), ("offline", {"nope": True}),
                             ("full", {"audit-max-waves": True}), ("full", {"semgrep": ["relative.json"]}),
                             ("full", {"audit-initial-lens": "other"}), ("full", {"include-extension": "one"}),
                             ("offline", {"project-description": "two\nlines"}),
                             ("offline", {"dashboard-from-report": "example/missing.json"})):
            with self.assertRaises(ValueError, msg=values):
                view_runs.arguments(mode, values, Path("/r/p/run"), lambda raw: None, options)

    def git(self, *args):
        import subprocess
        subprocess.run(["git", "-C", str(self.source), "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
                       check=True, capture_output=True)

    def test_clean_copy_reviews_only_committed_files(self):
        (self.source / "tracked.py").write_text("x = 1\n")
        self.git("init", "-q")
        self.git("add", "tracked.py")
        self.git("commit", "-q", "-m", "init")
        (self.source / "notes.txt").write_text("untracked\n")
        (self.source / ".git/info/exclude").write_text("ignored.txt\n")
        (self.source / "ignored.txt").write_text("ignored\n")
        (self.source / "tracked.py").write_text("x = 2\n")
        state = view_runs.source_state(self.projects[0])
        self.assertEqual((state["git"], state["untracked"], state["ignored"], state["modified"]), (True, 1, 1, 1))
        self.fake('ls "$1" | tr "\\n" " "; cat "$1/tracked.py"\n')
        with patch.object(view_runs, "CHECKOUTS", Path(self.temp.name) / "checkouts"):
            asis = self.launch(name="asis")
            self.assertTrue(wait_for(lambda: all(not run.alive() for run in view_runs.RUNS.values())))
            clean = self.launch(name="clean", clean_copy=True)
            self.assertTrue(wait_for(lambda: all(not run.alive() for run in view_runs.RUNS.values())))
        read = lambda name: (self.reports / "example" / f"{name}.json").read_text()
        self.assertIn("notes.txt", read("asis"))
        self.assertIn("x = 2", read("asis"))
        self.assertEqual(read("clean"), "tracked.py x = 1\n")
        record = json.loads((self.reports / "example" / "clean.run").read_text())
        self.assertTrue(record["clean_copy"])
        self.assertRegex(record["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(asis["project"], clean["project"])

    def test_clean_copy_needs_a_git_checkout(self):
        self.fake("true\n")
        self.assertEqual(view_runs.source_state(self.projects[0]), {"kind": "folder", "git": False})
        with patch.object(view_runs, "CHECKOUTS", Path(self.temp.name) / "checkouts"):
            with self.assertRaisesRegex(ValueError, "Git checkout"):
                self.launch(clean_copy=True)

    def test_key_source_reports_origin_and_never_the_key(self):
        root = Path(self.temp.name)
        (root / ".env").write_text("PERPLEXITY_API_KEY=file-key\n")
        with patch.object(view_runs, "ROOT", root):
            with patch.dict(os.environ, {"PERPLEXITY_API_KEY": "shell-key"}):
                self.assertEqual(view_runs.key_source(), {"source": "env_file"})
                (root / ".env").write_text("PERPLEXITY_API_KEY=\n")
                self.assertEqual(view_runs.key_source(), {"source": "environment"})
                (root / ".env").write_text('export PERPLEXITY_API_KEY = "file-key"\n')
            with patch.dict(os.environ):
                os.environ.pop("PERPLEXITY_API_KEY", None)
                self.assertEqual(view_runs.key_source(), {"source": "env_file"})
                (root / ".env").unlink()
                self.assertIsNone(view_runs.key_source()["source"])
        self.assertNotIn("key", json.dumps(view_runs.scanner_tools()).replace("SNYK_TOKEN", ""))
        self.assertEqual([tool["name"] for tool in view_runs.scanner_tools()],
                         ["npm audit", "pnpm audit", "cargo audit", "Snyk", "Semgrep smart-contract rules", "CodeQL"])

    def test_every_cli_flag_has_a_control(self):
        cli = (view_runs.ROOT / "src/cli.rs").read_text()
        flags = set()
        for field in __import__("re").findall(r"^\s+(?:pub )?(\w+): (?:Option<|Vec<|bool|u8|u32|String)", cli, flags=8):
            flags.add(field.replace("_", "-"))
        handled = {spec["flag"] for spec in view_runs.OPTIONS} | set(view_runs.MODES) | {"audit-brief"}
        self.assertEqual(flags - handled, set())

    def test_launch_records_a_finished_run(self):
        self.fake('echo "$@" >&2\necho \'{"schema_version": 8}\'\n')
        result = self.launch(mode="agent", name="first", instructions="Review changes.",
                             options={"search-batches": 2})
        self.assertEqual(result["report"], "example/first.json")
        run = view_runs.RUNS["example/first.json"]
        self.assertTrue(wait_for(lambda: run.record["status"] != "running"))
        self.assertEqual(run.record["status"], "finished")
        folder = self.reports / "example"
        self.assertEqual((folder / "first.brief.txt").read_text(), "Review changes.")
        self.assertEqual(json.loads((folder / "first.json").read_text()), {"schema_version": 8})
        self.assertEqual((folder / "first.stderr.txt").read_text().split(),
                         [str(self.source), "--agent", f"--audit-brief={folder / 'first.brief.txt'}",
                          "--search-batches=2"])
        row = view_runs.list_runs(self.reports)[0]
        self.assertEqual((row["name"], row["status"], row["exit"], row["live"]), ("first", "finished", 0, True))
        self.assertTrue(view_runs.settled("example/first.json"))
        with self.assertRaises(FileExistsError):
            self.launch(name="first")
        for request in ({"name": "../x"}, {"mode": "other"}, {"project": "missing"},
                        {"instructions": "x" * 9000}, {"extra": 1}):
            with self.assertRaises(ValueError, msg=request):
                self.launch(**request)

    def test_spend_limit_field(self):
        spec = next(o for o in view_runs.schema()["options"] if o["flag"] == "audit-max-usd")
        self.assertEqual((spec["default"], spec["step"], spec["basic"]), (20, 0.01, True))
        for amount in (0, 0.25, 15):
            self.assertEqual(view_runs.convert(spec, amount, None, None), [f"--audit-max-usd={amount}"])
        for invalid in (True, -1, float("inf"), float("nan"), "20"):
            with self.assertRaises(ValueError):
                view_runs.convert(spec, invalid, None, None)

    def test_conflicting_resume_request_creates_no_files(self):
        self.fake("exit 1")
        state = self.source / "example-state.json"
        state.write_text("{}")
        with patch.object(view_runs, "checkout") as checkout:
            with self.assertRaisesRegex(ValueError, "without --audit-quick"):
                self.launch(mode="full", options={"audit-quick": True, "audit-resume": str(state)})
            checkout.assert_not_called()
        self.assertEqual(list((self.reports / "example").iterdir()), [])

    def test_invalid_threads_leave_report_name_available(self):
        self.fake("echo '{}'")
        with patch.object(view_runs, "checkout") as checkout:
            with self.assertRaisesRegex(ValueError, "threads"):
                self.launch(name="retry", instructions="Example", codeql_threads="0")
            checkout.assert_not_called()
        self.assertEqual(list((self.reports / "example").iterdir()), [])
        self.launch(name="retry", instructions="Example", codeql_threads="auto")
        self.assertTrue(wait_for(lambda: view_runs.settled("example/retry.json")))

    def test_failed_and_stopped_runs(self):
        self.fake("echo 'bad flag' >&2\nexit 2\n")
        self.launch(name="broken")
        broken = view_runs.RUNS["example/broken.json"]
        self.assertTrue(wait_for(lambda: broken.record["status"] != "running"))
        row = next(row for row in view_runs.list_runs(self.reports) if row["name"] == "broken")
        self.assertEqual((row["status"], row["exit"], row["log"]), ("failed", 2, "bad flag\n"))
        with self.assertRaises(ValueError):
            view_runs.stop({"report": "example/broken.json"})
        with self.assertRaises(ValueError):
            view_runs.stop({"report": "example/unknown.json"})

        self.fake("sleep 30 &\nwait\n")
        self.launch(name="slow")
        with self.assertRaises(ValueError):
            self.launch(name="second")
        slow = view_runs.RUNS["example/slow.json"]
        self.assertTrue(wait_for(lambda: slow.process is not None))
        pid = slow.process.pid
        self.assertEqual(view_runs.stop({"report": "example/slow.json"})["status"], "stopping")
        self.assertTrue(wait_for(lambda: slow.record["status"] != "running"))
        self.assertEqual(slow.record["status"], "stopped")
        # The OS can reap the child just after its parent exits.
        def group_gone():
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return True
            return False

        self.assertTrue(wait_for(group_gone, seconds=2))
        saved = json.loads((self.reports / "example" / "slow.run").read_text())
        self.assertEqual(saved["status"], "stopped")

    def test_scanner_step_feeds_the_binary_and_the_report(self):
        self.fake('echo "$@" >&2\necho \'{"schema_version": 8, "security_review": {}}\'\n')
        (self.source / "package-lock.json").write_text("{}")
        tools = self.reports.parent / "bin"
        tools.mkdir()
        (tools / "npm").write_text('#!/bin/sh\necho \'{"vulnerabilities": {}}\'\n')
        (tools / "npm").chmod(0o700)
        with patch.dict(os.environ, {"PATH": f"{tools}:/usr/bin:/bin", "CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}):
            self.launch(name="scanned", scan=True)
            run = view_runs.RUNS["example/scanned.json"]
            self.assertEqual(view_runs.progress(run.watch)["tools"], ["Dependency and code scanners"])
            self.assertTrue(wait_for(lambda: run.ended, 30))
        folder = self.reports / "example"
        self.assertEqual(run.record["status"], "finished")
        self.assertIn(f"--npm-audit={folder / 'scanned.scans' / 'npm-audit-0.json'}", run.record["command"])
        scopes = json.loads((folder / "scanned.json").read_text())["security_review"]["scanner_execution"]["scanner_scopes"]
        self.assertEqual([(row["tool"], row["state"]) for row in scopes if row["tool"] == "npm audit"],
                         [("npm audit", "completed")])
        self.assertNotIn("completed", [row["state"] for row in scopes if row["tool"] != "npm audit"])
        self.assertIn("[scanners] npm audit package-lock.json: completed", (folder / "scanned.stderr.txt").read_text())

    def test_viewer_confirmation_is_scoped_to_one_request(self):
        self.fake("true\n")
        with patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}, clear=True), \
                patch.object(view_runs, "register") as register:
            self.launch(name="first", scan=True, codeql_eligible=True)
            self.assertEqual(register.call_args.args[0].plan["scan_env"]["CYBERPLEXITY_CODEQL_ELIGIBLE"], "1")
            self.launch(name="second", scan=True)
            self.assertNotIn("CYBERPLEXITY_CODEQL_ELIGIBLE", register.call_args.args[0].plan["scan_env"])
            with self.assertRaisesRegex(ValueError, "boolean"):
                self.launch(name="third", scan=True, codeql_enabled="false")
            query = self.source / "sample.ql"
            query.touch()
            with self.assertRaisesRegex(ValueError, "CodeQL is disabled"):
                self.launch(name="fourth", scan=True, codeql_enabled=False, options={
                    "codeql-database": str(self.source), "codeql-query": [str(query)]})
            self.assertFalse((self.reports / "example/fourth.run").exists())

    def test_codeql_opt_out_keeps_the_other_scanners(self):
        self.fake('echo \'{"schema_version": 8, "security_review": {}}\'\n')
        (self.source / "source.ts").write_text("export const safe = true;\n")
        with patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_ELIGIBLE": "1"}):
            self.launch(name="without_codeql", scan=True, codeql_enabled=False)
            run = view_runs.RUNS["example/without_codeql.json"]
            self.assertTrue(wait_for(lambda: run.ended, 30))
        scopes = json.loads((self.reports / "example/without_codeql.json").read_text())[
            "security_review"]["scanner_execution"]["scanner_scopes"]
        self.assertEqual([row["state"] for row in scopes if row["tool"] == "codeql"],
            ["disabled_by_user"])

    def test_restore_closes_records_of_lost_runs(self):
        record = {"project": "example", "name": "old", "mode": "full", "pid": 2 ** 22 - 3,
                  "started": 1, "status": "running", "exit": None, "command": []}
        (self.reports / "example" / "old.run").write_text(json.dumps(record))
        view_runs.restore(self.reports)
        self.assertEqual(view_runs.list_runs(self.reports)[0]["status"], "failed")
        self.assertEqual(view_runs.RUNS, {})

    def test_restore_keeps_runs_whose_launcher_is_still_scanning(self):
        record = {"project": "example", "name": "scanning", "mode": "full", "pid": 0, "launcher": os.getpid(),
                  "started": 1, "status": "running", "exit": None, "command": []}
        output = self.reports / "example" / "scanning.json"
        output.write_bytes(b"")
        path = output.with_suffix(".run")
        view_runs.write_record(path, record)
        view_runs.restore(self.reports)
        run = view_runs.RUNS["example/scanning.json"]
        self.assertTrue(run.alive())
        self.assertEqual(view_runs.list_runs(self.reports)[0]["status"], "running")
        self.assertFalse(view_runs.progress(run.watch)["stoppable"])
        with patch.object(run, "signal") as signal:
            with self.assertRaisesRegex(ValueError, "launched"):
                run.stop()
            signal.assert_not_called()
        self.assertFalse(run.stopping)

        # The binary can start and finish between polls while its launcher stays open.
        output.write_text('{"schema_version":8,"billing":{"reported_usd":0.3,"estimated_usd":0.1}}')
        final = dict(record, status="finished", pid=123, exit=0, ended=19)
        view_runs.write_record(path, final)
        self.assertTrue(wait_for(lambda: run.ended))
        self.assertFalse(run.alive())
        self.assertTrue(view_runs.settled(run.watch.key))
        self.assertEqual(view_runs.read_record(path), final)
        self.assertEqual(run.watch.snapshot(), output)
        progress = view_runs.progress(run.watch)
        self.assertEqual((progress["status"], progress["elapsed"], progress["tools"]), ("output ready", 18, []))
        self.assertEqual((progress["known_usd"], progress["estimated_usd"]), (.4, .1))
        self.assertIsNotNone(progress["snapshot"])

    def test_restored_launcher_failure_survives_missing_log(self):
        output = self.reports / "example" / "remote.json"
        output.touch()
        path = output.with_suffix(".run")
        record = dict(project="example", name="remote", where="cloud", pid=0, launcher=os.getpid(),
                      started=5, status="running", command=[])
        view_runs.write_record(path, record)
        view_runs.restore(self.reports)
        run = view_runs.RUNS["example/remote.json"]
        self.assertEqual(view_runs.progress(run.watch)["tools"], ["Perplexity Cloud"])
        view_runs.write_record(path, dict(record, status="failed", exit=2, ended=10))
        self.assertTrue(wait_for(lambda: run.ended))
        row = view_runs.list_runs(self.reports)[0]
        self.assertEqual((row["status"], row["exit"]), ("failed", 2))
        progress = view_runs.progress(run.watch)
        self.assertEqual((progress["status"], progress["elapsed"], progress["tools"]), ("stopped", 5, []))
        self.assertIsNone(progress["snapshot"])

    def test_restore_fails_scanning_runs_whose_launcher_exited(self):
        record = {"project": "example", "name": "orphan", "mode": "full", "pid": 0, "launcher": 2 ** 22 - 3,
                  "started": 1, "status": "running", "exit": None, "command": []}
        (self.reports / "example" / "orphan.run").write_text(json.dumps(record))
        view_runs.restore(self.reports)
        self.assertEqual(view_runs.list_runs(self.reports)[0]["status"], "failed")
        self.assertEqual(view_runs.RUNS, {})

    def test_reused_scans_require_the_same_project_and_commit(self):
        folder = self.reports / "example"
        scans = folder / "old.scans"
        scans.mkdir(parents=True)
        (scans / "scan.json").write_text(json.dumps({"args": ["--codeql=x.sarif"], "scanner_execution": {}}))
        (folder / "old.run").write_text(json.dumps({"commit": "a" * 40}))
        self.assertEqual(view_runs.reused_scans(scans, folder, "a" * 40), scans.resolve())
        with self.assertRaises(ValueError):
            view_runs.reused_scans(scans, folder, "b" * 40)
        other = self.reports / "other"
        other.mkdir()
        with self.assertRaises(ValueError):
            view_runs.reused_scans(scans, other, "a" * 40)
        (scans / "scan.json").unlink()
        with self.assertRaises(ValueError):
            view_runs.reused_scans(scans, folder, "a" * 40)

    def test_refresh_rescans_records_at_most_once_per_interval(self):
        view_runs.RESTORED_AT[0] = 0.0
        with mock.patch.object(view_runs, "restore") as restore:
            view_runs.refresh(self.reports)
            view_runs.refresh(self.reports)
            self.assertEqual(restore.call_count, 1)
            view_runs.RESTORED_AT[0] = 0.0
            view_runs.refresh(self.reports)
            self.assertEqual(restore.call_count, 2)


if __name__ == "__main__":
    unittest.main()
