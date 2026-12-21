#!/usr/bin/env python3
"""Tests for the single review runner and the credential-vault forwarder."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib import error, request
import zipfile

import deep_audit
import review
import vault_forward


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class RunnerTests(unittest.TestCase):
    def test_rejects_conflicting_or_ignored_campaign_options(self):
        for options, reason in [
            (["--where", "cloud", "--audit-resume=/local/state.json"], "local files"),
            (["--audit-quick", "--audit-resume=example-state.json"], "without --audit-quick"),
            (["--audit-resume=example-state.json", "--dashboard-from-report=saved.json"], "saved report"),
            (["--mode", "offline", "--exclude", "test"], "full mode"),
            (["--focus", "  "], "cannot be blank"),
        ]:
            with self.subTest(options=options), patch("sys.stderr", io.StringIO()) as err:
                with self.assertRaises(SystemExit):
                    review.parse([".", *options])
                self.assertIn(reason, err.getvalue())
                self.assertNotIn("/local/state.json", err.getvalue())

    def test_focus_and_exclude_become_binary_passthrough_flags(self):
        args, extra = review.parse(["https://example.com/a/b", "--focus", "src/auth",
                                    "--focus", "src/pay", "--exclude", "tests", "--audit-max-waves=2"])
        self.assertEqual((args.focus, args.exclude), (["src/auth", "src/pay"], ["tests"]))
        self.assertEqual(extra, ["--audit-max-waves=2", "--audit-focus-prefix=src/auth",
                                 "--audit-focus-prefix=src/pay", "--audit-exclude-prefix=tests"])
        plain, plain_extra = review.parse(["https://example.com/a/b"])
        self.assertEqual((plain.focus, plain.exclude, plain_extra), ([], [], []))

    def test_unknown_options_go_to_the_binary_unchanged(self):
        args, extra = review.parse(["https://example.com/acme/widget.git", "--audit-max-waves=2", "--section=crypto"])
        self.assertEqual((args.where, args.mode, args.project), ("local", "full", "widget"))
        self.assertEqual(extra, ["--audit-max-waves=2", "--section=crypto"])
        self.assertTrue(args.name.startswith("full-"))
        with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
            review.parse(["https://example.com/acme/widget", "stray"])

    def test_codeql_is_enabled_by_default_with_explicit_opt_out(self):
        default, _ = review.parse(["https://github.com/acme/widget"])
        self.assertFalse(default.no_codeql)
        disabled, _ = review.parse(["https://github.com/acme/widget", "--no-codeql"])
        self.assertTrue(disabled.no_codeql)

    def test_explicit_key_is_local_and_precedes_default_and_shell(self):
        import view_runs
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            selected = Path(directory) / "selected.env"
            selected.write_text("export\tPERPLEXITY_API_KEY = 'fixture-value'\n")
            args, extra = review.parse([directory, f"--perplexity-env-file={selected}", "--no-threat-analysis"])
            with patch.object(view_runs, "has_key", return_value=False), patch.object(view_runs, "BINARY", selected), \
                    patch.object(review, "ensure_project", side_effect=RuntimeError("preflight passed")):
                with self.assertRaisesRegex(RuntimeError, "preflight passed"):
                    review.run_here(args, extra)
            self.assertIn(f"--perplexity-env-file={selected}", extra)
            self.assertNotIn("fixture-value", str(extra))
            with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                review.parse([directory, "--where", "cloud", f"--perplexity-env-file={selected}"])
            os.environ["PERPLEXITY_API_KEY"] = "shell"
            for invalid in ("PERPLEXITY_API_KEY=", "PERPLEXITY_API_KEY=x\n" + " " * 65536):
                selected.write_text(invalid)
                with self.assertRaises(ValueError):
                    view_runs.validate_key_file(selected)

    def test_disable_overrides_eligibility_in_cloud(self):
        with patch.dict(os.environ, {"CYBERPLEXITY_CODEQL_DISABLED": "1"}):
            args, extra = review.parse([".", "--where", "cloud", "--codeql-eligible"])
        self.assertTrue(args.no_codeql)
        self.assertFalse(args.codeql_eligible)
        self.assertEqual(extra, [])

    def test_remote_urls_become_credential_free_https(self):
        self.assertEqual(review.https_remote("git@example.com:acme/widget.git\n"), "https://example.com/acme/widget")
        self.assertEqual(review.https_remote("https://example.com/acme/widget.git"), "https://example.com/acme/widget")
        self.assertIsNone(review.https_remote("https://user:secret@example.com/acme/widget"))
        self.assertIsNone(review.https_remote("/srv/git/widget"))

    def test_cloud_prompt_pins_the_tool_and_quotes_the_command(self):
        prompt = review.cloud_prompt("https://example.com/acme/cyberplexity", "a" * 40,
                                     ["https://example.com/acme/widget", "--name", "it's fine", "--audit-max-waves=2"], 120)
        self.assertIn("checkout --quiet --detach " + "a" * 40, prompt)
        self.assertIn("""bash scripts/cloud_run.sh https://example.com/acme/widget --name 'it'"'"'s fine' --audit-max-waves=2""", prompt)
        self.assertIn("Do not review, analyze or summarize any source code yourself", prompt)
        self.assertIn(review.RESULT, prompt)

    def test_only_pushed_commits_can_go_to_the_cloud(self):
        with tempfile.TemporaryDirectory() as temporary:
            origin, work = Path(temporary) / "origin.git", Path(temporary) / "work"
            def git(*arguments, cwd=work):
                subprocess.run(["git", *arguments], cwd=cwd, check=True, capture_output=True)
            subprocess.run(["git", "init", "--quiet", "--bare", str(origin)], check=True)
            subprocess.run(["git", "init", "--quiet", "-b", "main", str(work)], check=True)
            (work / "pkg").mkdir()
            (work / "pkg/a.py").write_text("x = 1\n")
            git("add", "-A")
            git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "one")
            git("remote", "add", "origin", "https://example.com/acme/widget.git")
            with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
                review.published(work, "the folder")  # nothing pushed yet
            git("update-ref", "refs/remotes/origin/main", "HEAD")
            url, commit, subdir = review.published(work / "pkg", "the folder")
            self.assertEqual((url, len(commit), subdir), ("https://example.com/acme/widget", 40, "pkg"))

    def test_returned_archive_cannot_write_outside_the_project(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder, archive = Path(temporary) / "project", Path(temporary) / "result.zip"
            folder.mkdir()
            (folder / "run.stderr.txt").write_text("local\n")
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("run.json", "{}")
                bundle.writestr("run.stderr.txt", "cloud\n")
                bundle.writestr("../escape.json", "{}")
                bundle.writestr("nested/inner.json", "{}")
                bundle.writestr(".project", "{}")
            review.unpack_result(archive, folder)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ["run.json", "run.stderr.txt"])
            self.assertEqual((folder / "run.stderr.txt").read_text(), "local\ncloud\n")
            self.assertFalse((Path(temporary) / "escape.json").exists())

    def test_key_probe_separates_refusal_from_a_bad_request(self):
        def answering(code):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    return
                def do_POST(self):
                    self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    self.send_response(code)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")
            return Handler
        for code, accepted in ((401, False), (403, False), (400, True), (422, True), (200, True), (502, False)):
            server, base = serve(answering(code))
            try:
                self.assertEqual(review.key_accepted(base), accepted, code)
            finally:
                server.shutdown()
                server.server_close()

    def test_api_base_accepts_https_or_loopback_only(self):
        self.assertEqual(deep_audit.api_base({}), "https://api.perplexity.ai")
        self.assertEqual(deep_audit.api_base({"PERPLEXITY_API_BASE": "http://127.0.0.1:8123/"}), "http://127.0.0.1:8123")
        self.assertEqual(deep_audit.api_base({"PERPLEXITY_API_BASE": "https://gateway.example.com"}), "https://gateway.example.com")
        self.assertEqual(deep_audit.api_base({"PERPLEXITY_API_BASE": "http://gateway.example.com"}), "https://api.perplexity.ai")


class ForwarderTests(unittest.TestCase):
    def test_status_and_type_come_from_the_last_response(self):
        dump = "HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 429 Too Many\r\nContent-Type: application/problem+json\r\n\r\n"
        self.assertEqual(vault_forward.parse_status(dump), (429, "application/problem+json"))
        self.assertEqual(vault_forward.parse_status(""), (502, "application/json"))

    def test_forwards_body_and_never_an_authorization_header(self):
        seen = {}
        def fake_curl(command, input=None, **_):
            seen.update(command=command, body=input)
            Path(command[command.index("--output") + 1]).write_bytes(b'{"ok":true}')
            Path(command[command.index("--dump-header") + 1]).write_text("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n")
            return subprocess.CompletedProcess(command, 0, b"", b"")
        server, base = serve(vault_forward.make_handler("https://api.example.com", 30))
        try:
            with patch.object(vault_forward.subprocess, "run", side_effect=fake_curl):
                sent = request.Request(base + "/v1/things?x=1", data=b'{"a":1}', method="POST",
                                       headers={"Content-Type": "application/json", "Authorization": "Bearer placeholder"})
                with request.urlopen(sent, timeout=10) as response:
                    self.assertEqual((response.status, json.loads(response.read())), (201, {"ok": True}))
                with self.assertRaises(error.HTTPError) as refused:
                    request.urlopen(base + "/https://elsewhere.example.com/", timeout=10)
                self.assertEqual(refused.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen["command"][-1], "https://api.example.com/v1/things?x=1")
        self.assertEqual(seen["body"], b'{"a":1}')
        self.assertFalse(any("authorization" in str(part).lower() for part in seen["command"]))


class TargetKindTest(unittest.TestCase):
    def test_bare_relative_folder_is_a_folder(self):
        import os
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "child").mkdir()
            os.chdir(folder)
            try:
                self.assertTrue(review.is_folder("child"))
                self.assertFalse(review.is_folder("missing"))
            finally:
                os.chdir(previous)
        self.assertFalse(review.is_folder("https://github.com/example/repo"))
        self.assertFalse(review.is_folder("git@github.com:example/repo.git"))

if __name__ == "__main__":
    unittest.main()
