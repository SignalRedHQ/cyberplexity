#!/usr/bin/env python3
"""Evidence handling for Perplexity Sandbox execution receipts."""
import json
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

import perplexity_cloud
import deep_audit
import report_query


class CloudEvidenceTests(unittest.TestCase):
    def test_coverage_requires_observed_source_in_the_area(self):
        state = {"source_files": 4, "areas_catalog": [{"prefix": "src/a"},
            {"prefix": "src/b"}], "areas": [
            {"prefix": "src/a", "state": "sampled_with_gaps",
                "source_paths_mentioned_in_sandbox": ["src/a/route.py"],
                "source_read_or_search_commands": 1},
            {"prefix": "src/b", "state": "sampled_with_gaps",
                "source_paths_mentioned_in_sandbox": [],
                "repository_paths_mentioned_in_sandbox": ["src/a/route.py"],
                "source_read_or_search_commands": 2}]}
        summary = perplexity_cloud.coverage_summary(state)
        self.assertEqual((summary["areas_attempted"], summary["areas_touched"]), (2, 1))
        self.assertFalse(perplexity_cloud.area_source_observed(state["areas"][1]))

    def test_revisit_without_new_paths_records_no_coverage_gain(self):
        prior = [{"source_paths_mentioned_in_sandbox": ["src/auth.ts"]}]
        self.assertIn("no new area source paths",
            perplexity_cloud.revisit_coverage_gap(prior, ["src/auth.ts"]))
        self.assertIsNone(perplexity_cloud.revisit_coverage_gap(
            prior, ["src/auth.ts", "src/routes.ts"]))

    def test_revisit_targets_concrete_gap_files_across_areas(self):
        paths = ["src/services/mcp-oauth-access.ts", "src/routes/oauth.ts",
            "src/services/mcp-oauth-fetch.ts", "src/services/mcp-installation-access.ts"]
        prior = [{"gaps": ["Inspect routes/oauth.ts:1500-1700 callback write",
            "Inspect mcp-oauth-fetch.ts:77 and routes/oauth.ts:1042-1340",
            "Recheck mcp-installation-access.ts:90-100"]}]
        targets = perplexity_cloud.gap_path_targets(prior, paths, "src/services")
        self.assertEqual(targets, ["src/routes/oauth.ts",
            "src/services/mcp-oauth-fetch.ts", "src/services/mcp-installation-access.ts"])
        prompt = perplexity_cloud.audit_prompt("owner/repo", "a" * 40,
            {"prefix": "src/services", "sample_paths": paths}, "", "auth", prior,
            required_paths=targets)
        self.assertIn("Before answering, read the unresolved spans", prompt)
        self.assertIn("src/routes/oauth.ts", prompt)

    def test_context_highlights_are_bounded_and_keep_per_url_status(self):
        agent = perplexity_cloud.CloudAgent("test", "model", False,
            float("inf"))
        response = {"request_id": "ctx-1", "results": [
            {"url": "https://example.com/one", "status": {"type": "ok"},
                "metadata": {"fetched_at": "2026-12-01T00:00:00Z", "origin": "cached"},
                "highlights": "evidence " * 300},
            {"url": "https://example.com/two", "status": {"type": "fetch_error"}}],
            "usage": {"fetched_urls": 1}}
        class FakeResponse(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): self.close()
        with mock.patch.object(perplexity_cloud.request, "urlopen",
                return_value=FakeResponse(json.dumps(response).encode())) as opened:
            passages = agent.context_highlights([
                "https://example.com/one", "https://example.com/one",
                "https://example.com/two", "https://example.com/three"],
                "root cause", "context:test")
        sent = json.loads(opened.call_args.args[0].data)
        self.assertEqual(sent["urls"], ["https://example.com/one", "https://example.com/two"])
        self.assertEqual(sent["formats"], ["highlights"])
        self.assertEqual(sent["highlights"]["max_tokens_per_url"], 512)
        self.assertEqual(len(passages["https://example.com/one"]), 1800)
        self.assertNotIn("https://example.com/two", passages)
        self.assertEqual(agent.events[0]["response_id"], "ctx-1")
        self.assertEqual(agent.events[0]["url_statuses"][1]["status"], "fetch_error")
        self.assertEqual(agent.events[0]["url_statuses"][0]["fetched_at"], "2026-12-01T00:00:00Z")
        self.assertEqual(agent.events[0]["url_statuses"][0]["origin"], "cached")

    def test_requires_sandbox_output_for_inventory(self):
        response = {"output": [{"type": "message", "content": [{"type": "output_text", "text": "CYBERPLEXITY_INVENTORY=fake"}]}]}
        self.assertEqual(perplexity_cloud.stdout_items(response), [])
        self.assertIsNone(perplexity_cloud.marker_value([], perplexity_cloud.MARKER))

    def test_commit_marker_can_survive_later_grep_failure(self):
        output = [{"exit_code": 1, "stdout": "CYBERPLEXITY_COMMIT=" + "a"*40 + "\nno matches"}]
        self.assertIsNone(perplexity_cloud.marker_value(output, perplexity_cloud.COMMIT_MARKER))
        self.assertEqual(perplexity_cloud.marker_value(output, perplexity_cloud.COMMIT_MARKER, False), "a"*40)

    def test_timeout_with_zero_exit_cannot_establish_source_or_commit(self):
        commit = "a" * 40
        item = {"status": "timed_out", "exit_code": 0,
            "code": "git rev-parse HEAD; cat src/auth.ts",
            "stdout": "CYBERPLEXITY_COMMIT=" + commit}
        self.assertIsNone(perplexity_cloud.marker_value([item], perplexity_cloud.COMMIT_MARKER))
        self.assertFalse(perplexity_cloud.pinned_commit_observed([item], commit))
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(["src/auth.ts"], [item]), [])

    def test_empty_successful_search_is_not_source_coverage(self):
        item = {"status": "completed", "exit_code": 0,
            "code": "rg auth src/auth.ts | head", "stdout_excerpt": ""}
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(["src/auth.ts"], [item]), [])
        self.assertFalse(perplexity_cloud.source_output_observed(item))

    def test_source_command_does_not_count_cat_write_as_a_read(self):
        self.assertFalse(perplexity_cloud.source_read_command("cat > src/auth.ts <<'EOF'\nnew code\nEOF"))
        self.assertTrue(perplexity_cloud.source_read_command("awk 'NR<=20' src/auth.ts"))
        self.assertTrue(perplexity_cloud.source_read_command("nl -ba src/auth.ts"))

    def test_relative_source_names_are_bound_to_sandbox_directory(self):
        paths = ["src/auth/index.ts", "src/public/index.ts", "src/auth/files.ts"]
        runs = [{"exit_code": 0,
            "code": "cd /tmp/cyberplexity-repo/src/auth; cat -n index.ts | sed -n '1,80p'; grep -n token files.ts"}]
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(paths, runs),
            ["src/auth/index.ts", "src/auth/files.ts"])

    def test_repository_receipt_counts_cross_area_reads_without_ambiguous_suffix(self):
        state = {"areas_catalog": [{"prefix": "src/services", "all_paths": ["src/services/auth.ts"]},
            {"prefix": "src/routes", "all_paths": ["src/routes/oauth.ts"]},
            {"prefix": "lib/routes", "all_paths": ["lib/routes/oauth.ts"]}]}
        runs = [{"status": "completed", "exit_code": 0,
            "code": "cd /tmp/cyberplexity-repo/src; sed -n '1,30p' routes/oauth.ts",
            "stdout_excerpt": "1 const route = true;"}]
        paths = perplexity_cloud.repository_inventory_paths(state)
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(
            paths, runs, unique_suffixes=True), ["src/routes/oauth.ts"])
        self.assertIsNone(perplexity_cloud.revisit_coverage_gap(
            [{"repository_paths_mentioned_in_sandbox": ["src/services/auth.ts"]}],
            ["src/routes/oauth.ts"], "repository_paths_mentioned_in_sandbox", "repository"))

    def test_reconciliation_removes_false_no_progress_gap_after_cross_area_read(self):
        state = {"areas_catalog": [{"prefix": "src/services", "file_count": 1,
                "all_paths": ["src/services/auth.ts"], "sample_paths": ["src/services/auth.ts"]},
            {"prefix": "src/routes", "file_count": 1,
                "all_paths": ["src/routes/oauth.ts"], "sample_paths": ["src/routes/oauth.ts"]}],
            "api_events": [{"response_id": "first", "sandbox": [{"status": "completed", "exit_code": 0,
                "code": "cd /tmp/cyberplexity-repo/src; cat services/auth.ts",
                "stdout_excerpt": "1 guard();"}]},
                {"response_id": "second", "sandbox": [{"status": "completed", "exit_code": 0,
                "code": "cd /tmp/cyberplexity-repo/src; cat services/auth.ts; cat routes/oauth.ts",
                "stdout_excerpt": "1 guard();\n2 callback();"}]}],
            "areas": [{"prefix": "src/services", "sandbox_response_id": "first", "gaps": []},
                {"prefix": "src/services", "sandbox_response_id": "second",
                    "gaps": ["This revisit named no new area source paths; recorded file coverage did not increase"]}]}
        perplexity_cloud.reconcile_area_receipts(state)
        latest = state["areas"][-1]
        self.assertEqual(latest["repository_paths_mentioned_in_sandbox"],
            ["src/routes/oauth.ts", "src/services/auth.ts"])
        self.assertFalse(any(gap.startswith("This revisit named no new") for gap in latest["gaps"]))

    def test_reconcile_corrects_old_false_zero_path_coverage(self):
        state = {"areas_catalog": [{"prefix": "src/auth", "file_count": 3,
            "sample_paths": ["src/auth/index.ts", "src/auth/files.ts", "src/auth/guards.ts"]}],
            "api_events": [{"response_id": "resp-1", "sandbox": [{"exit_code": 0,
                "code": "cd /tmp/cyberplexity-repo/src/auth; cat -n index.ts; grep -n token files.ts"}]}],
            "areas": [{"prefix": "src/auth", "state": "sampled_with_gaps",
                "sandbox_response_id": "resp-1", "source_paths_mentioned_in_sandbox": [],
                "gaps": ["Guard implementation was not inspected",
                    "Sandbox transcript does not establish that this area's source was read",
                    "Only 0/3 area source files were named in successful read or search commands"]}]}
        perplexity_cloud.reconcile_area_receipts(state)
        record = state["areas"][0]
        self.assertEqual(record["source_paths_mentioned_in_sandbox"],
            ["src/auth/index.ts", "src/auth/files.ts"])
        self.assertEqual(record["source_read_or_search_commands"], 1)
        self.assertEqual(record["gaps"][0], "Guard implementation was not inspected")
        self.assertIn("Only 2/3", record["gaps"][-1])

    def test_full_area_paths_count_reads_outside_prompt_sample(self):
        state = {"areas_catalog": [{"prefix": "src/auth", "file_count": 2,
            "sample_paths": ["src/auth/a.ts"], "all_paths": ["src/auth/a.ts", "src/auth/z.ts"]}],
            "api_events": [{"response_id": "resp-1", "sandbox": [{"exit_code": 0,
                "code": "cd /tmp/cyberplexity-repo/src/auth; sed -n '1,30p' z.ts"}]}],
            "areas": [{"prefix": "src/auth", "state": "sampled_with_gaps",
                "sandbox_response_id": "resp-1", "gaps": []}]}
        perplexity_cloud.reconcile_area_receipts(state)
        self.assertEqual(state["areas"][0]["source_paths_mentioned_in_sandbox"], ["src/auth/z.ts"])
        self.assertIn("Only 1/2", state["areas"][0]["gaps"][-1])

    def test_old_ledger_recovers_full_paths_from_pinned_inventory(self):
        commit = "a" * 40
        paths = ["src/auth/a.ts", "src/auth/z.ts"]
        class FakeAgent:
            def http(self, method, path):
                self.request = (method, path)
                return {"output": [{"type": "sandbox_results", "code": "git ls-files",
                    "results": [{"exit_code": 0, "stdout": perplexity_cloud.MARKER +
                        json.dumps({"commit": commit, "paths": paths})}]}]}
        state = {"commit": commit, "source_files": 2, "areas_catalog": [{
            "prefix": "src/auth", "file_count": 2, "sample_paths": paths[:1]}],
            "api_events": [{"stage": "inventory", "response_id": "resp-old"}]}
        agent = FakeAgent()
        perplexity_cloud.hydrate_area_paths(state, agent)
        self.assertEqual(agent.request, ("GET", "/resp-old"))
        self.assertEqual(state["areas_catalog"][0]["all_paths"], paths)

    def test_commit_marker_requires_successful_git_check(self):
        commit = "a" * 40
        forged = [{"code": "cat copied-source.txt", "exit_code": 0,
            "stdout": "CYBERPLEXITY_COMMIT=" + commit}]
        literal_marker = [{"code": "h=$(git rev-parse HEAD) && [ \"$h\" = " + commit
            + " ] && echo CYBERPLEXITY_COMMIT=" + commit,
            "exit_code": 0, "stdout": commit + "\nCYBERPLEXITY_COMMIT=" + commit}]
        checked = [{"code": perplexity_cloud.pin_command(commit),
            "exit_code": 0, "stdout": commit + "\nCYBERPLEXITY_COMMIT=" + commit}]
        self.assertFalse(perplexity_cloud.pinned_commit_observed(forged, commit))
        self.assertFalse(perplexity_cloud.pinned_commit_observed(literal_marker, commit))
        self.assertTrue(perplexity_cloud.pinned_commit_observed(checked, commit))
        receipt = perplexity_cloud.pinned_commit_receipt(checked, commit)
        self.assertEqual(receipt["sandbox_run_index"], 0)
        self.assertEqual(receipt["observed_hash_line"], commit)
        self.assertEqual(len(receipt["command_sha256"]), 64)

    def test_pin_command_emits_actual_checkout_hash_and_rejects_wrong_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "init", "-q", directory], check=True)
            Path(directory, "file.txt").write_text("source\n")
            subprocess.run(["git", "add", "file.txt"], cwd=directory, check=True)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                "commit", "-qm", "source"], cwd=directory, check=True)
            commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=directory,
                text=True).strip()
            command = perplexity_cloud.pin_command(commit)
            good = subprocess.run(["sh", "-c", command], cwd=directory,
                capture_output=True, text=True)
            self.assertEqual(good.returncode, 0)
            self.assertTrue(perplexity_cloud.pinned_commit_observed([{"code": command,
                "status": "completed", "exit_code": good.returncode,
                "stdout": good.stdout}], commit))
            wrong = subprocess.run(["sh", "-c", perplexity_cloud.pin_command("0" * 40)],
                cwd=directory, capture_output=True, text=True)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertNotIn(perplexity_cloud.COMMIT_MARKER, wrong.stdout)

    def test_repository_name_is_validated_before_building_clone_url(self):
        with self.assertRaises(ValueError):
            perplexity_cloud.repo_url("owner/repo; echo secret")
        self.assertEqual(perplexity_cloud.repo_url("owner/repo"), "https://github.com/owner/repo.git")

    def test_inventory_prompt_requires_exact_commit_checkout(self):
        commit = "a" * 40
        prompt = perplexity_cloud.inventory_prompt("owner/repo", commit)
        self.assertIn("git checkout --detach " + commit, prompt)
        self.assertIn("use its sandbox git authentication for a private repository", prompt)
        with self.assertRaises(ValueError):
            perplexity_cloud.inventory_prompt("owner/repo", "main; echo bad")

    def test_quote_verifier_accepts_multiline_exact_source(self):
        case = {"references": [{"path": "a.py", "line": 2, "quote": "one\n  two"}]}
        prompt = perplexity_cloud.verify_prompt("owner/repo", "a" * 40, case)
        script = prompt.split("```python\n", 1)[1].split("\n```", 1)[0]
        compile(script, "quote-verifier", "exec")
        self.assertIn('span="\\n".join', script)
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "a.py").write_text("zero\none\n  two\n", encoding="utf-8")
            result = subprocess.run(["python3", "-c", script], cwd=directory,
                capture_output=True, text=True, check=True)
            checks = json.loads(result.stdout.split("CYBERPLEXITY_REFS=", 1)[1])
            self.assertEqual(checks[0]["ok"], True)

    def test_agent_call_respects_request_budget_before_network(self):
        agent = perplexity_cloud.CloudAgent("key", "model", False, float("inf"))
        agent.events = [{"stage": "inventory"}]
        agent.max_requests = 1
        with self.assertRaises(deep_audit.BudgetStop):
            agent.call("do work", "audit")

    def test_agent_output_budget_is_sent_to_api(self):
        class FakeAgent(perplexity_cloud.CloudAgent):
            def http(self, method, path, payload=None):
                self.payload = payload
                return {"id": "resp-test", "status": "completed", "output": [{"type": "sandbox_results",
                    "results": [{"status": "completed", "exit_code": 0, "stdout": "ok"}]}]}
        agent = FakeAgent("key", "model", False, float("inf"), 9000)
        agent.call("review", "audit")
        self.assertEqual(agent.payload["max_output_tokens"], 9000)

    def test_private_github_request_pairs_connector_with_sandbox_credentials(self):
        class FakeAgent(perplexity_cloud.CloudAgent):
            def http(self, method, path, payload=None):
                self.payload = payload
                return {"id": "resp-test", "status": "completed", "output": [{
                    "type": "sandbox_results", "results": [{"status": "completed",
                        "exit_code": 0, "stdout": "ok"}]}]}
        agent = FakeAgent("key", "model", True, float("inf"))
        agent.call("read private checkout", "inventory")
        self.assertEqual(agent.payload["tools"], [{"type": "sandbox"},
            {"type": "connector", "id": "connector_github", "server_label": "github"}])
        self.assertNotIn("allowed_tools", agent.payload["tools"][1])
        self.assertNotIn("require_approval", agent.payload["tools"][1])

    def test_custom_skill_is_declared_in_agent_request(self):
        class FakeAgent(perplexity_cloud.CloudAgent):
            def http(self, method, path, payload=None):
                self.payload = payload
                return {"id": "resp-test", "status": "completed", "output": [{
                    "type": "sandbox_results", "results": [{"exit_code": 0, "stdout": "ok"}]}]}
        agent = FakeAgent("key", "model", False, float("inf"), skill_ids=["skill_ABC123"])
        agent.call("review", "audit", previous_response_id="resp_123-abc")
        self.assertEqual(agent.payload["skills"], [{"type": "custom", "id": "skill_ABC123"}])
        self.assertEqual(agent.payload["previous_response_id"], "resp_123-abc")
        with self.assertRaises(ValueError):
            FakeAgent("key", "model", False, float("inf"), skill_ids=["bad/id"])
        with self.assertRaises(ValueError):
            agent.call("review", "audit", previous_response_id="bad/id")

    def test_incomplete_area_keeps_receipts_without_accepting_candidate(self):
        commit = "a" * 40
        class FakeAgent(perplexity_cloud.CloudAgent):
            def http(self, method, path, payload=None):
                return {"id": "resp-partial", "status": "incomplete", "output": [
                    {"type": "sandbox_results", "code": perplexity_cloud.pin_command(commit)
                     + "; sed -n '1,40p' src/auth.py",
                     "results": [{"status": "completed", "exit_code": 0,
                         "stdout": commit + "\nCYBERPLEXITY_COMMIT=" + commit + "\nsource lines"}]},
                    {"type": "share_file", "file_id": "file-1", "filename": "partial.json",
                     "size_bytes": 12, "url": "https://example.invalid/file?X-Amz-Signature=secret"},
                    {"type": "message", "content": [{"text": '{"candidates":[{"title":"unverified"}]}' }]}]}
        agent = FakeAgent("key", "model", False, float("inf"))
        response, runs = agent.call("review", "audit:src", allow_incomplete=True)
        self.assertTrue(perplexity_cloud.pinned_commit_observed(runs, commit))
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(["src/auth.py"], runs), ["src/auth.py"])
        self.assertEqual(perplexity_cloud.area_answer(response), {})
        self.assertEqual(agent.events[0]["status"], "incomplete")
        self.assertEqual(agent.events[0]["shared_files"][0]["filename"], "partial.json")
        self.assertNotIn("url", agent.events[0]["shared_files"][0])
        self.assertNotIn("X-Amz-Signature", json.dumps(agent.events))
        with self.assertRaises(RuntimeError):
            agent.call("review", "audit:src")

    def test_transient_poll_failure_reuses_background_response(self):
        class FakeAgent(perplexity_cloud.CloudAgent):
            def __init__(self):
                super().__init__("key", "model", False, float("inf"))
                self.requests = []
            def http(self, method, path, payload=None):
                self.requests.append((method, path))
                if method == "POST":
                    return {"id": "resp-existing", "status": "in_progress"}
                if len(self.requests) == 2:
                    raise RuntimeError("Perplexity Agent HTTP 429")
                return {"id": "resp-existing", "status": "completed", "output": [{
                    "type": "sandbox_results", "code": "print('ok')", "results": [{
                        "status": "completed", "exit_code": 0, "stdout": "ok"}]}]}
        agent = FakeAgent()
        with mock.patch.object(perplexity_cloud.time, "sleep"):
            agent.call("review", "audit")
        self.assertEqual(agent.requests, [("POST", ""), ("GET", "/resp-existing"),
            ("GET", "/resp-existing")])

    def test_background_response_is_journaled_and_resumed_without_reposting(self):
        class FakeAgent(perplexity_cloud.CloudAgent):
            def __init__(self):
                super().__init__("key", "model", False, float("inf"))
                self.requests = []
                self.fail_poll = True
            def http(self, method, path, payload=None):
                self.requests.append((method, path))
                if method == "POST":
                    return {"id": "resp-existing", "status": "in_progress"}
                if self.fail_poll:
                    raise RuntimeError("network interrupted")
                return {"id": "resp-existing", "status": "completed", "output": [{
                    "type": "sandbox_results", "code": "print('ok')", "results": [{
                        "status": "completed", "exit_code": 0, "stdout": "ok"}]}]}
        first = FakeAgent()
        journal = []
        first.on_event = lambda: journal.append(json.loads(json.dumps(first.events)))
        with mock.patch.object(perplexity_cloud.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "Polling Agent response"):
                first.call("review", "audit:src")
        self.assertEqual(journal[0][0]["response_id"], "resp-existing")
        resumed = FakeAgent()
        resumed.fail_poll = False
        resumed.events = journal[-1]
        resumed.call("review", "audit:src")
        self.assertEqual(resumed.requests, [("GET", "/resp-existing")])
        self.assertEqual(resumed.events[0]["status"], "completed")

    def test_failed_sandbox_response_keeps_receipt_but_allows_retry(self):
        class FakeAgent(perplexity_cloud.CloudAgent):
            def __init__(self):
                super().__init__("key", "model", False, float("inf"))
                self.posts = 0
            def http(self, method, path, payload=None):
                self.posts += 1
                return {"id": "resp-" + str(self.posts), "status": "completed", "output": []}
        agent = FakeAgent()
        for _ in range(2):
            with self.assertRaisesRegex(RuntimeError, "sandbox command"):
                agent.call("review", "audit:src")
        self.assertEqual(agent.posts, 2)
        self.assertTrue(all(event["validation_error"] for event in agent.events))

    def test_campaign_records_partial_reads_as_gaps(self):
        commit = "b" * 40
        area = {"prefix": "src", "file_count": 1, "sample_paths": ["src/auth.py"],
            "priority_score": 1}
        class FakeAgent:
            prompts = []
            def __init__(self, *args):
                self.events = []
                self.max_requests = 0
                self.budget_start = 0
            def call(self, prompt, stage, **kwargs):
                self.prompts.append((stage, prompt))
                self.events.append({"stage": stage})
                if stage == "inventory":
                    return {"id": "resp-inventory", "status": "completed"}, [{"exit_code": 0,
                        "code": "git ls-files", "stdout": perplexity_cloud.MARKER + json.dumps({
                            "commit": commit, "paths": ["src/auth.py"], "total": 1,
                            "truncated": False})}]
                self.last_kwargs = kwargs
                return {"id": "resp-partial", "status": "incomplete", "output": [
                    {"type": "message", "content": [{"text": '{"candidates":[{"title":"fake"}]}' }]}]}, [
                    {"exit_code": 0, "code": perplexity_cloud.pin_command(commit)
                        + "; sed -n '1,40p' src/auth.py",
                     "stdout": commit + "\n" + perplexity_cloud.COMMIT_MARKER + commit
                        + "\nsource lines"}]
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            baseline_path = Path(directory) / "baseline.json"
            enriched_path = Path(directory) / "enriched.json"
            baseline_path.write_text(json.dumps({"schema_version": 8, "project": "repo",
                "mode": "offline", "decision": "incomplete", "security_review": {
                    "snapshot": {"project": "repo"}, "findings": [], "risk_summary": {},
                    "threat_model": {"sinks": [{"location": {"file": "src/auth.py", "line": 1}}]},
                    "coverage": {"source": {"checked": 1, "parsed": 1, "unreadable": 0},
                        "runtime": {"state": "not_performed"}},
                    "scope": {"source_files_checked": 1, "files_parsed": 1,
                        "unreadable_files": 0}, "limitations": []}}))
            args = SimpleNamespace(github_repo="owner/repo", env_file=Path(directory) / ".env",
                github_ref=commit, baseline_report=baseline_path, baseline_commit=commit,
                enriched_report=enriched_path,
                max_minutes=1, model="model", github_connector=False, agent_output_tokens=8000,
                max_requests=0, audit_brief=None, state=state, initial_lens=None,
                focus_prefix=[], max_waves=1, areas_per_wave=1, analogy_areas_per_wave=0,
                output=Path(directory) / "report.json")
            with mock.patch.object(perplexity_cloud, "CloudAgent", FakeAgent), \
                    mock.patch.object(deep_audit, "choose_areas", return_value=([area], 1)) as choose_areas, \
                    mock.patch.object(deep_audit, "load_env"), \
                    mock.patch.dict(perplexity_cloud.os.environ, {"PERPLEXITY_API_KEY": "test"}):
                report = perplexity_cloud.run(args)
            self.assertEqual(choose_areas.call_args.args[2]["security_review"]["threat_model"]["sinks"][0]["location"]["file"], "src/auth.py")
            record = report["areas"][0]
            self.assertEqual(record["state"], "sampled_with_gaps")
            self.assertEqual(record["agent_response_status"], "incomplete")
            self.assertEqual(record["source_paths_mentioned_in_sandbox"], ["src/auth.py"])
            self.assertEqual(record["commit_verification"]["commit"], commit)
            self.assertTrue(any("no source conclusion" in gap for gap in record["gaps"]))
            self.assertEqual(report["source_supported_candidates"], [])
            self.assertEqual(json.loads(state.read_text())["areas"][0]["sandbox_response_id"], "resp-partial")
            enriched = json.loads(enriched_path.read_text())
            audit = enriched["security_review"]["perplexity_audit"]
            self.assertEqual(audit["source_commit"], commit)
            self.assertEqual(audit["coverage"]["source_paths_mentioned_in_sandbox"], 1)
            self.assertIn("Sandbox source commands", report_query.summary(enriched,
                "cyberplexity-report", "hash", 5)["coverage"]["path_count_meaning"])
            ledger = json.loads(state.read_text())
            ledger["areas_catalog"][0]["all_paths"] = ["src/auth.py"]
            state.write_text(json.dumps(ledger))
            enriched["security_scanners"] = {"count": 1,
                "reports": [{"tool": "codeql", "file": "later.sarif", "reported": 1}],
                "findings": [{"tool": "codeql", "rule": "js/test", "file": "src/auth.py",
                    "line": 2, "report_file": "later.sarif", "severity": "medium"}]}
            review = enriched["security_review"]
            review["scanner_imports"] = {"source_repository": "owner/repo",
                "source_commit": commit, "reports": [{"tool": "codeql", "file": "later.sarif",
                    "sha256": "f" * 64}]}
            review["scanner_execution"] = {"scanner_scopes": [{"tool": "codeql",
                "report_file": "later.sarif", "source_sha256": "f" * 64,
                "state": "completed", "json_valid": True}]}
            review["findings"].append({"id": "S-later", "category": "sast",
                "status": "unverified", "severity": "medium",
                "location": {"file": "src/auth.py", "line": 2},
                "evidence": [{"report_file": "later.sarif"}]})
            enriched_path.write_text(json.dumps(enriched))
            with mock.patch.object(perplexity_cloud, "CloudAgent", FakeAgent), \
                    mock.patch.object(deep_audit, "load_env"), \
                    mock.patch.dict(perplexity_cloud.os.environ, {"PERPLEXITY_API_KEY": "test"}):
                resumed = perplexity_cloud.run(args)
            latest = json.loads(enriched_path.read_text())
            self.assertGreater(resumed["wave"], report["wave"])
            self.assertEqual(latest["security_scanners"]["count"], 1)
            self.assertEqual(latest["security_review"]["scanner_imports"], review["scanner_imports"])
            self.assertIn("S-later", [row["id"] for row in latest["security_review"]["findings"]])
            self.assertIn("S-later", FakeAgent.prompts[-1][1])

    def test_audit_prompt_binds_source_output_and_preserves_gaps(self):
        area = {"prefix": "src/auth", "sample_paths": ["src/auth/route.py"]}
        prompt = perplexity_cloud.audit_prompt("owner/repo", "a" * 40, area,
            "review auth", "authorization", [])
        self.assertIn("160 numbered lines", prompt)
        self.assertIn("explicit gaps for later waves", prompt)
        revisit = perplexity_cloud.audit_prompt("owner/repo", "a" * 40, area,
            "review auth", "authorization", [{"gaps": ["Trace owner check"]}])
        self.assertIn("first close the most material prior gaps", revisit)

    def test_area_prompt_receives_bounded_static_leads_from_matching_paths(self):
        area = {"prefix": "src/routes", "sample_paths": ["src/routes/a.ts"]}
        lead = {"id": "T-1", "location": {"file": "src/routes/a.ts", "line": 12},
            "query_id": "route", "route": "/a", "message": "Route declaration"}
        baseline = {"security_review": {"threat_model": {"entry_points": [lead,
            {**lead, "id": "T-2", "location": {"file": "src/other/b.ts", "line": 4}}],
            "audit_cases": [{"id": "C-1", "route_id": "T-1", "method": "GET",
                "path": "/a", "unknowns": ["Guard not traced"]}]}, "findings": []}}
        context = perplexity_cloud.static_area_context(baseline, area)
        self.assertEqual(context["entry_points"]["matching"], 1)
        self.assertEqual(context["route_cases"]["leads"][0]["unknowns"], ["Guard not traced"])
        prompt = perplexity_cloud.audit_prompt("owner/repo", "a" * 40, area,
            "review routes", "authorization", [], static_context=context)
        self.assertIn("Static baseline leads for this area", prompt)
        self.assertIn("T-1", prompt)
        self.assertNotIn("T-2", prompt)

    def test_analogy_search_targets_writeups_and_supplies_results_to_audit(self):
        area = {"prefix": "src/routes/mcp-gateway", "sample_paths": ["src/routes/mcp-gateway/index.ts"]}
        queries = perplexity_cloud.analogy_queries(area, "authorization", ["ComparablePeer"])
        self.assertIn(["hackerone.com/reports"], [domains for _, domains in queries])
        self.assertIn(["bugcrowd.com/disclosures"], [domains for _, domains in queries])
        self.assertTrue(any("ComparablePeer" in query for query, _ in queries))
        self.assertFalse(any("site:" in query for query, _ in queries))
        prompt = perplexity_cloud.audit_prompt("owner/repo", "a" * 40, area,
            "review gateway", "authorization", [], True, [], [{"url": "https://hackerone.com/reports/123"}])
        self.assertIn("https://hackerone.com/reports/123", prompt)

    def test_search_sends_native_domain_filter_and_records_it(self):
        agent = perplexity_cloud.CloudAgent("test-key", "test-model", False,
            perplexity_cloud.time.monotonic() + 30)
        response = mock.MagicMock()
        response.__enter__.return_value = io.BytesIO(json.dumps({"id": "search-1", "results": [
            {"url": "https://hackerone.com/reports/123", "title": "Write-up"}]}).encode())
        with mock.patch.object(perplexity_cloud.request, "urlopen", return_value=response) as urlopen:
            rows = agent.search(["gateway authorization vulnerability"], "search:test", 4,
                search_domain_filter=["hackerone.com/reports"])
        body = json.loads(urlopen.call_args.args[0].data)
        self.assertEqual(body["search_domain_filter"], ["hackerone.com/reports"])
        self.assertEqual(body["query"], ["gateway authorization vulnerability"])
        self.assertEqual(rows[0]["url"], "https://hackerone.com/reports/123")
        self.assertEqual(agent.events[0]["search_domain_filter"], ["hackerone.com/reports"])

    def test_transcript_path_count_accepts_relative_paths(self):
        paths = ["platform/backend/src/routes/agent/agent.ts", "platform/backend/src/other.ts"]
        runs = [{"code": "sed -n '1,20p' routes/agent/agent.ts", "stdout": "export const agent = 1",
            "exit_code": 0}, {"code": "cat platform/backend/src/other.ts", "stdout": "",
            "exit_code": 1}]
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(paths, runs), paths[:1])

    def test_transcript_path_count_ignores_names_only_in_output(self):
        paths = ["src/a.py", "src/b.py", "src/c.py"]
        runs = [{"code": "cat unrelated.txt", "stdout": "\n".join(paths), "exit_code": 0}]
        self.assertEqual(perplexity_cloud.paths_named_in_sandbox(paths, runs), [])

    def test_malformed_candidate_stays_unverified(self):
        case = perplexity_cloud.normalize_candidate({"title": "Lead", "severity": "critical!!!",
            "references": None})
        self.assertEqual(case["severity"], "unknown")
        self.assertEqual(case["references"], [])
        self.assertEqual(perplexity_cloud.list_of(None, dict, 5), [])

    def test_duplicate_source_reference_does_not_satisfy_two_reference_gate(self):
        ref = {"path": "src/route.py", "line": 7, "quote": "return secret"}
        case = perplexity_cloud.normalize_candidate({"title": "Lead", "references": [ref, ref]})
        self.assertEqual(len(case["references"]), 1)

    def test_web_results_only_accepts_tool_receipt(self):
        response = {"output": [{"type": "message", "content": [{"text": "https://fake.example"}]},
            {"type": "search_results", "results": [{"url": "https://real.example/report", "title": "Report"}]}]}
        self.assertEqual(perplexity_cloud.web_results(response),
            [{"url": "https://real.example/report", "title": "Report", "date": None}])

    def test_area_sample_records_shallow_source_reads_as_gap(self):
        area = {"file_count": 12}
        self.assertIn("1/12", perplexity_cloud.sampling_gap(area, ["src/a.py"]))
        self.assertIsNone(perplexity_cloud.sampling_gap(area,
            ["src/a.py", "src/b.py", "src/c.py"]))


if __name__ == "__main__":
    unittest.main()
