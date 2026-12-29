#!/usr/bin/env python3
"""Focused tests for evidence gates in the Perplexity source audit."""
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import deep_audit


class PruneToolHistoryTests(unittest.TestCase):
    def test_keeps_tool_items_and_first_user_drops_reasoning(self):
        conversation = [
            {"type": "message", "role": "user", "content": "task"},
            {"type": "reasoning", "content": "a very long chain of thought " * 50},
            {"type": "function_call", "call_id": "c1", "name": "read_source_file", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "file body line 1\nline 2"},
            {"type": "message", "role": "assistant", "content": "interim notes " * 30},
            {"type": "function_call", "call_id": "c2", "name": "search_project_code", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c2", "output": "hit"},
        ]
        pruned = deep_audit.prune_tool_history(conversation)
        kinds = [(i.get("type"), i.get("call_id")) for i in pruned]
        # Every function_call / function_call_output survives, in order, with call_ids intact.
        self.assertEqual(kinds, [
            ("message", None), ("function_call", "c1"), ("function_call_output", "c1"),
            ("function_call", "c2"), ("function_call_output", "c2"),
        ])
        # The re-billed reasoning and assistant text are gone.
        self.assertFalse(any(i.get("type") == "reasoning" for i in pruned))
        self.assertFalse(any(i.get("role") == "assistant" for i in pruned))
        # Pairing is preserved: each output still follows its call.
        calls = [i["call_id"] for i in pruned if i.get("type") == "function_call"]
        outs = [i["call_id"] for i in pruned if i.get("type") == "function_call_output"]
        self.assertEqual(calls, outs)
        self.assertIsNot(pruned, conversation)  # pure: returns a new list

    def test_only_first_user_message_kept(self):
        conversation = [
            {"type": "message", "role": "user", "content": "first"},
            {"type": "function_call", "call_id": "c1", "name": "x", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "o"},
            {"type": "message", "role": "user", "content": "a later user turn that should not appear"},
        ]
        pruned = deep_audit.prune_tool_history(conversation)
        users = [i for i in pruned if i.get("role") == "user"]
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["content"], "first")


class ResearchBudgetTests(unittest.TestCase):
    def test_only_first_area_reviews_get_agent_research(self):
        self.assertEqual(deep_audit.area_research_budget([]), deep_audit.AGENT_RESEARCH_CALLS)
        self.assertEqual(deep_audit.area_research_budget([{"prefix": "pkg"}]), 0)


class AgentBackendTests(unittest.TestCase):
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}},
        "required": ["ok"], "additionalProperties": False}

    def reply(self, payload):
        response = io.BytesIO(json.dumps(payload).encode())
        response.status, response.headers = 200, {}
        return response

    def test_orchestrator_loop_replays_slim_tool_items_and_prices_cache(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("first = 1\nsecond = 2\nthird = 3\n")
            inspector = deep_audit.Inspector(root, ["a.py"], 4)
            agent = deep_audit.Agent("key", "openai/gpt-6-luna", float("inf"), backend="orchestrator")
            call = {"type": "function_call", "id": "fc_1", "status": "completed", "call_id": "c1",
                "name": "read_project_code", "arguments": json.dumps(
                    {"path": "a.py", "start_line": 1, "line_count": 3})}
            responses = [
                {"model": "openai/gpt-6-luna", "output": [
                    {"type": "reasoning", "id": "r1", "content": [{"type": "reasoning_text", "text": "notes"}]}, call],
                 "usage": {"input_tokens": 1000, "output_tokens": 10,
                     "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 900}}},
                {"model": "openai/gpt-6-luna", "output": [
                    {"type": "message", "id": "m1", "status": "completed", "role": "assistant",
                     "content": [{"type": "output_text", "text": "{\"ok\": true}", "annotations": []}]}],
                 "usage": {"input_tokens": 1100, "output_tokens": 5,
                     "input_tokens_details": {"cached_tokens": 1000, "cache_write_tokens": 0}}}]
            with patch.object(deep_audit.request, "urlopen", side_effect=[self.reply(row) for row in responses]) as opened:
                answer = agent.run("task", self.schema, "test", inspector, max_calls=2,
                    instructions="Stable rules", cache_prompt=True)
        self.assertEqual(answer, {"ok": True})
        self.assertEqual(opened.call_count, 2)
        self.assertTrue(opened.call_args_list[0].args[0].full_url.endswith("/orchestrator/v1/responses"))
        first = json.loads(opened.call_args_list[0].args[0].data)
        self.assertEqual(first["instructions"], "Stable rules")  # the varying task stays in the input
        self.assertEqual(first["input"][0]["content"][0]["text"], "task")
        self.assertEqual(first["text"]["format"]["type"], "json_schema")
        self.assertEqual(first["max_output_tokens"], deep_audit.AGENT_OUTPUT_TOKENS)
        self.assertNotIn("max_steps", first)
        self.assertIn("tools", first)
        second = json.loads(opened.call_args_list[1].args[0].data)
        replayed = second["input"][1]
        self.assertEqual(set(replayed), {"type", "call_id", "name", "arguments"})
        self.assertEqual(second["input"][2]["type"], "function_call_output")
        self.assertFalse(any(item.get("type") == "reasoning" for item in second["input"]))
        usage = agent.events[0]["usage"]
        self.assertEqual(usage["cost"]["basis"], "list_rate")
        self.assertAlmostEqual(usage["cost"]["total_cost"], 0.0001275)  # 100 fresh + 900 write + 10 out
        self.assertEqual(agent.events[1]["usage"]["cost"]["basis"], "list_rate")

    def test_agent_endpoint_remains_a_working_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            inspector = deep_audit.Inspector(Path(temp), [], 4)
            agent = deep_audit.Agent("key", "openai/gpt-6-luna", float("inf"), backend="agent")
            response = {"model": "openai/gpt-6-luna", "output": [{"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "{\"ok\": true}"}]}], "usage": {}}
            with patch.object(deep_audit.request, "urlopen", return_value=self.reply(response)) as opened:
                answer = agent.run("task", self.schema, "test", inspector, instructions="Stable rules",
                    cache_prompt=True)
        self.assertEqual(answer, {"ok": True})
        self.assertTrue(opened.call_args_list[0].args[0].full_url.endswith("/v1/agent"))
        payload = json.loads(opened.call_args_list[0].args[0].data)
        self.assertEqual(payload["max_steps"], 5)
        self.assertIn("Stable rules", payload["instructions"])
        self.assertIn("task", payload["instructions"])
        self.assertEqual(payload["input"], "Carry out the task in your instructions and return the required JSON.")

    def test_tier_guard_switches_only_when_the_price_tier_would_bind(self):
        # Haiku's tier starts at 100k; the guard switches to the main model shortly before it.
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "openai/gpt-6-luna", 50_000),
            "anthropic/claude-haiku-5-5")
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "openai/gpt-6-luna", 94_000),
            "anthropic/claude-haiku-5-5")
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "openai/gpt-6-luna", 98_000),
            "openai/gpt-6-luna")
        # gpt-6-luna's tier starts at 272k: no switch around Haiku's threshold.
        self.assertEqual(deep_audit.tier_guard_model("openai/gpt-6-luna", "openai/gpt-6-luna", 200_000),
            "openai/gpt-6-luna")
        # An unknown fallback leaves the requested model; a fallback with a higher tier is used.
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "unknown/model", 98_000),
            "anthropic/claude-haiku-5-5")
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "openai/gpt-6.1-sol", 98_000),
            "openai/gpt-6.1-sol")
        # A fallback whose tier is no higher than the requested model's adds nothing.
        self.assertEqual(deep_audit.tier_guard_model("openai/gpt-6-luna", "anthropic/claude-haiku-5-5", 300_000),
            "openai/gpt-6-luna")
        # A character estimate errs toward switching: a 1.15 margin crosses earlier.
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "openai/gpt-6-luna", 88_000),
            "anthropic/claude-haiku-5-5")
        self.assertEqual(deep_audit.tier_guard_model("anthropic/claude-haiku-5-5", "openai/gpt-6-luna", 88_000,
            margin=1.15), "openai/gpt-6-luna")

    def test_tier_guard_switches_the_tool_round_even_when_the_first_round_was_over_the_tier(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("x = 1\n")
            inspector = deep_audit.Inspector(root, ["a.py"], 4)
            agent = deep_audit.Agent("key", "openai/gpt-6-luna", float("inf"), backend="orchestrator")
            call = {"type": "function_call", "id": "fc_1", "status": "completed", "call_id": "c1",
                "name": "read_project_code", "arguments": json.dumps({"path": "a.py", "start_line": 1, "line_count": 1})}
            response = {"model": "anthropic/claude-haiku-5-5", "output": [call],
                "usage": {"input_tokens": 99_000, "output_tokens": 5,
                    "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}}
            # Three requests: the first round crosses the tier only by its reported size; the
            # following rounds must stay on the main model (no oscillation back to the scout).
            final = {"model": "openai/gpt-6-luna", "output": [{"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "{\"ok\": true}"}]}],
                "usage": {"input_tokens": 99_100, "output_tokens": 5,
                    "input_tokens_details": {"cached_tokens": 98_000, "cache_write_tokens": 0}}}
            with patch.object(deep_audit.request, "urlopen", side_effect=[self.reply(response), self.reply(final)]) as opened:
                deep_audit.Agent.run(agent, "task", self.schema, "audit:area", inspector, max_calls=3,
                    model="anthropic/claude-haiku-5-5", instructions="Stable rules", cache_prompt=True)
        second = json.loads(opened.call_args_list[1].args[0].data)
        self.assertEqual(second["model"], "openai/gpt-6-luna")

    def test_tier_guard_can_be_turned_off_for_measurement(self):
        with patch.dict(os.environ, {"CYBERPLEXITY_TIER_GUARD": "0"}):
            self.assertFalse(deep_audit.tier_guard_enabled())
        with patch.dict(os.environ, {"CYBERPLEXITY_TIER_GUARD": "1"}):
            self.assertTrue(deep_audit.tier_guard_enabled())
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CYBERPLEXITY_TIER_GUARD", None)
            self.assertTrue(deep_audit.tier_guard_enabled())
        with patch.dict(os.environ, {"CYBERPLEXITY_TIER_GUARD_FIRST": "0"}):
            self.assertFalse(deep_audit.tier_guard_first_request())
        with patch.dict(os.environ, {"CYBERPLEXITY_TIER_GUARD_FIRST": "1"}):
            self.assertTrue(deep_audit.tier_guard_first_request())

    def test_tool_round_crossing_the_tier_switches_to_the_main_model(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("x = 1\n")
            inspector = deep_audit.Inspector(root, ["a.py"], 4)
            agent = deep_audit.Agent("key", "openai/gpt-6-luna", float("inf"), backend="orchestrator")
            call = {"type": "function_call", "id": "fc_1", "status": "completed", "call_id": "c1",
                "name": "read_project_code", "arguments": json.dumps({"path": "a.py", "start_line": 1, "line_count": 1})}
            responses = [
                {"model": "anthropic/claude-haiku-5-5", "output": [call],
                 "usage": {"input_tokens": 99_000, "output_tokens": 10,
                     "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}},
                {"model": "openai/gpt-6-luna", "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "{\"ok\": true}"}]}],
                 "usage": {"input_tokens": 99_100, "output_tokens": 5,
                     "input_tokens_details": {"cached_tokens": 98_000, "cache_write_tokens": 0}}}]
            with patch.object(deep_audit.request, "urlopen", side_effect=[self.reply(row) for row in responses]) as opened:
                deep_audit.Agent.run(agent, "task", self.schema, "audit:area", inspector, max_calls=2,
                    model="anthropic/claude-haiku-5-5", instructions="Stable rules", cache_prompt=True)
        first = json.loads(opened.call_args_list[0].args[0].data)
        second = json.loads(opened.call_args_list[1].args[0].data)
        self.assertEqual(first["model"], "anthropic/claude-haiku-5-5")
        self.assertEqual(second["model"], "openai/gpt-6-luna")
        # The event keeps the stage's requested model and the model that actually answered.
        self.assertEqual(agent.events[1]["stage_model"], "anthropic/claude-haiku-5-5")
        self.assertEqual(agent.events[1]["model"], "openai/gpt-6-luna")

    def test_unknown_backend_is_rejected(self):
        with self.assertRaises(ValueError):
            deep_audit.Agent("key", "model", float("inf"), backend="telepathy")

    def test_replay_drops_server_fields(self):
        items = [{"type": "function_call", "id": "fc", "status": "completed", "call_id": "c",
                  "name": "x", "arguments": "{}"},
                 {"type": "reasoning", "id": "r", "content": []},
                 {"type": "message", "id": "m", "role": "assistant",
                  "content": [{"type": "output_text", "text": "note", "annotations": []}]}]
        self.assertEqual(deep_audit.replay_items(items), [
            {"type": "function_call", "call_id": "c", "name": "x", "arguments": "{}"},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "note"}]}])


class AuditEvidenceTests(unittest.TestCase):
    def test_list_project_files_paginates(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            paths = ["f%03d.py" % i for i in range(250)]
            insp = deep_audit.Inspector(Path(temp), paths, 50)
            first = insp.call("list_project_files", {"prefix": "", "offset": 0})
            self.assertEqual((len(first["paths"]), first["total"], first["next_offset"]), (100, 250, 100))
            last = insp.call("list_project_files", {"prefix": "", "offset": 200})
            self.assertEqual((len(last["paths"]), last["next_offset"], last["omitted"]), (50, None, 0))

    def test_search_project_code_paginates(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "big.py").write_text("\n".join("needle_%d = 1" % i for i in range(50)) + "\n")
            insp = deep_audit.Inspector(root, ["big.py"], 50)

            def search(offset):
                return insp.call("search_project_code",
                    {"query": "needle", "prefix": "", "case_sensitive": False, "offset": offset})

            first = search(0)
            self.assertEqual((len(first["matches"]), first["next_offset"]), (24, 24))
            self.assertEqual((len(search(24)["matches"]), search(24)["next_offset"]), (24, 48))
            last = search(48)
            self.assertEqual((len(last["matches"]), last["next_offset"]), (2, None))

    def test_source_paths_includes_dependency_manifests(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("x = 1\n")
            (root / "requirements.txt").write_text("pyyaml==5.3\n")
            (root / "notes.md").write_text("ignore\n")
            (root / "server.mjs").write_text("export const x = 1\n")  # Node ES-module, common in AI tooling
            (root / "load.ipynb").write_text('{"cells": []}\n')
            paths = deep_audit.source_paths(root)
            self.assertIn("requirements.txt", paths)  # the agent can read the manifest to correlate advisories
            self.assertIn("app.py", paths)
            self.assertIn("server.mjs", paths)  # JS/TS module flavours must not be under-sampled
            self.assertIn("load.ipynb", paths)
            self.assertNotIn("notes.md", paths)  # a non-manifest non-code file is still excluded

    def test_agent_json_fence_with_trailing_prose_is_recovered(self):
        response = {"output": [{"type": "message", "content": [{"type": "output_text",
            "text": '```json\n{"candidates":[],"gaps":["Guard unread"]}\n```\nFurther prose.'}]}]}
        self.assertEqual(deep_audit.parse_answer(response)["gaps"], ["Guard unread"])
        response["output"][0]["content"][0]["text"] = '{"x":1}\n{"x":2}'
        with self.assertRaisesRegex(ValueError, "multiple JSON answers"):
            deep_audit.parse_answer(response)

    def test_quote_must_be_from_a_line_returned_to_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src" / "handler.go").write_text("func Handle() {\n  guard()\n  transfer()\n}\n")
            inspector = deep_audit.Inspector(root, ["src/handler.go"])
            result = inspector.call("read_project_code", {"path": "src/handler.go", "start_line": 1, "line_count": 2})
            self.assertIn("guard()", result["content"])
            self.assertIsNotNone(inspector.reference({"path": "src/handler.go", "line": 2, "quote": "guard()"}))
            self.assertIsNone(inspector.reference({"path": "src/handler.go", "line": 3, "quote": "transfer()"}))
            self.assertIsNone(inspector.reference({"path": "src/handler.go", "line": 2, "quote": "transfer()"}))

    def test_notebook_is_served_as_extracted_code_and_quotes_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            notebook = json.dumps({"cells": [
                {"cell_type": "markdown", "source": ["# demo"]},
                {"cell_type": "code", "source": ["import torch\n", "torch.load(user_path)"]}]})
            (root / "load.ipynb").write_text(notebook, encoding="utf-8")
            inspector = deep_audit.Inspector(root, ["load.ipynb"])
            result = inspector.call("read_project_code",
                {"path": "load.ipynb", "start_line": 1, "line_count": 20})
            self.assertIn("torch.load(user_path)", result["content"])  # code cell served
            self.assertNotIn("# demo", result["content"])              # markdown not served
            line = next(n for n, text in enumerate(result["content"].splitlines(), 1)
                if "torch.load(user_path)" in text)
            # A quote from the extracted code validates against the same numbered representation.
            self.assertIsNotNone(inspector.reference(
                {"path": "load.ipynb", "line": line, "quote": "torch.load(user_path)"}))

    def test_rejected_byte_budget_does_not_count_as_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test.go").write_text("func Test() {\n" + "x" * 200 + "\n}\n")
            inspector = deep_audit.Inspector(root, ["test.go"], max_bytes=40)
            result = inspector.call("read_project_code", {"path": "test.go", "start_line": 1, "line_count": 3})
            self.assertIn("error", result)
            self.assertEqual(inspector.summary()["read_paths"], [])

    def test_objective_and_static_leads_prioritize_areas(self):
        paths = ["demo/src/catalog/handler.go", "demo/src/catalog/list.go",
                 "demo/src/help/page.go", "demo/src/help/render.go"]
        report = {"security_review": {"threat_model": {"sinks": []}}}
        areas, total = deep_audit.choose_areas(paths, "Review the catalog", report, 1, [])
        self.assertEqual(total, 2)
        self.assertEqual(areas[0]["prefix"], "demo/src/catalog")

    def test_objective_names_late_file_in_area_sample(self):
        paths = [f"demo/src/services/alpha-{index:02}.ts" for index in range(40)]
        target = "demo/src/services/z-sample.ts"
        areas, _ = deep_audit.choose_areas(paths + [target],
            f"Review {target} and its callers", {}, 1, [])
        self.assertIn(target, areas[0]["sample_paths"])

    def test_candidate_requires_exact_read_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "auth.go").write_text("func Transfer() {\n if admin {\n  moveFunds()\n }\n}\n")
            inspector = deep_audit.Inspector(root, ["auth.go"])
            inspector.call("read_project_code", {"path": "auth.go", "start_line": 1, "line_count": 5})
            raw = {"references": [
                {"path": "auth.go", "line": 2, "quote": "if admin", "role": "guard"},
                {"path": "auth.go", "line": 3, "quote": "moveFunds()", "role": "effect"},
                {"path": "auth.go", "line": 4, "quote": "nonexistent", "role": "claimed bypass"}]}
            refs = deep_audit.grounded_refs(raw, inspector)
            self.assertEqual(len(refs), 2)

    def test_large_areas_split_and_excluded_paths_are_left_out(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for folder, count in (("pkg/api", 30), ("pkg/core/engine", 45), ("pkg/core", 3), ("pkg/tests", 2), ("vendor_copy", 2)):
                (root / folder).mkdir(parents=True, exist_ok=True)
                for index in range(count):
                    (root / folder / f"m{index}.py").write_text("x = 1\n")
            paths = deep_audit.source_paths(root, ["tests", "vendor_copy"])
            self.assertEqual(len(paths), 78)
            areas, total = deep_audit.choose_areas(paths, "", {}, 100, [])
            sizes = {area["prefix"]: area["file_count"] for area in areas}
            self.assertEqual(sizes, {"pkg/api": 30, "pkg/core": 3, "pkg/core/engine": 45})
            self.assertEqual(total, 3)
            exact, _ = deep_audit.choose_areas(paths, "", {}, 1, ["pkg/core"])
            self.assertEqual(exact[0]["prefix"], "pkg/core")

    def test_reference_line_drift_is_corrected_but_quotes_stay_exact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("\n".join(f"value_{n} = {n}" for n in range(1, 41)) + "\n")
            inspector = deep_audit.Inspector(root, ["a.py"], 4)
            inspector.call("read_project_code", {"path": "a.py", "start_line": 1, "line_count": 20})
            ref = lambda line, quote: inspector.reference({"path": "a.py", "line": line, "quote": quote, "role": "r"})
            self.assertEqual(ref(10, "value_10 = 10")["line"], 10)
            self.assertEqual(ref(7, "  value_10 = 10 ")["line"], 10)
            self.assertIsNone(ref(1, "value_10 = 10"))
            self.assertIsNone(ref(10, "value_10 = 11"))
            self.assertIsNone(ref(19, "value_22 = 22"))
            # Re-spaced or badly numbered quotes of a line that was read are accepted; unread lines never are.
            (root / "b.py").write_text("\n".join(f"total_{n} = compute_total(order_{n})" for n in range(1, 41)) + "\n")
            wide = deep_audit.Inspector(root, ["b.py"], 4)
            wide.call("read_project_code", {"path": "b.py", "start_line": 1, "line_count": 20})
            far = lambda line, quote: wide.reference({"path": "b.py", "line": line, "quote": quote, "role": "r"})
            self.assertEqual(far(1, "total_15   =   compute_total( order_15 )")["line"], 15)
            self.assertEqual(far(40, "total_12 = compute_total(order_12)")["line"], 12)
            self.assertIsNone(far(30, "total_30 = compute_total(order_30)"))  # line 30 was never read
            self.assertIsNone(ref(1, "value_15   =   15"))  # too short to accept away from its line

    def test_candidate_with_unmatched_quotes_gets_one_repair_request(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("\n".join(f"value_{n} = compute({n})" for n in range(1, 41)) + "\n")
            inspector = deep_audit.Inspector(root, ["a.py"], 4)
            inspector.call("read_project_code", {"path": "a.py", "start_line": 1, "line_count": 40})
            class Kit:
                def code(self, hit, inspector, max_lines):
                    return "numbered code around line %d" % hit["first_line"]
            class Agent:
                def __init__(self, answer):
                    self.answer, self.prompts = answer, []
                def run(self, prompt, schema, stage, **kwargs):
                    self.prompts.append((stage, kwargs.get("model")))
                    return self.answer
            raw = {"title": "t", "violating_condition": "v", "references": [{"path": "a.py", "line": 10, "quote": "paraphrased"},
                                                                         {"path": "../x", "line": 1, "quote": "q"}, "junk"]}
            good = Agent({"references": [{"path": "a.py", "line": 10, "quote": "value_10 = compute(10)", "role": "sink"},
                                         {"path": "a.py", "line": 12, "quote": "value_12 = compute(12)", "role": "path"},
                                         {"path": "a.py", "line": 13, "quote": "not in the file at all", "role": "x"}]})
            refs = deep_audit.repair_references(raw, good, Kit(), inspector, "pkg", "scout", True)
            self.assertEqual([ref["line"] for ref in refs], [10, 12])
            self.assertEqual(good.prompts, [("repair:pkg", "scout")])
            self.assertEqual(deep_audit.repair_references({"references": [{"path": "nope.py", "line": 1}]}, good, Kit(), inspector, "pkg", "m", False), [])
            self.assertEqual(len(good.prompts), 1)  # nothing to show the model, so no request
        context = {"pattern_matches": [{"path": "a.py", "line": 3}], "related_code_outside_area": [{"path": "b.py"}],
                   "dependency_advisories": [{"package": "x", "possibly_used_at": [{"path": "a.py"}]}], "public_research": [{"url": "u"}]}
        self.assertEqual(deep_audit.touched_leads(context, [{"path": "a.py", "line": 3}]), ["dependency_advisories", "pattern_matches"])
        self.assertEqual(deep_audit.touched_leads(context, [{"path": "c.py", "line": 1}]), [])

    def test_malformed_agent_output_is_coerced_not_fatal(self):
        answer = deep_audit.clean_area_answer({"purpose": None, "gaps": None, "candidates": [{"title": "a"}, "junk", None]})
        self.assertEqual((answer["purpose"], answer["gaps"], answer["candidates"], answer["guards"]), ("", [], [{"title": "a"}], []))
        with self.assertRaises(ValueError):
            deep_audit.clean_area_answer(["not", "an", "object"])
        with self.assertRaises(ValueError):
            deep_audit.clean_area_answer({"purpose": " ", "gaps": None})
        with tempfile.TemporaryDirectory() as temp:
            inspector = deep_audit.Inspector(Path(temp), [], 4)
            self.assertIn("paths", inspector.call("list_project_files", None))
            self.assertEqual(deep_audit.grounded_refs({"references": None}, inspector), [])
            self.assertEqual(deep_audit.grounded_refs({"references": ["text", 3]}, inspector), [])
            self.assertEqual(deep_audit.grounded_refs("not a dict", inspector), [])

    def test_design_intent_decides_a_challenged_candidate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("first = 1\nsecond = 2\nthird = 3\n")
            verifier = deep_audit.Inspector(root, ["a.py"], 4)
            verifier.call("read_project_code", {"path": "a.py", "start_line": 1, "line_count": 3})
            refs = [{"path": "a.py", "line": 1, "quote": "first = 1", "role": "x"},
                    {"path": "a.py", "line": 2, "quote": "second = 2", "role": "y"}]
            outcomes = {}
            for name, verdict in (
                    ("supported", {"verdict": "supported", "design_intent": "not_documented"}),
                    ("guarantee", {"verdict": "supported", "design_intent": "violates_documented_guarantee"}),
                    ("intended", {"verdict": "rejected", "design_intent": "documented_as_intended", "design_reference": "docs/security.md"}),
                    ("conflict", {"verdict": "supported", "design_intent": "outside_documented_security_model", "design_reference": "SECURITY.md"}),
                    ("unreferenced", {"verdict": "supported", "design_intent": "documented_as_intended", "design_reference": " "}),
                    ("garbled", {"verdict": "supported", "references": "none"}),
                    ("rejected", {"verdict": "rejected"}), ("missing", {})):
                output = {"source_supported_candidates": [], "unresolved_hypotheses": [], "rejected_candidates": []}
                case = {"id": name, "triage": {"public_passages": [{"url": "u"}]}}
                deep_audit.settle(case, dict({"references": refs, "reason": "r"}, **verdict), verifier, output)
                outcomes[name] = (case["state"], next(key for key, rows in output.items() if rows))
            self.assertEqual(outcomes, {
                "supported": ("source_supported_candidate", "source_supported_candidates"),
                "guarantee": ("source_supported_candidate", "source_supported_candidates"),
                "intended": ("rejected_as_documented_design", "rejected_candidates"),
                "conflict": ("design_intent_conflict", "unresolved_hypotheses"),
                "unreferenced": ("source_supported_candidate", "source_supported_candidates"),
                "garbled": ("unresolved_after_challenge", "unresolved_hypotheses"),
                "rejected": ("rejected_by_source_challenge", "rejected_candidates"),
                "missing": ("unresolved_after_challenge", "unresolved_hypotheses")})

    def test_grouped_challenge_shares_cited_code_once(self):
        class Kit:
            features = {"docs", "embeddings"}
            def doc_passages(self, question, limit, chars):
                return [{"path": "SECURITY.md", "text": "admins are trusted"}]
            def counter_evidence(self, case, inspector):
                return [{"path": "args.py", "first_line": 3, "code": "3: raise"}] if case["id"] == "P-1" else []
            def cited_code(self, case, inspector):
                return [{"path": ref["path"], "cited_line": ref["line"], "code": "1: x"} for ref in case["references"]]
        cases = [{"id": "P-1", "title": "A", "violating_condition": "a", "source_reads": {"big": 1}, "area": "x",
                  "references": [{"path": "a.py", "line": 5}], "triage": {"public_passages": [{"url": "https://e.example"}]}},
                 {"id": "P-2", "title": "B", "violating_condition": "b", "references": [{"path": "a.py", "line": 9}], "triage": {}}]
        prompt, schema = deep_audit.challenge_request(cases, Kit(), None)
        blocks = json.loads(prompt.split("Candidates:\n", 1)[1])
        self.assertEqual([len(block["cited_code_already_read"]) for block in blocks], [1, 0])
        self.assertNotIn("source_reads", blocks[0]["candidate"])
        self.assertEqual(blocks[0]["code_where_the_enabling_switch_meets_the_claimed_missing_control"][0]["path"], "args.py")
        self.assertNotIn("code_where_the_enabling_switch_meets_the_claimed_missing_control", blocks[1])
        self.assertEqual(blocks[0]["public_pages_about_this_behavior"], [{"url": "https://e.example"}])
        self.assertNotIn("public_pages_about_this_behavior", blocks[1])
        verdict = schema["properties"]["verdicts"]["items"]
        self.assertEqual(verdict["properties"]["id"]["enum"], ["P-1", "P-2"])
        self.assertIn("design_intent", verdict["required"])
        self.assertNotIn("design_intent", deep_audit.VERIFY_SCHEMA["properties"])
        # The final review asks about significance, hides the earlier verdict and passes on only its verified lines.
        cases[0].update(state="source_supported_candidate", latest_inconclusive_review={"reason": "old"},
            verification={"verdict": "supported", "reason": "SECRET REASON", "references": [{"path": "a.py", "line": 5, "quote": "x"}]})
        final_prompt, _ = deep_audit.challenge_request(cases, Kit(), None, final=True)
        self.assertTrue(final_prompt.startswith(deep_audit.SIGNIFICANCE))
        self.assertNotIn("SECRET REASON", final_prompt)
        self.assertNotIn("latest_inconclusive_review", final_prompt)
        final_blocks = json.loads(final_prompt.split("Candidates:\n", 1)[1])
        self.assertEqual(final_blocks[0]["lines_an_earlier_reviewer_verified_in_source"][0]["line"], 5)
        self.assertEqual(final_blocks[0]["public_pages_about_this_behavior"], [{"url": "https://e.example"}])



import types as _types
class ChallengeModelTests(unittest.TestCase):
    def test_defaults_to_main_model_when_unset(self):
        self.assertEqual(deep_audit.resolve_challenge_model(_types.SimpleNamespace(model="openai/gpt-6-luna")),
                         "openai/gpt-6-luna")
    def test_uses_challenge_model_when_set(self):
        self.assertEqual(deep_audit.resolve_challenge_model(
            _types.SimpleNamespace(model="openai/gpt-6-luna", challenge_model="anthropic/claude-haiku-5-5")),
            "anthropic/claude-haiku-5-5")
    def test_blank_challenge_model_falls_back(self):
        self.assertEqual(deep_audit.resolve_challenge_model(
            _types.SimpleNamespace(model="m", challenge_model=None)), "m")


if __name__ == "__main__":
    unittest.main()
