#!/usr/bin/env python3
"""Focused tests for evidence gates in the Perplexity source audit."""
import json
from pathlib import Path
import tempfile
import unittest

import deep_audit


class AuditEvidenceTests(unittest.TestCase):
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

    def test_rejected_byte_budget_does_not_count_as_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test.go").write_text("func Test() {\n" + "x" * 200 + "\n}\n")
            inspector = deep_audit.Inspector(root, ["test.go"], max_bytes=40)
            result = inspector.call("read_project_code", {"path": "test.go", "start_line": 1, "line_count": 3})
            self.assertIn("error", result)
            self.assertEqual(inspector.summary()["read_paths"], [])

    def test_objective_and_static_leads_prioritize_areas(self):
        paths = ["backend/internal/settlement/handler.go", "backend/internal/settlement/settle.go",
                 "backend/internal/help/page.go", "backend/internal/help/render.go"]
        report = {"security_review": {"threat_model": {"sinks": []}}}
        areas, total = deep_audit.choose_areas(paths, "Audit settlement settlement", report, 1, [])
        self.assertEqual(total, 2)
        self.assertEqual(areas[0]["prefix"], "backend/internal/settlement")

    def test_objective_names_late_file_in_area_sample(self):
        paths = [f"backend/src/services/alpha-{index:02}.ts" for index in range(40)]
        target = "backend/src/services/mcp-oauth-access.ts"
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


if __name__ == "__main__":
    unittest.main()
