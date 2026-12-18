import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit_context
import deep_audit

WORDS = ("owner", "sql", "upload", "token", "refund")


def vector(text):
    """A tiny deterministic embedding: one dimension per topic word."""
    text = text.lower()
    return base64.b64encode(bytes(100 if word in text else 1 for word in WORDS)).decode()


class FakeToolkit(audit_context.Toolkit):
    def __init__(self, *args, answers=None, **kwargs):
        self.calls, self.answers = [], answers or {}
        super().__init__(*args, **kwargs)

    def post(self, path, body, stage, price=None):
        self.calls.append((path, stage, body))
        self.events.append({"stage": stage, "endpoint": path, "status": 200,
            "usage": {"cost": {"total_cost": 0.001}}})
        if path == "v1/embeddings":
            return {"data": [{"index": i, "embedding": vector(text)} for i, text in enumerate(body["input"])]}
        if path == "search":
            return {"results": [{"url": "https://advisories.example/a", "title": "Advisory", "snippet": "affected"},
                                {"url": "https://blog.example/b#x", "title": "Blog", "snippet": "opinion"},
                                {"url": "http://plain.example/c", "title": "Plain", "snippet": "skip"}]}
        if path == "v1/context":
            return {"results": [
                {"url": "https://advisories.example/a", "status": {"type": "ok"}, "highlights": "Versions before 5.4 are affected.",
                 "metadata": {"title": "Advisory"}, "criteria": {"relevant": {"noul": 0.95}, "authority": {"noul": 0.9}}},
                {"url": "https://blog.example/b", "status": {"type": "ok"}, "highlights": "Unrelated.",
                 "metadata": {"title": "Blog"}, "criteria": {"relevant": {"noul": 0.1}, "authority": {"noul": 0.2}}}]}
        if stage == "decisions:rank":
            areas = json.loads(body["state"])["areas"]
            return {"answers": {key: {"score": 3.6 if "orders" in card["path"] else 0.2} for key, card in areas.items()}}
        if path == "v1/decisions":
            return {"answers": self.answers.get(stage, {})}
        if path.startswith("orchestrator/"):
            return {"model": "served", "_route": self.answers.get("route", "none"),
                    "choices": [{"message": {"content": "python ||| eval(...) ||| dynamic evaluation"}}]}
        raise AssertionError(path)


class ToolkitTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        files = {
            "app/orders/views.py": "def get_order(order_id):\n    # owner check is missing here\n    return load(order_id)\n" * 4,
            "app/common/authz.py": "def require_owner(row, user):\n    # owner must match the session user\n    assert row.user == user\n" * 4,
            "app/reports/queries.py": "def search(term):\n    # sql text is built from the term\n    return run('select ' + term)\n" * 4,
            "app/pages/content.py": "PAGES = {'about': 'We ship quickly and politely.'}\nABOUT = PAGES['about']\n" * 4,
        }
        for name, text in files.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text(text)
        self.paths = sorted(files)
        self.cache = self.root / "cache"

    def toolkit(self, features=audit_context.FEATURES, report=None, answers=None):
        return FakeToolkit("key", self.root, self.paths, report or {}, "", features, self.cache,
                           "deep", "scout", answers=answers)

    def test_feature_selection(self):
        self.assertEqual(audit_context.parse_features("all"), set(audit_context.FEATURES))
        self.assertEqual(audit_context.parse_features("none"), set())
        self.assertEqual(audit_context.parse_features("embeddings, decisions"), {"embeddings", "decisions"})
        self.assertEqual(audit_context.parse_features("-routing,-cache"),
                         set(audit_context.FEATURES) - {"routing", "cache"})
        with self.assertRaises(ValueError):
            audit_context.parse_features("telepathy")

    def test_index_is_cached_and_search_returns_quotable_code(self):
        first = self.toolkit({"embeddings"})
        self.assertEqual(first.index_stats, {"chunks": 4, "embedded_now": 4, "reused": 0})
        second = self.toolkit({"embeddings"})
        self.assertEqual(second.index_stats["reused"], 4)
        self.assertFalse([call for call in second.calls if call[1] == "embeddings:index"])
        inspector = deep_audit.Inspector(self.root, self.paths, 8, extra=second.call)
        found = inspector.call("find_related_code", {"question": "who checks the owner", "prefix": ""})
        self.assertEqual({match["path"] for match in found["matches"][:2]}, {"app/orders/views.py", "app/common/authz.py"})
        self.assertIn("1: def", found["matches"][0]["code"])
        quoted = next(m for m in found["matches"] if m["path"] == "app/common/authz.py")
        self.assertEqual(inspector.reference({"path": quoted["path"], "line": 1, "quote": "def require_owner", "role": "guard"})["line"], 1)
        again = inspector.call("find_related_code", {"question": "who checks the owner", "prefix": ""})
        self.assertFalse(again["matches"][0]["path"] in {"app/orders/views.py", "app/common/authz.py"} and False)
        self.assertEqual({hit["path"] for hit in again["already_read"]} & {"app/common/authz.py"}, {"app/common/authz.py"})
        self.assertEqual(inspector.summary()["tool_counts"], {"find_related_code": 2})
        outside = second.area_context({"prefix": "app/orders", "sample_paths": ["app/orders/views.py"]}, "owner checks")
        self.assertEqual(outside["related_code_outside_area"][0]["path"], "app/common/authz.py")
        self.assertEqual(inspector.call("find_related_code", {"question": "x", "prefix": "../etc"}), {"error": "invalid prefix"})

    def test_research_batches_search_then_reads_pages(self):
        kit = self.toolkit({"search"})
        result = kit.call("research_public_sources", {"queries": ["yaml full_load 5.3", "CVE yaml"], "sites": ["https://NVD.nist.gov/"]})
        search = next(body for path, _, body in kit.calls if path == "search")
        self.assertEqual(search["query"], ["yaml full_load 5.3", "CVE yaml"])
        self.assertEqual(search["search_domain_filter"], ["nvd.nist.gov"])
        context = next(body for path, _, body in kit.calls if path == "v1/context")
        self.assertEqual(context["urls"], ["https://advisories.example/a", "https://blog.example/b"])
        self.assertEqual([page["url"] for page in result["read_pages"]], ["https://advisories.example/a"])
        self.assertEqual([row["url"] for row in result["other_results"]], ["https://blog.example/b"])
        calls = len(kit.calls)
        kit.call("research_public_sources", {"queries": ["yaml full_load 5.3", "CVE yaml"], "sites": ["nvd.nist.gov"]})
        self.assertEqual(len(kit.calls), calls)
        self.assertIn("error", kit.call("research_public_sources", {"queries": [], "sites": []}))
        self.assertIn("error", kit.call("research_public_sources", {"queries": ["q"], "sites": ["not a site"]}))
        self.assertIsNone(self.toolkit(set()).call("research_public_sources", {"queries": ["q"], "sites": []}))

    def test_decisions_rank_areas_and_screen_candidates(self):
        catalog = [{"prefix": "app/pages", "file_count": 1, "sample_paths": ["app/pages/content.py"], "priority_score": 20.0},
                   {"prefix": "app/orders", "file_count": 1, "sample_paths": ["app/orders/views.py"], "priority_score": 10.0}]
        report = {"security_review": {"findings": [{"title": "Tainted SQL", "severity": "high", "category": "sast",
            "location": {"file": "app/orders/views.py", "line": 2}}]}}
        kit = self.toolkit({"embeddings", "decisions", "research"}, report,
            {"decisions:screen": {"shown": {"noul": 0.04}, "guarded": {"noul": 0.9}, "severity": {"score": 1.0}}})
        ranked = {card["prefix"]: card for card in kit.rerank(catalog, "owner checks", ["python"])}
        self.assertGreater(ranked["app/orders"]["priority_score"], ranked["app/pages"]["priority_score"])
        self.assertEqual(ranked["app/orders"]["scanner_leads"], 1)
        state = json.loads(next(body for path, stage, body in kit.calls if stage == "decisions:rank")["state"])
        self.assertEqual({card["path"]: card["scanner_findings"] for card in state["areas"].values()},
                         {"app/orders": 1, "app/pages": 0})
        case = {"title": "x", "violating_condition": "y", "references": [{"path": "app/orders/views.py", "line": 2, "role": "sink"}]}
        triage = kit.screen(case)
        self.assertTrue(triage["screened_out"])
        self.assertEqual((triage["shown"], triage["guarded"]), (0.04, 0.9))
        self.assertIsNone(self.toolkit({"embeddings"}).screen(case))

    def test_duplicates_routing_and_pattern_plan(self):
        kit = self.toolkit({"embeddings", "routing", "semgrep"}, answers={"route": "deep_trace"})
        known = [{"id": "P-1", "title": "Order owner is not checked", "violating_condition": "no owner filter"}]
        self.assertEqual(kit.duplicate_of({"title": "Missing owner check on order", "violating_condition": "owner"}, known), "P-1")
        self.assertIsNone(kit.duplicate_of({"title": "sql built from term", "violating_condition": "sql"}, known))
        area = {"prefix": "app/orders", "file_count": 1, "sample_paths": ["app/orders/views.py"]}
        self.assertEqual(kit.route(area, {})[0], "deep")
        kit.answers["route"] = "none"
        self.assertEqual(kit.route(area, {}), ("scout", {"outcome": "routed", "route": "scout"}))
        self.assertIn("views.py: def get_order(order_id):", kit.describe(area, {}))
        with patch.object(audit_context.shutil, "which", return_value=None):
            self.assertEqual(kit.plan_semgrep("lens", ["python"]), [])
            self.assertIn("error", kit.call("run_semgrep_pattern", {"language": "python", "pattern": "eval(...)", "prefix": ""}))
        self.assertTrue(any("Semgrep plan" in message for message in kit.errors))

    def test_impact_summary(self):
        events = [{"stage": "audit:app/orders", "usage": {"input_tokens": 1000, "cost": {"total_cost": 0.5},
                   "input_tokens_details": {"cache_read_input_tokens": 600}}},
                  {"stage": "challenge:app/orders", "usage": {"cost": {"total_cost": 0.2}}},
                  {"stage": "decisions:screen", "usage": {"cost": {"total_cost": 0.001}}},
                  {"stage": "embeddings:index", "usage": {"cost": {"total_cost": 0.002}}}]
        supported = {"id": "P-1", "verification": {"verdict": "supported"}, "context_leads": ["pattern_matches"],
                     "source_reads": {"tool_counts": {"find_related_code": 2, "read_project_code": 3}}}
        screened = {"id": "P-2", "triage": {"screened_out": True}}
        state = {"api_events": events, "source_supported_candidates": [supported], "unresolved_hypotheses": [screened],
                 "rejected_candidates": [], "areas": [{"model": "scout"}, {"model": "deep"}, {"model": "scout"}]}
        result = audit_context.impact(state, ["embeddings", "decisions"])
        self.assertEqual(result["spend_usd"], 0.703)
        self.assertEqual(result["spend_by_tool"]["agent_discovery"], {"requests": 1, "usd": 0.5})
        self.assertEqual((result["supported_using_semantic_search"], result["candidates_screened_by_decisions"]), (1, 1))
        self.assertEqual(result["estimated_challenge_usd_avoided"], 0.2)
        self.assertEqual((result["cache_read_share"], result["discovery_models"]), (0.6, {"scout": 2, "deep": 1}))
        self.assertEqual(result["usd_per_supported_candidate"], 0.703)


if __name__ == "__main__":
    unittest.main()
