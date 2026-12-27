import base64
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib import error, parse, request

import audit_context
import deep_audit
import supply_chain_review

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
        self.assertEqual(first.index_stats, {"chunks": 4, "embedded_now": 4, "reused": 0, "skipped": 0})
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
        # Everything on this page was read on the first call; the repeat surfaces it as already-read, not fresh.
        self.assertEqual(again["matches"], [])
        self.assertIsNone(again["next_offset"])
        self.assertEqual({hit["path"] for hit in again["already_read"]} & {"app/common/authz.py"}, {"app/common/authz.py"})
        self.assertEqual(inspector.summary()["tool_counts"], {"find_related_code": 2})
        outside = second.area_context({"prefix": "app/orders", "sample_paths": ["app/orders/views.py"]}, "owner checks")
        self.assertEqual(outside["related_code_outside_area"][0]["path"], "app/common/authz.py")
        self.assertEqual(inspector.call("find_related_code", {"question": "x", "prefix": "../etc"}), {"error": "invalid prefix"})

    def test_agent_research_is_capped_per_area(self):
        kit = self.toolkit({"search"})
        inspector = deep_audit.Inspector(self.root, self.paths, 8, extra=kit.call, research_limit=1)
        args = {"queries": ["yaml full_load 5.3"], "sites": []}
        self.assertNotIn("error", inspector.call("research_public_sources", args))
        self.assertIn("research call budget", inspector.call("research_public_sources", args)["error"])

    def test_area_source_is_stable_whole_file_code_for_the_prompt_prefix(self):
        kit = self.toolkit({"cache"})
        area = {"all_paths": ["app/orders/views.py", "app/common/authz.py"],
            "sample_paths": ["app/common/authz.py"]}
        inspector = deep_audit.Inspector(self.root, self.paths, 8)
        rows = kit.area_source(area, inspector)
        self.assertEqual([row["path"] for row in rows], ["app/common/authz.py", "app/orders/views.py"])
        self.assertEqual(rows[0]["first_line"], 1)
        self.assertEqual(rows[0]["last_line"], 12)
        self.assertIn("def require_owner", rows[0]["code"])
        self.assertNotIn("truncated", rows[0])
        self.assertIn((1, 12), inspector.read_spans["app/common/authz.py"])
        # The same area gives the same ordered source on the next wave, not a new lens sample.
        self.assertEqual(kit.area_source(area, deep_audit.Inspector(self.root, self.paths, 8)),
            kit.area_source(area, deep_audit.Inspector(self.root, self.paths, 8)))
        limited = kit.area_source(area, deep_audit.Inspector(self.root, self.paths, 8), max_lines=3)
        self.assertEqual(len(limited), 1)
        self.assertEqual((limited[0]["last_line"], limited[0]["total_lines"], limited[0]["truncated"]),
            (3, 12, True))
        self.assertEqual(self.toolkit({"embeddings"}).area_source(area, None), [])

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

    def test_every_scanner_finding_is_triaged_and_leads_are_prioritized(self):
        report = {"security_review": {"findings": [
            {"id": "S-1", "title": "SQLi", "severity": "high", "category": "sast",
             "location": {"file": "app/orders/db.py", "line": 10}, "evidence": [{"tool": "semgrep", "rule": "sqli"}]},
            {"id": "S-2", "title": "weak hash", "severity": "low", "category": "sast",
             "location": {"file": "app/orders/util.py", "line": 3}, "evidence": [{"tool": "semgrep", "rule": "md5"}]},
            {"id": "S-3", "title": "lodash advisory", "severity": "medium", "category": "sca",
             "location": {"file": "lodash", "line": 0},
             "evidence": [{"tool": "npm-audit", "rule": "GHSA-x", "dependency": {"package": "lodash"}}]},
            {"id": "P-1", "title": "source candidate", "category": "perplexity_source_audit",
             "location": {"file": "x", "line": 1}}]}}
        kit = self.toolkit({"decisions"}, report,
            {"decisions:scanner_triage": {"f0": {"score": 4.0}, "f1": {"score": 0.3}, "f2": {"score": 2.5}}})
        triage = kit.triage_scanner_findings()
        # Every imported scanner finding is scored; the source-audit candidate is not a scanner import.
        self.assertEqual((triage["total"], triage["triaged"], triage["complete"]), (3, 3, True))
        self.assertEqual(triage["priority_by_id"], {"S-1": 4.0, "S-2": 0.3, "S-3": 2.5})
        leads = kit.scanner_leads("app/orders")
        self.assertEqual([lead["title"] for lead in leads], ["SQLi", "lodash advisory", "weak hash"])
        self.assertEqual(kit.triage_scanner_findings()["triaged"], 3)  # cached, no second pass
        self.assertEqual(len([c for c in kit.calls if c[1] == "decisions:scanner_triage"]), 1)
        # list_project_leads pages every lead for the area; nothing is dropped at a cap.
        with patch.object(audit_context, "SCANNER_PAGE", 2):
            first = kit.call("list_project_leads", {"kind": "scanner", "prefix": "app/orders", "offset": 0})
            self.assertEqual(([l["title"] for l in first["leads"]], first["total"], first["next_offset"]),
                (["SQLi", "lodash advisory"], 3, 2))
            rest = kit.call("list_project_leads", {"kind": "scanner", "prefix": "app/orders", "offset": 2})
            self.assertEqual(([l["title"] for l in rest["leads"]], rest["next_offset"]), (["weak hash"], None))
        self.assertIn("error", kit.call("list_project_leads", {"kind": "nope", "prefix": "app/orders"}))

    def test_security_advisory_leads_parses_published_ghsa(self):
        kit = self.toolkit({"search"})
        kit.forge = "octo/widget"
        payload = [
            {"ghsa_id": "GHSA-aaaa", "cve_id": "CVE-2024-1", "summary": "SSRF", "severity": "high",
             "description": "server fetches url", "html_url": "https://x/1", "published_at": "2024-01-02T00:00:00Z",
             "vulnerabilities": [{"patched_versions": "1.2.0"}], "references": [{"url": "https://ref/1"}]},
            {"ghsa_id": "GHSA-bbbb", "summary": "RCE", "severity": "critical", "vulnerabilities": []}]

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(payload).encode()

        with patch.dict(audit_context.os.environ, {"GITHUB_TOKEN": "t"}), \
                patch.object(audit_context.request, "urlopen", return_value=Resp()) as opened:
            leads = kit.security_advisory_leads()
            kit.security_advisory_leads()  # cached: no further request
        self.assertEqual(opened.call_count, 1)
        self.assertEqual([lead["lead_id"] for lead in leads], ["GHSA-aaaa", "GHSA-bbbb"])
        self.assertEqual((leads[0]["patched_versions"], leads[0]["cve_id"]), (["1.2.0"], "CVE-2024-1"))
        self.assertTrue(all(lead["review_state"] == "check_fix_complete_and_not_bypassable_in_current_source"
            for lead in leads))

    def test_tracker_bug_leads_mines_reported_issues_and_pages(self):
        kit = self.toolkit({"search"})
        kit.forge = "octo/widget"  # skip the live repository-identity probe
        payload = {"items": [
            {"number": 7, "title": "SSRF in fetch", "state": "open", "html_url": "https://x/7",
             "created_at": "2025-01-02T00:00:00Z", "updated_at": "2025-02-01T00:00:00Z",
             "labels": [{"name": "security"}],
             "text_matches": [{"property": "body", "fragment": "requests.get(user_url)"}]},
            {"number": 3, "title": "panic on bad input", "state": "closed", "html_url": "https://x/3",
             "pull_request": {}, "created_at": "2024-01-01T00:00:00Z", "updated_at": "2024-06-01T00:00:00Z",
             "labels": []}]}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(payload).encode()

        with patch.dict(audit_context.os.environ, {"GITHUB_TOKEN": "t"}), \
                patch.object(audit_context.request, "urlopen", return_value=Resp()) as opened:
            leads = kit.tracker_bug_leads()
            kit.tracker_bug_leads()  # cached: no further requests
        # One request per term group (GitHub's five-operator limit forces grouping); results merge and dedup.
        groups = -(-len(audit_context.BUG_ISSUE_TERMS) // audit_context.ISSUE_TERMS_PER_QUERY)
        self.assertEqual(opened.call_count, groups)
        self.assertEqual([lead["lead_id"] for lead in leads], ["issue-7", "issue-3"])
        self.assertEqual((leads[0]["kind"], leads[1]["kind"]), ("issue", "pull request"))
        self.assertEqual(leads[0]["labels"], ["security"])
        self.assertTrue(all(lead["review_state"] == "confirm_in_source_and_check_patch_completeness"
            for lead in leads))
        # Repo-wide reported-issue leads page through the same tool; nothing is dropped at a cap.
        with patch.object(audit_context, "ISSUE_PAGE", 1):
            first = kit.call("list_project_leads", {"kind": "tracker_issues", "prefix": ""})
        self.assertEqual((first["total"], first["next_offset"], [lead["number"] for lead in first["leads"]]),
            (2, 1, [7]))

    def test_tracker_items_stops_at_the_time_budget(self):
        kit = self.toolkit({"search"})
        kit.forge = "octo/widget"
        kit.deadline = audit_context.time.monotonic() - 1  # already past the budget
        case = {"references": [{"path": "app/orders/views.py", "line": 1}]}
        with patch.object(audit_context.request, "urlopen", side_effect=AssertionError("must not fetch")) as opened:
            items = kit.tracker_items(case)
        self.assertEqual(items, [])
        self.assertEqual(opened.call_count, 0)  # no novelty fetch, no pacing sleep past the budget
        # Unfetched names leave novelty unestablished, which tracker_complete must report.
        self.assertFalse(kit.tracker_complete(case))

    @unittest.skipUnless(os.environ.get("CYBERPLEXITY_LIVE_TESTS"), "live network test; set CYBERPLEXITY_LIVE_TESTS=1")
    def test_grouped_issue_query_is_accepted_by_github_live(self):
        # Opt-in: confirm against real GitHub that a term group stays within the five-operator limit.
        # A flat OR of every term returns HTTP 422 "More than five AND / OR / NOT operators were used".
        group = list(audit_context.BUG_ISSUE_TERMS)[:audit_context.ISSUE_TERMS_PER_QUERY]
        terms = " OR ".join(f'"{term}"' if " " in term else term for term in group)
        url = ("https://api.github.com/search/issues?per_page=1&q="
            + parse.quote(f"repo:octocat/Hello-World ({terms})"))
        try:
            with request.urlopen(request.Request(url, headers={"User-Agent": "cyberplexity-test"}), timeout=30) as resp:
                self.assertEqual(resp.status, 200)  # accepted (even with zero results) means the query is valid
        except error.HTTPError as exc:
            self.fail(f"grouped issue query of {len(group)} terms rejected by GitHub: HTTP {exc.code}")

    def test_bug_issue_terms_fill_whole_query_groups(self):
        # A clean multiple means no forge request is spent on a near-empty trailing group.
        self.assertEqual(len(audit_context.BUG_ISSUE_TERMS) % audit_context.ISSUE_TERMS_PER_QUERY, 0)
        self.assertLessEqual(audit_context.ISSUE_TERMS_PER_QUERY, 6)  # GitHub's five-operator ceiling
        for term in ("ssrf", "prototype pollution", "ssti"):
            self.assertIn(term, audit_context.BUG_ISSUE_TERMS)

    @unittest.skipUnless(os.environ.get("CYBERPLEXITY_LIVE_TESTS"), "live network test; set CYBERPLEXITY_LIVE_TESTS=1")
    def test_security_advisory_leads_live(self):
        # Opt-in: the free GitHub security-advisories API returns a real AI project's published GHSAs.
        kit = self.toolkit({"search"})
        kit.forge = "langchain-ai/langchain"
        leads = kit.security_advisory_leads()
        self.assertTrue(leads)  # the project has published advisories
        self.assertTrue(all(lead.get("ghsa_id") for lead in leads))

    def test_tracker_bug_leads_stops_at_the_time_budget(self):
        kit = self.toolkit({"search"})
        kit.forge = "octo/widget"
        kit.deadline = audit_context.time.monotonic() - 1  # already past the budget
        with patch.object(audit_context.request, "urlopen", side_effect=AssertionError("must not fetch")) as opened:
            leads = kit.tracker_bug_leads()
        self.assertEqual(leads, [])
        self.assertEqual(opened.call_count, 0)  # no request, no 6.5s pacing sleep
        self.assertTrue(any("time budget" in message for message in kit.errors))

    def test_tracker_bug_leads_surfaces_a_422_instead_of_swallowing(self):
        kit = self.toolkit({"search"})
        kit.forge = "octo/widget"
        rejected = error.HTTPError("https://api.github.com", 422, "Validation Failed", {}, None)
        with patch.dict(audit_context.os.environ, {"GITHUB_TOKEN": "t"}), \
                patch.object(audit_context.request, "urlopen", side_effect=rejected):
            leads = kit.tracker_bug_leads()
        self.assertEqual(leads, [])
        self.assertTrue(any("rejected as invalid" in message for message in kit.errors))
        self.assertIsNone(kit.bug_leads)  # a total failure is not cached, so a corrected retry is possible

    def test_tracker_bug_leads_pages_past_the_first_hundred(self):
        kit = self.toolkit({"search"})
        kit.forge = "octo/widget"
        pages = [
            {"items": [{"number": n, "title": f"issue {n}", "state": "open"} for n in range(100)]},
            {"items": [{"number": 100, "title": "issue 100", "state": "closed"}]}]

        def opener(req, timeout):
            page = int(dict(audit_context.parse.parse_qsl(req.full_url.split("?", 1)[1]))["page"])
            return io.BytesIO(json.dumps(pages[page - 1]).encode())

        with patch.dict(audit_context.os.environ, {"GITHUB_TOKEN": "t"}), \
                patch.object(audit_context.request, "urlopen", side_effect=opener) as opened:
            leads = kit.tracker_bug_leads()
        # A full first page triggers a second fetch; a short second page ends it — per term group.
        groups = -(-len(audit_context.BUG_ISSUE_TERMS) // audit_context.ISSUE_TERMS_PER_QUERY)
        self.assertEqual(opened.call_count, 2 * groups)
        self.assertEqual(len(leads), 101)  # merged and deduplicated across groups
        self.assertEqual(leads[-1]["number"], 100)

    def test_decisions_rank_areas_and_screen_candidates(self):

        catalog = [{"prefix": "app/pages", "file_count": 1, "sample_paths": ["app/pages/content.py"], "priority_score": 20.0},
                   {"prefix": "app/orders", "file_count": 1, "sample_paths": ["app/orders/views.py"], "priority_score": 10.0}]
        report = {"security_review": {"findings": [{"id": "S-1", "title": "Tainted SQL", "severity": "high", "category": "sast",
            "location": {"file": "app/orders/views.py", "line": 2}}]}}
        kit = self.toolkit({"embeddings", "decisions", "research"}, report,
            {"decisions:screen": {"shown": {"noul": 0.01}, "guarded": {"noul": 0.9}, "severity": {"score": 1.0}}})
        ranked = {card["prefix"]: card for card in kit.rerank(catalog, "owner checks", ["python"])}
        self.assertGreater(ranked["app/orders"]["priority_score"], ranked["app/pages"]["priority_score"])
        self.assertEqual(ranked["app/orders"]["scanner_leads"], 1)
        state = json.loads(next(body for path, stage, body in kit.calls if stage == "decisions:rank")["state"])
        self.assertEqual({card["path"]: card["scanner_findings"] for card in state["areas"].values()},
                         {"app/orders": 1, "app/pages": 0})
        case = {"title": "x", "violating_condition": "y", "references": [{"path": "app/orders/views.py", "line": 2, "role": "sink"}]}
        triage = kit.screen(case)
        self.assertTrue(triage["screened_out"])
        self.assertEqual((triage["shown"], triage["guarded"], triage["reason"]), (0.01, 0.9, "not_shown_by_quoted_code"))
        # A candidate the quoted code does not show is dropped before anything is searched.
        self.assertFalse([call for call in kit.calls if call[0] in ("search", "v1/context") or call[1] == "decisions:intent"])
        self.assertIsNone(self.toolkit({"embeddings"}).screen(case))

    def test_duplicates_routing_and_pattern_plan(self):
        kit = self.toolkit({"embeddings", "routing", "semgrep"}, answers={"route": "deep_trace"})
        known = [{"id": "P-1", "title": "Order owner is not checked", "violating_condition": "no owner filter"}]
        self.assertEqual(kit.duplicate_of({"title": "Missing owner check on order", "violating_condition": "owner"}, known), "P-1")
        self.assertIsNone(kit.duplicate_of({"title": "sql built from term", "violating_condition": "sql"}, known))
        area = {"prefix": "app/orders", "file_count": 1, "sample_paths": ["app/orders/views.py"]}
        self.assertIn("views.py: def get_order(order_id):", kit.describe(area, {}))
        with patch.object(audit_context.shutil, "which", return_value=None):
            self.assertEqual(kit.plan_semgrep("lens", ["python"]), [])
            self.assertIn("error", kit.call("run_semgrep_pattern", {"language": "python", "pattern": "eval(...)", "prefix": ""}))
        self.assertTrue(any("Semgrep plan" in message for message in kit.errors))
        # The pattern count per lens is configurable and far above the old hard-coded eight; the exact
        # patterns the scout wrote are recorded for the report even when the local run cannot execute them.
        self.assertGreater(audit_context.SEMGREP_PLAN_PATTERNS, 8)
        plan_call = next(b for p, stage, b in kit.calls if stage == "orchestrator:semgrep_plan")
        self.assertIn(f"up to {audit_context.SEMGREP_PLAN_PATTERNS} Semgrep patterns", plan_call["messages"][0]["content"])
        self.assertEqual(kit.pattern_plans["lens"], [{"language": "python", "pattern": "eval(...)",
            "purpose": "dynamic evaluation"}])

    def test_similar_pages_through_ranked_results_by_offset(self):
        kit = self.toolkit({"embeddings"})
        first = kit.similar("who checks the owner", limit=2, offset=0)
        second = kit.similar("who checks the owner", limit=2, offset=2)
        self.assertEqual(len(first), 2)
        # The second page continues the same ranking with no overlap.
        self.assertFalse({h["path"] for h in first} & {h["path"] for h in second} and
            any(f == sdict for f in first for sdict in second))
        full = kit.similar("who checks the owner", limit=4, offset=0)
        self.assertEqual(first + second, full)

    def test_run_semgrep_pattern_paginates_without_a_cap(self):

        kit = self.toolkit({"semgrep"})
        many = [{"path": f"f{i}.py", "line": i, "snippet": "x"} for i in range(95)]
        with patch.object(kit, "semgrep", side_effect=lambda *a, **k: {"matches": list(many)}):
            first = kit.call("run_semgrep_pattern",
                {"language": "python", "pattern": "eval(...)", "prefix": "", "offset": 0})
            self.assertEqual((first["total_matches"], len(first["matches"]), first["next_offset"]),
                (95, audit_context.MATCH_PAGE, audit_context.MATCH_PAGE))
            last = kit.call("run_semgrep_pattern",
                {"language": "python", "pattern": "eval(...)", "prefix": "", "offset": 80})
            self.assertEqual((len(last["matches"]), last["next_offset"]), (15, None))

    def test_seed_covers_every_file_and_names_what_others_recorded(self):

        kit = self.toolkit({"embeddings"})
        inspector = deep_audit.Inspector(self.root, self.paths, 8, extra=kit.call)
        area = {"prefix": "app", "all_paths": self.paths}
        seeded = kit.seed(area, "owner checks", inspector)
        self.assertEqual({row["path"] for row in seeded}, set(self.paths))
        self.assertEqual(set(inspector.read_spans), set(self.paths))
        self.assertEqual(len(kit.seed(area, "owner checks", inspector, max_lines=12)), 1)
        kit.remember({"id": "P-1", "title": "Order owner unchecked", "references": [{"path": "app/orders/views.py", "line": 2}]})
        kit.remember({"id": "P-2", "title": "SQL built from term", "references": [{"path": "app/reports/queries.py", "line": 3}]})
        self.assertEqual(kit.recorded_elsewhere("app/orders"), ["SQL built from term (app/reports/queries.py)"])
        fresh = deep_audit.Inspector(self.root, self.paths, 8, extra=kit.call)
        self.assertEqual(kit.code_for(["where sql is built"], fresh)[0]["path"], "app/reports/queries.py")
        self.assertEqual(kit.code_for(["where sql is built"], inspector), [])  # the seeded pass already holds every file
        self.assertEqual(kit.code_for([], fresh), [])

    def test_dependency_leads_and_locate_fallback(self):
        report = {"inventory": {"manifests": [{"manifest": "requirements.txt", "components": [
            {"name": "alpha", "version": "==1.2.0", "kind": "requirement"},
            {"name": "beta", "version": ">=2", "kind": "requirement"},
            {"name": "gamma", "version": "main", "kind": "requirement"}]}]}}
        (self.root / "app/orders/views.py").write_text("from alpha import parse\n" +
            (self.root / "app/orders/views.py").read_text())
        kit = self.toolkit({"embeddings", "search", "decisions"}, report,
            {"decisions:locate": {"where": {"type": "locate", "spans": []}}})
        with patch.object(supply_chain_review, "query_osv", return_value={"state": "complete", "exact_versions": 1,
                "checked_versions": 1, "advisory_matches": [{"ecosystem": "PyPI", "package": "alpha",
                    "version": "1.2.0", "manifests": ["requirements.txt"], "advisory_ids": ["GHSA-test"]}], "errors": []}), \
                patch.object(supply_chain_review, "advisory_details", return_value={"records": {
                    "GHSA-test": {"id": "GHSA-test", "summary": "Parse weakness", "details": "", "references": []}},
                    "total_ids": 1, "fetched_ids": 1, "omitted_ids": [], "failed_ids": []}):
            leads = kit.dependency_leads()
        self.assertEqual([(lead["package"], lead["version"]) for lead in leads], [("alpha", "1.2.0")])
        self.assertEqual(leads[0]["advisory_ids"], ["GHSA-test"])
        self.assertTrue(leads[0]["possibly_used_at"])
        self.assertEqual(leads[0]["reachability"], "direct_source_import_runtime_path_unchecked")
        self.assertTrue(leads[0]["use_sites_complete"])
        self.assertIn("decisions:dependency_priority", [stage for _, stage, _ in kit.calls])
        kit.dependency_leads()
        used = leads[0]["possibly_used_at"][0]["path"]
        context = kit.area_context({"prefix": str(Path(used).parent), "sample_paths": [used]}, "lens")
        self.assertEqual(context["dependency_advisories"][0]["package"], "alpha")
        inspector = deep_audit.Inspector(self.root, self.paths, 8, extra=kit.call)
        found = inspector.call("locate_in_file", {"path": "app/common/authz.py", "what": "where the owner is compared"})
        self.assertEqual(found["matches"][0]["path"], "app/common/authz.py")
        self.assertIn("1: def require_owner", found["matches"][0]["code"])
        self.assertIn("error", inspector.call("locate_in_file", {"path": "../secret", "what": "anything"}))

    def test_prior_fix_diff_is_sent_to_its_source_area(self):
        history = {"state": "complete", "matching_commits": 1, "fixes": [{
            "commit": "a" * 40, "title": "security: add owner guard",
            "changed_paths": ["app/orders/views.py"], "symbols": ["get_order"],
            "diff_excerpt": "+    require_owner(order, user)", "review_state": "needs_patched_and_similar_path_review"}]}
        with patch.object(supply_chain_review, "historical_fixes", return_value=history):
            kit = self.toolkit(set())
            context = kit.area_context({"prefix": "app/orders", "sample_paths": ["app/orders/views.py"]}, "auth")
        self.assertEqual(context["historical_fixes"][0]["lead_id"], "a" * 40)
        self.assertIn("require_owner", context["historical_fixes"][0]["diff_excerpt"])

    def test_adjacent_windows_and_own_files(self):
        (self.root / "app/orders/long.py").write_text("\n".join(f"owner_check_{n} = load(owner, {n})" for n in range(1, 131)) + "\n")
        (self.root / "app/orders/deep").mkdir()
        (self.root / "app/orders/deep/child.py").write_text("def child_owner():\n    return owner_lookup()\n" * 6)
        self.paths += ["app/orders/long.py", "app/orders/deep/child.py"]
        kit = self.toolkit({"embeddings", "semgrep"})
        starts = sorted(hit["first_line"] for hit in kit.similar("owner", prefix="app/orders/long.py", limit=10))
        self.assertEqual(starts, [1, 46, 91])  # overlapping neighbours are all reachable
        kit.plans["lens"] = [{"path": "app/orders/deep/child.py", "line": 1, "purpose": "p"}, {"path": "app/orders/views.py", "line": 2, "purpose": "p"}]
        parent = {"prefix": "app/orders", "all_paths": ["app/orders/views.py", "app/orders/long.py"], "sample_paths": []}
        self.assertEqual([m["path"] for m in kit.area_context(parent, "lens")["pattern_matches"]], ["app/orders/views.py"])
        inspector = deep_audit.Inspector(self.root, self.paths, 4)
        found = kit.code_for(["By design: owners are trusted", "where owner_check is loaded", "child owner lookup"], inspector, limit=2)
        self.assertEqual(len(found), 2)
        self.assertTrue(all(row["for_gap"] != "By design: owners are trusted" for row in found))

    def test_locate_is_offered_with_embeddings_and_stays_in_the_file(self):
        kit = self.toolkit({"embeddings"})
        self.assertIn("locate_in_file", [tool["name"] for tool in kit.tool_schemas()])
        found = kit.locate("app/common/authz.py", "where the owner is compared")
        self.assertEqual({match["path"] for match in found["matches"]}, {"app/common/authz.py"})
        self.assertNotIn("locate_in_file", [tool["name"] for tool in self.toolkit({"decisions"}).tool_schemas()])
        self.assertFalse([call for call in kit.calls if call[0] == "v1/decisions"])

    def test_public_check_feeds_design_and_novelty_scores(self):
        (self.root / "SECURITY.md").write_text("Reports are public by design.\nAnyone may read /reports without signing in.\n" * 3)
        kit = self.toolkit({"docs", "search", "decisions"}, answers={
            "decisions:screen": {"shown": {"noul": 0.9}, "guarded": {"noul": 0.1}, "severity": {"score": 2.0}},
            "decisions:intent": {"by_design": {"noul": 0.99}},
            "decisions:public": {"by_design": {"noul": 0.4}, "known": {"noul": 0.8}}})
        kit.forge = "acme/widget"
        case = {"title": "Reports readable without login", "violating_condition": "no login check", "attacker": "anyone",
                "references": [{"path": "app/reports/queries.py", "line": 2, "role": "route"}]}
        triage = kit.screen(case)
        self.assertEqual((triage["screened_out"], triage["reason"], triage["publicly_known"]), (True, "documented_by_design", None))
        self.assertEqual(triage["documents"][0]["path"], "SECURITY.md")
        # Before the challenge only the code and the project's own documents are consulted: nothing is searched.
        self.assertFalse([call for call in kit.calls if call[0] in ("search", "v1/context")])
        case["triage"] = triage
        triage = kit.publicity(case)
        self.assertEqual((triage["publicly_known"], triage["by_design_with_public_sources"]), (0.8, 0.4))
        self.assertEqual(triage["public_sources"][0]["url"], "https://advisories.example/a")
        searches = len([call for call in kit.calls if call[0] == "search"])
        kit.publicity(case)
        self.assertEqual(len([call for call in kit.calls if call[0] == "search"]), searches)  # looked up once
        state = json.loads(next(body for path, stage, body in kit.calls if stage == "decisions:intent")["state"])
        self.assertIn("public by design", state["project_documentation"][0]["text"])
        search = next(body for path, _, body in kit.calls if path == "search")
        self.assertTrue(all(query.startswith(("widget ", "acme/widget ")) for query in search["query"]))
        self.assertTrue(kit.reference_was_shown("see SECURITY.md, section 2", {"triage": triage}))
        self.assertTrue(kit.reference_was_shown("https://advisories.example/a", {"triage": triage}))
        self.assertFalse(kit.reference_was_shown("docs/invented.md", {"triage": triage}))
        self.assertFalse(kit.reference_was_shown("  ", {"triage": triage}))
        # A less than certain reading is left to the challenge; a project with no public identity is not searched.
        unsure = self.toolkit({"docs", "search", "decisions"}, answers={
            "decisions:screen": {"shown": {"noul": 0.9}}, "decisions:intent": {"by_design": {"noul": 0.9}}})
        unsure.forge = ""
        other = dict(case, triage=None)
        verdict = unsure.screen(other)
        self.assertEqual((verdict["screened_out"], verdict["by_design"], verdict["public_sources"]), (False, 0.9, []))
        self.assertEqual(unsure.publicity(other)["public_sources"], [])
        self.assertFalse([call for call in unsure.calls if call[0] == "search"])

    def test_failed_public_lookup_is_retried_and_derivations_are_saved(self):
        kit = self.toolkit({"search", "decisions"}, answers={"decisions:public": {"known": {"noul": 0.2}}})
        kit.forge = ""
        kit.identity = lambda: ("widget", "acme/widget")
        case = {"id": "c1", "title": "Reports readable without login", "violating_condition": "no login check",
                "references": [{"path": "app/reports/queries.py", "line": 2, "role": "route"}]}
        with patch.object(kit, "public_check", return_value=None):
            self.assertFalse(kit.publicity(case)["public_checked"])
        with patch.object(kit, "public_check", return_value=[]) as second:
            self.assertTrue(kit.publicity(case)["public_checked"])
            kit.publicity(case)
            self.assertEqual(second.call_count, 1)
        # A derivation is saved under its inputs and read back by a later toolkit; other inputs miss.
        kit.cache_dir = self.root / "cache"
        kit.keep("plan", ["lens", ["python"]], [{"pattern": "eval(...)"}])
        self.assertEqual(kit.recall("plan", ["lens", ["python"]]), [{"pattern": "eval(...)"}])
        self.assertIsNone(kit.recall("plan", ["other lens", ["python"]]))
        self.assertFalse(list(kit.cache_dir.glob("*.tmp")))

    def test_active_specialist_pack_guides_waves_and_names_research_sites(self):
        report = {"section_selection": {"sections": [
            {"id": "ledger-review", "title": "Ledger review", "active": True, "guidance": "Trace every balance change.",
             "research_sites": ["findings.example.com", "docs.example.org"]},
            {"id": "other", "title": "Other", "active": False, "guidance": None, "research_sites": []}]}}
        kit = self.toolkit({"search"}, report=report)
        text = kit.instructions()
        self.assertIn("Specialist guidance, Ledger review", text)
        self.assertIn("Trace every balance change.", text)
        self.assertIn("findings.example.com, docs.example.org", text)
        self.assertNotIn("Other", text.split("Specialist guidance")[1])
        kit.research(["share inflation first deposit"], [], by_agent=True)
        kit.research(["share inflation first deposit"], ["chosen.example.net"], by_agent=True)
        kit.research(["pinned package advisory"], [])
        filters = [body.get("search_domain_filter") for path, _, body in kit.calls if path == "search"]
        self.assertEqual(filters, [["findings.example.com", "docs.example.org"], ["chosen.example.net"], None])
        self.assertEqual(self.toolkit({"search"}).instructions().count("Specialist guidance"), 0)

    def test_counter_evidence_finds_where_switch_meets_control(self):
        (self.root / "app/args.py").write_text("def check(cfg):\n    if cfg.fast_port is not None:\n        if cfg.access_key:\n"
            "            raise ValueError('--fast-port is incompatible with --access-key')\n")
        (self.root / "app/other.py").write_text("FAST_PORT = 1\n" * 30 + "ACCESS_KEY = None\n")
        self.paths += ["app/args.py", "app/other.py"]
        kit = self.toolkit({"routing"})
        inspector = deep_audit.Inspector(self.root, self.paths, 4)
        reply = {"choices": [{"message": {"content": "Line 1: --fast-port, FAST_PORT\nLine 2: access_key"}}]}
        with patch.object(kit, "post", return_value=reply):
            found = kit.counter_evidence({"title": "fast port has no key check"}, inspector)
        self.assertEqual([row["path"] for row in found], ["app/args.py"])
        self.assertIn("incompatible", found[0]["code"])
        self.assertIn("app/args.py", inspector.read_spans)
        with patch.object(kit, "post", return_value={"choices": [{"message": {"content": "no idea"}}]}):
            self.assertEqual(kit.counter_evidence({"title": "x"}, inspector), [])
        self.assertEqual(self.toolkit(set()).counter_evidence({"title": "x"}), [])

    def test_semgrep_matches_outside_the_audited_scope_are_dropped(self):
        (self.root / "secrets").mkdir()
        (self.root / "secrets/s.py").write_text("password = 'x'\n")
        kit = self.toolkit({"semgrep"})
        found = {"results": [{"path": str(self.root / "secrets/s.py"), "check_id": "q0", "start": {"line": 1}, "extra": {"lines": "password"}},
                             {"path": str(self.root / "app/orders/views.py"), "check_id": "tmp.q0", "start": {"line": 2}, "extra": {"lines": "ok"}},
                             {"path": "/etc/hosts", "check_id": "q0", "start": {"line": 1}, "extra": {}}]}
        class Done:
            stdout = json.dumps(found)
            returncode = 0
        with patch("sys.stderr", io.StringIO()) as log, \
                patch.object(audit_context.shutil, "which", return_value="/usr/bin/semgrep"), \
                patch.object(audit_context.subprocess, "run", return_value=Done()) as run:
            result = kit.semgrep([{"language": "python", "pattern": "password = ...", "purpose": "secrets"},
                                  {"language": "cobol", "pattern": "x"}, {"language": "python", "pattern": "x"}])
        self.assertIn("Semgrep wave #", log.getvalue())
        self.assertIn("started · rules=1", log.getvalue())
        self.assertIn("completed · exit=0 · matches=1 · errors=0", log.getvalue())
        self.assertNotIn("password", log.getvalue())
        self.assertNotIn(str(self.root), log.getvalue())
        self.assertEqual([(m["path"], m["purpose"]) for m in result["matches"]], [("app/orders/views.py", "secrets")])
        self.assertEqual(result["rules_run"], 1)
        self.assertIsInstance(run.call_args.args[0], list)
        self.assertIn("error", kit.semgrep([{"language": "python", "pattern": "x = 1"}], prefix="../.."))

    def test_semgrep_failure_log_omits_command_output(self):
        kit = self.toolkit({"semgrep"})
        with patch("sys.stderr", io.StringIO()) as log, \
                patch.object(audit_context.shutil, "which", return_value="/usr/bin/semgrep"), \
                patch.object(audit_context.subprocess, "run", side_effect=OSError("private diagnostic")):
            kit.semgrep([{"language": "python", "pattern": "private"}], stage="agent")
        self.assertIn("Semgrep agent #", log.getvalue())
        self.assertIn("failed (OSError)", log.getvalue())
        self.assertNotIn("private", log.getvalue())

    def test_bookkeeping_edges(self):
        kit = self.toolkit({"embeddings"})
        case = {"id": "P-9", "title": "t", "references": [{"path": "app/orders/views.py", "line": 1}]}
        kit.remember(case)
        kit.remember(case)
        self.assertEqual(len(kit.known), 1)
        kit.forget(case)
        self.assertEqual((kit.known, kit.known_ids), ([], set()))
        inspector = deep_audit.Inspector(self.root, self.paths, 4)
        self.assertIsNone(kit.code({"path": "app/orders/views.py", "first_line": 500, "last_line": 520}, inspector))
        self.assertEqual(dict(inspector.read_spans), {})
        self.assertEqual(audit_context.cost_of({"usage": {"cost": 0.25}}), 0.25)
        self.assertEqual(audit_context.cost_of({"usage": None}), 0.0)
        self.assertEqual(audit_context.cost_of({"usage": {"cost": {"total_cost": True}}}), 0.0)

    def test_tracker_check_searches_the_forge_by_code_names_only(self):
        (self.root / "app/store.py").write_text("import os\n\nclass BlobStoreConnector:\n    def __init__(self):\n        pass\n\n"
            "    def pull_everything(self, name):\n        return os.path.join('/data', name)\n")
        kit = self.toolkit({"search", "decisions"}, answers={"decisions:screen": {"shown": {"noul": 0.9}},
            "decisions:public": {"known": {"noul": 0.97}}})
        case = {"title": "SECRET TITLE", "violating_condition": "secret detail",
                "references": [{"path": "app/store.py", "line": 8, "role": "sink"}]}
        self.assertEqual(kit.code_names(case), ["pull_everything", "BlobStoreConnector"])
        self.assertEqual(kit.code_names({"references": [{"path": "app/store.py", "line": 7}]})[0], "pull_everything")
        asked = []
        class Reply:
            def __enter__(self): return self
            def __exit__(self, *exc): return False
            def read(self, *args):
                return json.dumps({"items": [{"number": 7, "title": "Confine BlobStoreConnector downloads", "state": "open",
                    "html_url": "https://github.com/acme/widget/pull/7", "pull_request": {}, "created_at": "2026-01-02T00:00:00Z",
                    "text_matches": [{"property": "title", "fragment": "Confine"}, {"property": "body", "fragment": "downloads could   escape the directory"}]}]}).encode()
        def fake_open(req, timeout=None):
            asked.append(req.full_url)
            return Reply()
        kit.forge = "acme/widget"
        with patch.object(audit_context.request, "urlopen", side_effect=fake_open), patch.object(audit_context, "FORGE_INTERVAL", 0):
            triage = kit.publicity(case)
            kit.tracker_items(case)
        self.assertEqual(len(asked), 2)  # one search per name, then served from memory
        self.assertTrue(all("repo%3Aacme/widget" in url and "SECRET" not in url and "secret" not in url for url in asked))
        self.assertEqual(triage["tracker_items"][0]["kind"], "pull request")
        self.assertEqual(triage["tracker_items"][0]["matching_text"], ["downloads could escape the directory"])
        self.assertEqual(triage["publicly_known"], 0.97)
        state = json.loads(next(body for path, stage, body in kit.calls if stage == "decisions:public")["state"])
        self.assertEqual(state["project_issue_tracker"][0]["number"], 7)
        kit.forge = ""
        self.assertEqual(kit.tracker_items(case), [])
        def git(top, url):
            def run(command, **kwargs):
                class Done:
                    stdout = (top if "rev-parse" in command else url) + "\n"
                return Done()
            return run
        here, parent = str(self.root.resolve()), str(self.root.resolve().parent)
        for top, url, expected in ((here, "git@github.com:acme/widget.git", "acme/widget"), (here, "https://github.com/acme/widget", "acme/widget"),
                                   (here, "https://git.example.org/acme/widget.git", None),
                                   (parent, "git@github.com:acme/host-repo.git", None)):  # a folder inside another repository
            kit.forge = None
            public = io.BytesIO(json.dumps({"private": False, "full_name": "acme/widget"}).encode())
            with patch.object(audit_context.subprocess, "run", side_effect=git(top, url)), \
                    patch.object(audit_context.request, "urlopen", return_value=public):
                self.assertEqual(kit.forge_repository(), expected)
        kit.forge = None
        private = io.BytesIO(json.dumps({"private": True, "full_name": "acme/widget"}).encode())
        with patch.object(audit_context.subprocess, "run", side_effect=git(here, "https://github.com/acme/widget")), \
                patch.object(audit_context.request, "urlopen", return_value=private):
            self.assertIsNone(kit.forge_repository())

    def test_attack_chains_use_only_recorded_candidates(self):
        kit = self.toolkit({"routing"})
        supported = [{"id": "P-1", "title": "A"}, {"id": "P-2", "title": "B"}, {"id": "P-3", "title": "C"}]
        with patch.object(kit, "post", return_value={"choices": [{"message": {"content":
                "c0 > c2 ||| reads other tenants ||| verify the token\nc0 > c9 ||| invented ||| none\nNONE"}}]}):
            chains = audit_context.attack_chains(kit, supported)
        self.assertEqual([chain["candidate_ids"] for chain in chains], [["P-1", "P-3"]])
        self.assertEqual(audit_context.attack_chains(kit, supported[:1]), [])
        self.assertEqual(audit_context.attack_chains(None, supported), [])

    def test_prior_report_counts_separate_missing_and_incomplete_lookups(self):
        cases = [{"triage": {"public_checked": checked, "publicly_known": score}}
            for checked, score in [(True, 0), (True, 0.8), (False, 0.9), (True, None),
                                   (True, True), (True, 1.3), (True, "0.3")]]
        result = audit_context.impact({"source_supported_candidates": cases + [{}]}, [])
        self.assertEqual(result["supported_and_already_in_tracker_or_public"], 1)
        self.assertEqual(result["supported_and_not_publicly_known"], 1)
        self.assertEqual(result["supported_without_public_estimate"], 6)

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

    def test_impact_counts_the_model_that_answered_each_discovery_request(self):
        # A price-tier switch sends a discovery request to the main model; the summary should
        # show that rather than only the stage's configured model.
        events = [{"stage": "audit:app/orders", "model": "anthropic/claude-haiku-5-5"},
                  {"stage": "audit:app/orders", "model": "openai/gpt-6-luna"},
                  {"stage": "audit:app/other", "model": "openai/gpt-6-luna"}]
        state = {"api_events": events, "source_supported_candidates": [], "unresolved_hypotheses": [],
                 "rejected_candidates": [], "areas": [{"model": "anthropic/claude-haiku-5-5"}]}
        result = audit_context.impact(state, [])
        self.assertEqual(result["discovery_models"],
            {"anthropic/claude-haiku-5-5": 1, "openai/gpt-6-luna": 2})


class NotebookSourceTest(unittest.TestCase):
    def _nb(self):
        return json.dumps({"cells": [
            {"cell_type": "markdown", "source": ["# title\n", "prose, not code"]},
            {"cell_type": "code", "source": ["import torch\n", "torch.load(path)"],
             "outputs": [{"data": {"image/png": "BASE64NOISE" * 50}}]},
            {"cell_type": "code", "source": "", "outputs": []},
            {"cell_type": "code", "source": "run('rm -rf ' + user_input)"}]})

    def test_notebook_code_extracts_only_code_cells(self):
        code = audit_context.notebook_code(self._nb())
        self.assertIn("torch.load(path)", code)
        self.assertIn("run('rm -rf ' + user_input)", code)
        self.assertNotIn("prose, not code", code)      # markdown dropped
        self.assertNotIn("BASE64NOISE", code)          # outputs dropped
        self.assertEqual(code, audit_context.notebook_code(self._nb()))  # deterministic
        self.assertEqual(code.count("# %% code cell"), 2)  # empty code cell skipped

    def test_notebook_code_tolerates_non_notebook_json_and_garbage(self):
        self.assertEqual(audit_context.notebook_code("not json {{"), "not json {{")
        self.assertEqual(audit_context.notebook_code("[1,2,3]"), "[1,2,3]")

    def test_read_source_leaves_plain_files_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("x = 1\n# keep @ me\n", encoding="utf-8")
            self.assertEqual(audit_context.read_source(root, "a.py"), "x = 1\n# keep @ me\n")
            (root / "n.ipynb").write_text(self._nb(), encoding="utf-8")
            self.assertIn("torch.load(path)", audit_context.read_source(root, "n.ipynb"))


if __name__ == "__main__":
    unittest.main()
