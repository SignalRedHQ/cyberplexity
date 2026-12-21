import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import audit_campaign
import audit_context
import deep_audit
import spend


class SpendTests(unittest.TestCase):
    def test_known_cost_includes_estimates_once_and_skips_local_events(self):
        base = {"billing": {"known_usd": 2, "reported_usd": 1.5, "estimated_usd": 0.5}}
        state = {"api_events": [{"usage": {"cost": {"total_cost": 0.5, "basis": "list_rate"}}},
                               {"usage": {"cost": 1}}, {"endpoint": "local"}, {}]}
        totals = spend.billing_summary(base, state)
        self.assertEqual(totals["reported_usd"], 2.5)
        self.assertEqual(totals["estimated_usd"], 1)
        self.assertEqual(totals["known_usd"], 3.5)
        self.assertEqual(totals["unpriced_requests"], 1)
        self.assertTrue(spend.SpendLimit(3.5, base, state).reached)

    def test_recording_costs_is_shared_and_exact_at_the_limit(self):
        budget = spend.SpendLimit(20, {"billing": {"known_usd": 10}}, {"api_events": []})
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(budget.record, [{"usage": {"cost": 0.1}}] * 100))
        self.assertTrue(budget.reached)
        state = {}
        budget.snapshot(state)
        self.assertEqual(state["known_usd"], 20)
        self.assertEqual(state["status"], "paused_spend_budget")

    def test_price_variants_and_previous_validation(self):
        state = {"api_events": [{"usage": {"cost": {"total_cost": 1}}},
                                {"usage": {"total_cost": 2}}, {"cost_usd": 3},
                                {"endpoint": "local", "cost_usd": 1}, {}, {"cost_usd": -7}],
                 "validation_runs": [{"engine": "perplexity_sandbox", "api_events": [{"cost_usd": 4}]}]}
        base = {"billing": {"reported_usd": 1, "estimated_usd": 2, "known_usd": 3}}
        self.assertTrue(spend.SpendLimit(13, base, state).reached)
        self.assertFalse(spend.SpendLimit(13.01, base, state).reached)
        state["known_usd"] = 14
        self.assertTrue(spend.SpendLimit(14, base, state).reached)
        for limit in (float("nan"), float("inf"), -1, True):
            with self.assertRaises(ValueError):
                spend.SpendLimit(limit, base, state)

    def test_tool_and_agent_share_the_same_cutoff(self):
        budget = spend.SpendLimit(0.15, {}, {"api_events": []})
        agent = deep_audit.Agent("test", "test", float("inf"), spend_limit=budget)
        toolkit = audit_context.Toolkit("test", Path("."), [], {}, features=set(), spend_limit=budget)
        def receipt(cost):
            response = io.BytesIO(json.dumps({"usage": {"cost": cost}}).encode())
            response.status, response.headers = 200, {}
            return response
        with patch("urllib.request.urlopen", side_effect=[receipt(0.05), receipt({"total_cost": 0.1})]) as send:
            toolkit.post("example", {}, "example", price=lambda _: 1.0)
            self.assertFalse(budget.reached)
            agent.post({}, "example")
            with self.assertRaises(deep_audit.BudgetStop):
                agent.post({}, "blocked")
            with self.assertRaises(audit_context.OutOfTime):
                toolkit.post("example", {}, "blocked")
            self.assertEqual(send.call_count, 2)

    def test_spent_baseline_pauses_before_any_requests_even_on_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.py").write_text("x = 1\n")
            args = SimpleNamespace(project=root, report=root / "base.json", state=root / "state.json",
                                   output=root / "report.json", audit_brief=None, env_file=None,
                                   focus_prefix=[], max_usd=20)
            args.report.write_text(json.dumps({"schema_version": 8, "billing": {"known_usd": 20},
                "security_review": {"findings": [], "coverage": {}, "risk_summary": {}}}))
            with patch.object(audit_context, "Toolkit") as toolkit, patch("urllib.request.urlopen") as send:
                for _ in range(2):
                    audit_campaign.run(args)
                    saved = json.loads(args.output.read_text())
                    self.assertEqual(saved["decision"], "incomplete")
                    self.assertEqual(saved["billing"]["known_usd"], 20)
                    self.assertTrue(saved["billing"]["spend_limit_reached"])
                    self.assertEqual(saved["security_review"]["perplexity_audit"]["state"], "paused_spend_budget")
                toolkit.assert_not_called()
                send.assert_not_called()
