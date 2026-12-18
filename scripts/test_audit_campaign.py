#!/usr/bin/env python3
"""Tests for campaign scheduling, snapshot pinning and report merging."""
import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import audit_campaign


class CampaignTests(unittest.TestCase):
    def test_candidate_promotion_replaces_unresolved_and_retains_history(self):
        state = {"source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": []}
        first = {"id": "P-1", "state": "unresolved", "verification": {"reason": "Missing guard"}}
        supported = {"id": "P-1", "state": "source_supported_candidate",
            "verification": {"reason": "Guard inspected"}}
        audit_campaign.record_candidate_review(state, first, "unresolved_hypotheses")
        audit_campaign.record_candidate_review(state, supported, "source_supported_candidates")
        self.assertEqual(state["unresolved_hypotheses"], [])
        self.assertEqual(state["source_supported_candidates"], [supported])
        self.assertEqual([row["disposition"] for row in state["candidate_history"]],
            ["unresolved_hypotheses", "source_supported_candidates"])
        self.assertEqual(state["candidate_history"][0]["case"], first)

    def test_inconclusive_revisit_does_not_erase_prior_supported_review(self):
        state = {"source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": []}
        audit_campaign.record_candidate_review(state, {"id": "P-1", "state": "source_supported_candidate"},
            "source_supported_candidates")
        audit_campaign.record_candidate_review(state, {"id": "P-1", "state": "challenge_failed",
            "verification": {"reason": "Request budget"}}, "unresolved_hypotheses")
        self.assertEqual(state["unresolved_hypotheses"], [])
        self.assertEqual(state["source_supported_candidates"][0]["latest_inconclusive_review"],
            {"state": "challenge_failed", "verification": {"reason": "Request budget"}})
        self.assertEqual(len(state["candidate_history"]), 2)

    def test_grounded_rejection_replaces_prior_supported_review(self):
        state = {"source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": []}
        audit_campaign.record_candidate_review(state, {"id": "P-1"},
            "source_supported_candidates")
        audit_campaign.record_candidate_review(state, {"id": "P-1", "state": "rejected_by_source_challenge"},
            "rejected_candidates")
        self.assertEqual(state["source_supported_candidates"], [])
        self.assertEqual([row["id"] for row in state["rejected_candidates"]], ["P-1"])

    def test_objective_chooses_business_lens_before_generic_rotation(self):
        order = audit_campaign.lens_order("Find positive EV, payout rounding and wallet balance errors")
        self.assertEqual(audit_campaign.LENS_KEYS[order[0]], "business")
        self.assertEqual(sorted(order), list(range(len(audit_campaign.LENSES))))

    def test_explicit_lens_overrides_brief(self):
        order = audit_campaign.lens_order("Payout integrity", "auth")
        self.assertEqual(audit_campaign.LENS_KEYS[order[0]], "auth")

    def test_interrupted_wave_restarts_same_number_once(self):
        state = {"wave": 2, "status": "in_progress", "areas": [{"prefix": "src/pay"}]}
        audit_campaign.recover_interrupted_wave(state)
        audit_campaign.recover_interrupted_wave(state)
        self.assertEqual(state["wave"], 1)
        self.assertEqual(len(state["areas"]), 1)

    def test_unseen_areas_precede_revisits(self):
        areas = [{"prefix": x, "priority_score": 10} for x in ("src/auth", "src/pay", "src/api")]
        history = [{"prefix": "src/auth", "gaps": ["one"]}]
        self.assertEqual([x["prefix"] for x in audit_campaign.schedule(areas, history, 2, 1)],
                         ["src/pay", "src/api"])
        self.assertEqual([x["prefix"] for x in audit_campaign.schedule(areas, history, 2, 2)],
                         ["src/pay", "src/auth"])

    def test_single_area_focus_can_revisit_on_odd_wave(self):
        areas = [{"prefix": "src/auth", "priority_score": 10},
            {"prefix": "src/gateway", "priority_score": 1}]
        history = [{"prefix": "src/gateway", "gaps": ["unread guard"]}]
        chosen = audit_campaign.schedule(areas, history, 1, 7,
            focus_prefix=["src/gateway"])
        self.assertEqual([row["prefix"] for row in chosen], ["src/gateway"])

    def test_single_area_exact_focus_beats_visited_descendant(self):
        areas = [{"prefix": "src/services", "priority_score": 1},
            {"prefix": "src/services/identity", "priority_score": 10}]
        history = [{"prefix": "src/services/identity", "gaps": ["unread guard"]}]
        chosen = audit_campaign.schedule(areas, history, 1, 10,
            focus_prefix=["src/services"])
        self.assertEqual([row["prefix"] for row in chosen], ["src/services"])

    def test_second_wave_revisits_half_of_prioritized_areas(self):
        areas = [{"prefix": f"src/{index}", "priority_score": 20-index} for index in range(24)]
        history = [{"prefix": f"src/{index}", "gaps": ["unread path"]} for index in range(12)]
        selected = audit_campaign.schedule(areas, history, 12, 2)
        self.assertEqual(sum(row["prefix"] in {item["prefix"] for item in history} for row in selected), 6)

    def test_lens_and_objective_rank_relevant_unseen_areas(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 10-index}
            for index, name in enumerate(("util", "auth", "rewards", "payout"))]
        chosen = audit_campaign.schedule(areas, [], 2, 1,
            "Audit payout payouts and rewards", audit_campaign.LENS_KEYS.index("business"))
        self.assertEqual([row["prefix"] for row in chosen], ["src/rewards", "src/payout"])

    def test_focus_prefix_prioritizes_area_on_resumed_wave(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 100-index}
            for index, name in enumerate(("auth", "wallet", "gateway"))]
        history = [{"prefix": "src/auth", "gaps": ["unread branch"]}]
        chosen = audit_campaign.schedule(areas, history, 1, 2,
            "Review authorization", audit_campaign.LENS_KEYS.index("auth"), ["src/gateway"])
        self.assertEqual([row["prefix"] for row in chosen], ["src/gateway"])

    def test_focus_prefix_revisits_recorded_gaps_before_unrelated_areas(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 100-index}
            for index, name in enumerate(("gateway", "auth", "roles", "util"))]
        history = [{"prefix": "src/gateway", "gaps": ["unread guard"]}]
        selected = audit_campaign.schedule(areas, history, 2, 2,
            "Review authorization", audit_campaign.LENS_KEYS.index("auth"), ["src/gateway"])
        self.assertEqual(selected[0]["prefix"], "src/gateway")

    def test_multiple_focus_prefixes_exclude_unrelated_areas(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 10-index}
            for index, name in enumerate(("unrelated", "wallet", "auth"))]
        history = [{"prefix": "src/wallet", "gaps": ["unread movement"]}]
        selected = audit_campaign.schedule(areas, history, 3, 7,
            focus_prefix=["src/wallet", "src/auth"])
        self.assertEqual({row["prefix"] for row in selected}, {"src/wallet", "src/auth"})

    def test_second_wave_uses_relevant_revisits_before_unrelated_areas(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 10-index}
            for index, name in enumerate(("payout", "wallet", "rewards", "util", "auth"))]
        history = [{"prefix": "src/payout", "gaps": ["path"]},
            {"prefix": "src/wallet", "gaps": ["path"]}]
        selected = audit_campaign.schedule(areas, history, 3, 2,
            "Review payout payout and rewards", audit_campaign.LENS_KEYS.index("business"))
        self.assertEqual([row["prefix"] for row in selected],
            ["src/rewards", "src/payout", "src/wallet"])

    def test_render_report_keeps_source_candidates_distinct_from_runtime(self):
        base = {"schema_version": 8, "security_review": {"findings": [], "coverage": {"runtime": {"state": "not_performed"}},
                "risk_summary": {}, "executive_summary": "Baseline."}}
        state = {"status": "wave_complete_continue_available", "wave": 1, "source_digest": "abc",
            "source_files": 2, "area_catalog": [{"prefix": "src"}], "areas": [{"prefix": "src",
                "state": "sampled_with_gaps", "tool_summary": {"read_paths": ["src/a.go"]}}],
            "source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": [], "validation": {"state": "not_run"},
            "api_events": [], "errors": []}
        out = audit_campaign.render_report(base, state)["security_review"]
        self.assertEqual(out["coverage"]["perplexity_source_audit"]["source_paths_read"], 1)
        self.assertEqual(out["coverage"]["perplexity_source_audit"]["areas_reaching_read_target"], 0)
        self.assertEqual(out["coverage"]["runtime"], {"state": "not_performed"})

    def test_failed_area_does_not_count_as_sampled_coverage(self):
        base = {"schema_version": 8, "security_review": {"findings": [], "risk_summary": {},
            "executive_summary": "Baseline."}}
        state = {"status": "paused_request_budget", "wave": 1, "source_digest": "abc",
            "source_files": 1, "area_catalog": [{"prefix": "src"}],
            "areas": [{"prefix": "src", "state": "failed", "gaps": ["Sandbox unavailable"]}],
            "source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": [], "validation": {"state": "not_run"},
            "api_events": [], "errors": []}
        coverage = audit_campaign.render_report(base, state)["security_review"]["perplexity_audit"]["coverage"]
        self.assertEqual(coverage["areas_attempted"], 1)
        self.assertEqual(coverage["areas_touched"], 0)
        self.assertEqual(coverage["untouched_areas"], ["src"])

    def test_snapshot_digest_changes_with_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "one.go").write_text("package one\n")
            first = audit_campaign.source_digest(root, ["one.go"])
            (root / "one.go").write_text("package two\n")
            self.assertNotEqual(first, audit_campaign.source_digest(root, ["one.go"]))

    def test_final_review_overturns_disproved_and_by_design_candidates(self):
        cases = [{"id": f"P-{n}", "area": "pkg", "state": "source_supported_candidate"} for n in range(1, 6)]
        cases[4]["final_review"] = {"verdict": "supported"}
        state = {"source_supported_candidates": list(cases), "unresolved_hypotheses": [], "rejected_candidates": [],
            "api_events": []}
        refs = [{"path": "a.py", "line": 1, "quote": "x", "role": "r"}]
        verdicts = {"P-1": ({"verdict": "supported", "design_intent": "not_documented"}, refs),
            "P-2": ({"verdict": "rejected", "reason": "startup refuses it"}, refs),
            "P-3": ({"verdict": "supported", "design_intent": "documented_as_intended"}, refs),
            "P-4": ({"verdict": "rejected", "reason": "no quote to show it"}, [])}
        seen = []
        def fake(case, agent, toolkit, root, paths):
            seen.append(case["id"])
            verdict, grounded = verdicts[case["id"]]
            return verdict, grounded, {"tool_calls": 1}
        args = SimpleNamespace(model="m", parallel_areas=2)
        with patch.object(audit_campaign.deep_audit, "final_review", side_effect=fake):
            audit_campaign.final_review(args, state, object(), Path("."), [], float("inf"))
        self.assertEqual(sorted(seen), ["P-1", "P-2", "P-3", "P-4"])
        self.assertEqual([case["id"] for case in state["source_supported_candidates"]], ["P-1", "P-4", "P-5"])
        self.assertEqual({case["id"]: case["state"] for case in state["rejected_candidates"]},
            {"P-2": "rejected_on_final_review", "P-3": "rejected_on_final_review"})
        self.assertEqual(cases[3]["final_review"]["verdict"], "rejected")
        with patch.object(audit_campaign.deep_audit, "final_review", side_effect=AssertionError("reviewed twice")):
            audit_campaign.final_review(args, state, object(), Path("."), [], float("inf"))


if __name__ == "__main__":
    unittest.main()
