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
    def test_lens_mode_can_cover_all_lenses_in_one_review(self):
        with patch.dict(audit_campaign.os.environ, {"CYBERPLEXITY_LENS_MODE": "all"}):
            lens = audit_campaign.review_lens(audit_campaign.LENSES[0])
        for item in audit_campaign.LENSES:
            self.assertIn(item, lens)
        with patch.dict(audit_campaign.os.environ, {"CYBERPLEXITY_LENS_MODE": ""}):
            self.assertEqual(audit_campaign.review_lens(audit_campaign.LENSES[0]), audit_campaign.LENSES[0])

    def test_single_verdict_is_open_to_rejudgement_for_one_wave_only(self):
        case = {"id": "P-9", "state": "rejected_by_source_challenge"}
        state = {"wave": 3, "unresolved_hypotheses": [], "rejected_candidates": [case], "candidate_history": []}
        forgotten = []
        kit = SimpleNamespace(forget=forgotten.append)
        self.assertFalse(audit_campaign.stands(case, state))
        audit_campaign.offer_rejudgement(state, kit)
        audit_campaign.offer_rejudgement(state, kit)
        self.assertEqual(forgotten, [case])  # offered once, however often areas merge
        state["wave"] = 4
        self.assertFalse(audit_campaign.stands(case, state))  # the following wave may challenge it again
        state["wave"] = 5
        self.assertTrue(audit_campaign.stands(case, state))  # after that it stands, under any rewording
        self.assertTrue(audit_campaign.stands({"id": "P-1", "state": "rejected_on_final_review"}, state))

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
        order = audit_campaign.lens_order("Review billing and precision")
        self.assertEqual(audit_campaign.LENS_KEYS[order[0]], "business")
        self.assertEqual(sorted(order), list(range(len(audit_campaign.LENSES))))

    def test_explicit_lens_overrides_brief(self):
        order = audit_campaign.lens_order("Billing policies", "auth")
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
            for index, name in enumerate(("util", "auth", "quotas", "billing"))]
        chosen = audit_campaign.schedule(areas, [], 2, 1,
            "Audit billing and quotas", audit_campaign.LENS_KEYS.index("business"))
        self.assertEqual([row["prefix"] for row in chosen], ["src/quotas", "src/billing"])

    def test_focus_prefix_prioritizes_area_on_resumed_wave(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 100-index}
            for index, name in enumerate(("auth", "payment", "gateway"))]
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
            for index, name in enumerate(("unrelated", "payment", "auth"))]
        history = [{"prefix": "src/payment", "gaps": ["missing evidence"]}]
        selected = audit_campaign.schedule(areas, history, 3, 7,
            focus_prefix=["src/payment", "src/auth"])
        self.assertEqual({row["prefix"] for row in selected}, {"src/payment", "src/auth"})

    def test_second_wave_uses_relevant_revisits_before_unrelated_areas(self):
        areas = [{"prefix": f"src/{name}", "priority_score": 10-index}
            for index, name in enumerate(("billing", "payment", "quotas", "util", "auth"))]
        history = [{"prefix": "src/billing", "gaps": ["path"]},
            {"prefix": "src/payment", "gaps": ["path"]}]
        selected = audit_campaign.schedule(areas, history, 3, 2,
            "Review billing and quotas", audit_campaign.LENS_KEYS.index("business"))
        self.assertEqual([row["prefix"] for row in selected],
            ["src/quotas", "src/billing", "src/payment"])

    def test_render_report_keeps_source_candidates_distinct_from_runtime(self):
        base = {"schema_version": 8, "security_review": {"findings": [], "coverage": {"runtime": {"state": "not_performed"}},
                "risk_summary": {}, "executive_summary": "Baseline."}}
        state = {"status": "wave_complete_continue_available", "wave": 1, "source_digest": "abc",
            "source_files": 2, "area_catalog": [{"prefix": "src"}], "areas": [{"prefix": "src",
                "state": "sampled_with_gaps", "tool_summary": {"read_paths": ["src/a.go"]},
                "lead_reviews": [{"lead_id": "Go:alpha@1.0", "state": "source_reviewed"}]}],
            "source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": [], "validation": {"state": "not_run"},
            "supply_chain_review": {"dependency_review": {"state": "complete", "manifest_count": 1,
                "exact_versions": 3, "checked_versions": 3, "unresolved_count": 1,
                "advisory_matches": [{"lead_id": "Go:alpha@1.0", "package": "alpha",
                    "advisory_ids": ["GHSA-test"], "use_sites_complete": True,
                    "possibly_used_at": [{"path": "src/a.go"}, {"path": "src/b.go"}]}]},
                "historical_fix_review": {"state": "partial", "matching_commits": 2,
                    "truncated": False, "fixes": [{"commit": "abc", "changed_paths": ["src/a.go"]}]}},
            "api_events": [], "errors": []}
        out = audit_campaign.render_report(base, state)["security_review"]
        self.assertEqual(out["coverage"]["perplexity_source_audit"]["source_paths_read"], 1)
        self.assertEqual(out["coverage"]["perplexity_source_audit"]["areas_reaching_read_target"], 0)
        self.assertEqual(out["coverage"]["runtime"], {"state": "not_performed"})
        self.assertEqual(out["coverage"]["dependency_review"]["checked_versions"], 3)
        self.assertEqual(out["coverage"]["dependency_review"]["advisory_leads_with_source_check"], 1)
        self.assertEqual(out["coverage"]["dependency_review"]["advisory_leads_with_all_recorded_use_sites_read"], 0)
        self.assertEqual(out["coverage"]["historical_fix_review"]["state"], "partial")

    def test_completeness_ledger_rolls_up_only_dimensions_that_ran(self):
        done = {"coverage": {
            "perplexity_source_audit": {"areas_discovered": 3, "untouched_areas": []},
            "scanner_findings": {"complete": True},
            "dependency_review": {"state": "complete", "unparsed_lockfiles": 0,
                "advisory_details_omitted": 0, "advisory_details_failed": 0}}}
        ledger = audit_campaign.completeness_ledger(done)
        self.assertEqual(ledger["overall"], "complete")
        self.assertEqual(ledger["dimensions"],
            {"source_audit": "complete", "scanner_findings": "complete", "dependency_review": "complete"})
        # A left-behind area, an unparsed lockfile, or any open next action marks the review incomplete.
        partial = {"next_actions": ["do a thing"], "coverage": {
            "perplexity_source_audit": {"areas_discovered": 3, "untouched_areas": ["app/x"]},
            "dependency_review": {"state": "complete", "unparsed_lockfiles": 1,
                "advisory_details_omitted": 0, "advisory_details_failed": 0}}}
        ledger = audit_campaign.completeness_ledger(partial)
        self.assertEqual(ledger["overall"], "incomplete")
        self.assertEqual(ledger["dimensions"]["source_audit"], "partial")
        self.assertEqual(ledger["dimensions"]["dependency_review"], "partial")
        self.assertEqual(ledger["open_actions"], 1)
        # No scanner/historical/equivalence dimension appears when those reviews did not run.
        self.assertNotIn("scanner_findings", ledger["dimensions"])

    def test_low_value_revisits_spares_unseen_areas(self):
        ranked = [{"prefix": "a", "decision_score": 0.3}, {"prefix": "b", "decision_score": 0.3},
                  {"prefix": "c", "decision_score": 2.0}, {"prefix": "d", "decision_score": 0.3}]
        visited = {"a", "d"}            # a and d have had a pass; b and c are unseen
        wanted = lambda prefix: prefix == "d"  # d was explicitly focused
        dropped = audit_campaign.low_value_revisits(ranked, visited, wanted)
        # a: low score, visited, not focused -> dropped from revisits.
        # b: low score but unseen -> kept (a first pass is not under-sampling we skip).
        # c: high score -> kept. d: focused -> kept despite low score.
        self.assertEqual(set(dropped), {"a"})

    def test_first_area_passes_progress_even_when_files_were_already_read(self):
        catalog = [{"prefix": name, "priority_score": 1, "decision_score": 0.3}
            for name in ("src/one", "src/two", "src/three")]
        state = {"areas": [], "source_supported_candidates": [], "stagnant_waves": 2}
        for wave in range(1, 4):
            visited = {row["prefix"] for row in state["areas"]}
            skipped = audit_campaign.low_value_revisits(catalog, visited, lambda _: False)
            chosen = audit_campaign.schedule([a for a in catalog if a["prefix"] not in skipped],
                state["areas"], 1, wave)
            before = len(state["areas"])
            state["areas"].append({"prefix": chosen[0]["prefix"], "state": "sampled_with_gaps",
                "tool_summary": {"read_paths": ["src/shared.py"]}})
            audit_campaign.record_wave_progress(state, before, 0, catalog)
            self.assertEqual(state["stagnant_waves"], 0)
            self.assertEqual(state["last_wave_progress"]["new_area_passes"], 1)
        self.assertEqual(len({row["prefix"] for row in state["areas"]}), 3)
        self.assertEqual(state["last_wave_progress"]["new_source_files"], 0)
        for expected in (1, 2):
            before = len(state["areas"])
            state["areas"].append(copy.deepcopy(state["areas"][0]))
            audit_campaign.record_wave_progress(state, before, 0, catalog)
            self.assertEqual(state["stagnant_waves"], expected)

    def test_failures_do_not_starve_unattempted_areas_or_count_as_coverage(self):
        catalog = [{"prefix": name, "priority_score": 100-index, "decision_score": 2}
            for index, name in enumerate(("src/one", "src/two", "src/three"))]
        state = {"areas": [], "source_supported_candidates": []}
        for wave in range(1, 4):
            before = len(state["areas"])
            chosen = audit_campaign.schedule(catalog, state["areas"], 1, wave)
            self.assertEqual(chosen[0]["prefix"], catalog[wave-1]["prefix"])
            state["areas"].append({"prefix": chosen[0]["prefix"], "state": "failed"})
            audit_campaign.record_wave_progress(state, before, 0, catalog)
            self.assertEqual(state["last_wave_progress"]["new_area_passes"], 0)
            self.assertEqual(state["stagnant_waves"], int(wave == 3))
        before = len(state["areas"])
        state["areas"].append({"prefix": "src/one", "state": "failed"})
        audit_campaign.record_wave_progress(state, before, 0, catalog)
        self.assertEqual(state["stagnant_waves"], 2)

    def test_no_progress_uses_eligible_scope_and_candidate_decrease_is_not_progress(self):
        row = {"prefix": "src/one", "state": "sampled_with_gaps"}
        state = {"areas": [row], "source_supported_candidates": [], "stagnant_waves": 0}
        catalog = [{"prefix": "src/one"}, {"prefix": "src/two"}]
        audit_campaign.record_wave_progress(state, 1, 1, catalog)
        self.assertEqual(state["stagnant_waves"], 0)  # An eligible area remains unattempted.
        audit_campaign.record_wave_progress(state, 1, 1, catalog[:1])
        self.assertEqual(state["stagnant_waves"], 1)  # Only the focused area is eligible.
        self.assertEqual(state["last_wave_progress"]["new_source_candidates"], 0)

    def test_deeper_reads_progress_but_overlapping_and_repeated_reads_do_not(self):
        def row(prefix, spans):
            return {"prefix": prefix, "state": "sampled_with_gaps",
                "tool_summary": {"read_paths": ["shared.py"], "read_spans": {"shared.py": spans}}}
        state = {"areas": [row("src/one", [[1, 10]]), row("src/two", [[8, 20]])],
            "source_supported_candidates": [], "stagnant_waves": 1}
        eligible = [{"prefix": "src/one"}, {"prefix": "src/two"}]
        state["areas"].append(row("src/one", [[15, 30], [25, 35], [1, 10]]))
        audit_campaign.record_wave_progress(state, 2, 0, eligible)
        self.assertEqual(state["last_wave_progress"]["new_source_files"], 0)
        self.assertEqual(state["last_wave_progress"]["new_area_passes"], 0)
        self.assertEqual(state["last_wave_progress"]["new_source_lines"], 15)
        self.assertEqual(state["stagnant_waves"], 0)
        state["areas"].append(row("src/two", [[1, 35]]))
        audit_campaign.record_wave_progress(state, 3, 0, eligible)
        self.assertEqual(state["last_wave_progress"]["new_source_lines"], 0)
        self.assertEqual(state["stagnant_waves"], 1)

    def test_recorded_lines_sort_tuples_and_json_lists_together(self):
        # A resumed campaign reads its spans back from JSON as lists, while the passes of
        # the current run are appended as tuples; both must sort together.
        rows = [{"tool_summary": {"read_spans": {"a.py": [[1, 10], (5, 20)], "b.py": [((3, 4)), [7, 8]]}}}]
        self.assertEqual(audit_campaign.recorded_line_count(rows), 20 + 2 + 2)

    def test_recorded_lines_handle_large_disjoint_ranges_and_legacy_summaries(self):
        rows = [{"tool_summary": {"read_paths": ["old.py"], "unique_lines_read": 500}},
            {"tool_summary": {"read_spans": {"a.py": [[1, 10**9], [2, 3]],
                "b.py": [[7, 9], [1, 2], [0, 9], [8, 3], [True, 2], ["1", 4], [3]]}}}]
        self.assertEqual(audit_campaign.recorded_line_count(rows), 10**9 + 5)

    def test_candidate_novelty_coverage_flags_unchecked(self):
        state = {"scanner_triage": {}, "areas": [], "source_supported_candidates": [
            {"id": "C1", "triage": {"public_checked": True}},
            {"id": "C2", "triage": {"public_checked": False}},
            {"id": "C3"}]}  # no triage: never novelty-checked
        review = {"coverage": {}}
        audit_campaign.add_supply_coverage(review, state)
        self.assertEqual(review["coverage"]["candidate_novelty"], {"supported": 3, "novelty_checked": 1})
        self.assertTrue(any("novelty-checked" in action for action in review["next_actions"]))
        self.assertEqual(audit_campaign.completeness_ledger(review)["dimensions"]["candidate_novelty"], "partial")

    def test_campaign_loop_covers_areas_then_stops_and_respects_budgets(self):
        scenarios = [({}, "paused_no_progress", 7),
            ({"max_waves": 1}, "wave_complete_continue_available", 1),
            ({"max_requests": 4}, "paused_request_budget", 1),
            ({"focus_prefix": ["absent"], "max_requests": 12}, "paused_no_eligible_areas", 0)]
        for overrides, status, passes in scenarios:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "sample.py").write_text("value = 1\n")
                baseline = root / "baseline.json"
                baseline.write_text(json.dumps({"schema_version": 8, "inventory": {"manifests": []},
                    "security_review": {"findings": [], "coverage": {}, "risk_summary": {}}}))
                catalog = [{"prefix": f"src/{n}", "priority_score": 3-n,
                    "file_count": 1, "all_paths": ["sample.py"], "sample_paths": ["sample.py"]}
                    for n in range(3)]
                args = SimpleNamespace(project=root, report=baseline, state=root / "state.json",
                    output=root / "report.json", audit_brief=None, env_file=None, model="test",
                    focus_prefix=[], max_minutes=0, max_requests=0, perplexity_tools="none",
                    max_waves=10, areas_per_wave=1, max_stagnant_waves=2, area_minutes=1,
                    max_tool_calls=4, min_files_per_area=1, passes_per_area=1,
                    validation="none", skip_final_review=True)
                for key, value in overrides.items():
                    setattr(args, key, value)
                reviewed = []
                def answer(options):
                    prefix = options.focus_prefix[0]
                    reviewed.append(prefix)
                    return {"areas": [{"prefix": prefix, "state": "sampled_with_gaps",
                        "gaps": ["Further review needed"], "tool_summary": {"read_paths": ["sample.py"]}}],
                        "source_supported_candidates": [], "unresolved_hypotheses": [],
                        "rejected_candidates": [], "errors": [],
                        "api_events": [{"endpoint": "agent"} for _ in range(4)]}
                with patch.object(audit_campaign.deep_audit, "choose_areas", return_value=(catalog, 3)), \
                        patch.object(audit_campaign.deep_audit, "audit", side_effect=answer), \
                        patch.object(audit_campaign.supply_chain_review, "query_osv", return_value={
                            "state": "complete", "advisory_matches": [], "errors": []}), \
                        patch.object(audit_campaign.supply_chain_review, "historical_fixes", return_value={}):
                    state = audit_campaign.run(args)
                self.assertEqual(state["status"], status)
                self.assertEqual(len(reviewed), passes)
                self.assertEqual(json.loads(args.state.read_text())["status"], status)
                self.assertTrue(args.output.is_file())
                if not overrides:
                    self.assertEqual(set(reviewed), {a["prefix"] for a in catalog})
                    self.assertEqual(state["stagnant_waves"], 2)
                if not passes:
                    self.assertEqual(state["wave"], 0)

    def test_tracker_issue_leads_are_covered_and_in_the_ledger(self):
        state = {"scanner_triage": {}, "areas": [
            {"prefix": "app", "lead_reviews": [
                {"lead_id": "issue-7", "state": "source_reviewed"},
                {"lead_id": "issue-3", "state": "unknown"}]}],
            "tracker_issue_leads": [{"lead_id": "issue-7"}, {"lead_id": "issue-3"}, {"lead_id": "issue-9"}]}
        review = {"coverage": {}}
        audit_campaign.add_supply_coverage(review, state)
        cover = review["coverage"]["tracker_issue_leads"]
        self.assertEqual((cover["surfaced"], cover["reviewed"]), (3, 1))  # issue-7 reviewed; 3 and 9 not
        self.assertTrue(any("2 reported tracker issue" in action for action in review["next_actions"]))
        review["coverage"]["perplexity_source_audit"] = {"areas_discovered": 1, "untouched_areas": []}
        self.assertEqual(audit_campaign.completeness_ledger(review)["dimensions"]["tracker_issue_leads"], "partial")

    def test_scanner_equivalence_and_historical_check_coverage(self):
        state = {
            "scanner_triage": {"total": 5, "triaged": 4, "complete": False,
                "priority_by_id": {"S-1": 4.0, "S-2": 1.0}},
            "areas": [{
                "equivalence_reviews": [{"pattern": "IDOR", "applies": "equivalent_found"},
                                        {"pattern": "SSRF", "applies": "not_applicable"}],
                "lead_reviews": [
                    {"lead_id": "c0ffee", "state": "source_reviewed",
                     "checks_completed": ["patched_path_bypass", "similar_paths"]},
                    {"lead_id": "dead", "state": "source_reviewed",
                     "checks_completed": ["patched_path_bypass"]}]}],
            "supply_chain_review": {"historical_fix_review": {"state": "complete",
                "fixes": [{"commit": "c0ffee"}, {"commit": "dead"}]}}}
        report = {"coverage": {}, "findings": [{"id": "S-1"}, {"id": "S-2"}, {"id": "S-9"}]}
        audit_campaign.add_supply_coverage(report, state)
        cov = report["coverage"]
        # Every scanner finding processed, and each finding carries its decider priority.
        self.assertEqual(cov["scanner_findings"],
            {"total": 5, "triaged": 4, "complete": False,
             "by_disposition": {"high_priority": 1, "low": 1}, "high_priority": 1})
        self.assertEqual(report["findings"][0]["scanner_triage_priority"], 4.0)
        self.assertEqual(report["findings"][0]["scanner_triage_disposition"], "high_priority")
        # Cross-project equivalence is recorded.
        self.assertEqual((cov["cross_project_equivalence"]["assessments"],
            cov["cross_project_equivalence"]["equivalent_found"]), (2, 1))
        # The two historical-fix checks are tracked independently.
        h = cov["historical_fix_review"]
        self.assertEqual((h["fixes_bypass_checked"], h["fixes_similar_paths_checked"],
            h["fixes_both_checks_complete"]), (2, 1, 1))
        acts = report["next_actions"]
        self.assertTrue(any("scanner finding" in a for a in acts))
        self.assertTrue(any("patched-path bypass" in a for a in acts))

    def test_patch_counts_accumulate_once_per_commit_across_passes(self):
        def area(key, check, state="source_reviewed"):
            return {"prefix": "sample", "lead_reviews": [{"lead_id": key,
                "state": state, "checks_completed": [check]}]}
        passes = [area("a", "similar_paths"), area("a", "similar_paths"),
                  area("a", "patched_path_bypass"), area("b", "similar_paths", "unknown"),
                  area("other", "similar_paths")]
        report = {"coverage": {}}
        audit_campaign.add_supply_coverage(report, {"areas": passes,
            "supply_chain_review": {"historical_fix_review": {"state": "complete",
                "fixes": [{"commit": "a"}, {"commit": "b"}, {"commit": "a"}]}}})
        history = report["coverage"]["historical_fix_review"]
        self.assertEqual(history["fixes_in_current_source"], 2)
        for key in ("fixes_source_reviewed", "fixes_bypass_checked",
                    "fixes_similar_paths_checked", "fixes_both_checks_complete"):
            self.assertEqual(history[key], 1, key)
        self.assertEqual(len(report["next_actions"]), 1)
        self.assertIn("1 prior security fix", report["next_actions"][0])

    def test_cross_project_counts_are_independent_of_dependency_data(self):
        report = {"coverage": {}}
        areas = [{"prefix": "sample", "equivalence_reviews": [{"applies": result}]}
                 for result in ("not_applicable", "unknown")]
        audit_campaign.add_supply_coverage(report, {"areas": areas})
        self.assertEqual(report["coverage"]["cross_project_equivalence"], {
            "assessments": 2, "equivalent_found": 0, "not_applicable": 1,
            "unknown": 1, "areas_with_assessment": 1})
        empty = {"coverage": {}}
        audit_campaign.add_supply_coverage(empty, {"areas": [{"equivalence_reviews": []}]})
        self.assertEqual(empty["coverage"]["cross_project_equivalence"]["assessments"], 0)
        self.assertIn("unknown", empty["next_actions"][0])

    def test_import_coverage_requires_every_recorded_line_across_passes(self):

        sites = [{"path": "a.py", "first_line": 5}, {"path": "b.py", "first_line": 40}]
        lead = {"lead_id": "sample", "use_sites_complete": True, "possibly_used_at": sites}
        areas = [{"tool_summary": {"read_paths": ["a.py", "b.py"],
            "read_spans": {"a.py": [[1, 5]], "b.py": [[1, 39], [41, 60]]}}}]
        state = {"areas": areas, "supply_chain_review": {"dependency_review": {
            "state": "complete", "advisory_matches": [lead]}}}

        def count():
            report = {"coverage": {}}
            audit_campaign.add_supply_coverage(report, state)
            self.assertNotIn("historical_fix_review", report["coverage"])
            self.assertNotIn("next_actions", report)
            return report["coverage"]["dependency_review"]["advisory_leads_with_all_recorded_use_sites_read"]

        self.assertEqual(count(), 0)
        areas.append({"tool_summary": {"read_spans": {"b.py": [[40, 40]]}}})
        self.assertEqual(count(), 1)
        sites[1].pop("first_line")
        self.assertEqual(count(), 0)
        sites.clear()
        self.assertEqual(count(), 0)

    def test_missing_and_truncated_history_do_not_invent_other_gaps(self):
        report = {"coverage": {}}
        audit_campaign.add_supply_coverage(report, {"areas": []})
        self.assertEqual(report, {"coverage": {}})
        audit_campaign.add_supply_coverage(report, {"areas": [], "supply_chain_review": {
            "historical_fix_review": {"state": "partial", "truncated": True, "shallow_history": False}}})
        self.assertEqual(set(report["coverage"]), {"historical_fix_review"})
        self.assertEqual(len(report["next_actions"]), 1)
        self.assertIn("limit", report["next_actions"][0])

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

    def test_full_campaign_preparation_records_dependency_and_fix_stages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("from alpha import parse\n")
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps({"schema_version": 8,
                "inventory": {"manifests": [{"manifest": "requirements.txt", "components": [
                    {"name": "alpha", "version": "==1.0", "kind": "requirement"}]}]},
                "security_review": {"findings": [], "coverage": {}, "risk_summary": {},
                    "executive_summary": "Baseline."}}))
            args = SimpleNamespace(project=root, report=baseline, state=root / "state.json",
                output=root / "output.json", audit_brief=None, env_file=None, model="test",
                focus_prefix=[], max_minutes=0, max_requests=0, perplexity_tools="none",
                review_only=True, skip_final_review=True)
            osv = {"state": "complete", "exact_versions": 1, "checked_versions": 1,
                "advisory_matches": [{"ecosystem": "PyPI", "package": "alpha", "version": "1.0",
                    "advisory_ids": ["GHSA-test"]}], "errors": []}
            with patch.object(audit_campaign.supply_chain_review, "query_osv", return_value=osv), \
                    patch.object(audit_campaign.supply_chain_review, "advisory_details", return_value={
                        "records": {}, "total_ids": 1, "fetched_ids": 0,
                        "omitted_ids": [], "failed_ids": ["GHSA-test"]}), \
                    patch.object(audit_campaign.supply_chain_review, "historical_fixes",
                        return_value={"state": "complete", "fixes": [], "matching_commits": 0}):
                state = audit_campaign.run(args)
            self.assertEqual(state["supply_chain_review"]["dependency_review"]["checked_versions"], 1)
            self.assertEqual(state["supply_chain_review"]["dependency_review"]["advisory_matches"][0]
                ["reachability"], "direct_source_import_runtime_path_unchecked")
            saved = json.loads(args.output.read_text())
            self.assertEqual(saved["security_review"]["perplexity_audit"]["supply_chain_review"]
                ["historical_fix_review"]["state"], "complete")

    def test_merged_area_keeps_one_family_per_candidate_and_unanswered_areas_stay_unseen(self):
        state = {"wave": 2, "status": "in_progress", "areas": [], "api_events": [], "errors": [],
            "source_supported_candidates": [], "rejected_candidates": [],
            "unresolved_hypotheses": [{"id": "P-1", "state": "challenge_failed"}]}
        class Done:
            def result(self):
                return {"areas": [{"prefix": "pkg/a", "state": "sampled_with_gaps"}], "api_events": [{"stage": "audit:pkg/a"}],
                    "errors": [], "unresolved_hypotheses": [], "rejected_candidates": [],
                    "source_supported_candidates": [{"id": "P-1", "state": "source_supported_candidate"}]}
        self.assertTrue(audit_campaign.merge_area(state, (Done(), {"prefix": "pkg/a"}), "lens"))
        self.assertEqual([case["id"] for case in state["source_supported_candidates"]], ["P-1"])
        self.assertEqual(state["unresolved_hypotheses"], [])
        class Broken:
            def result(self):
                raise TypeError("model sent null")
        self.assertTrue(audit_campaign.merge_area(state, (Broken(), {"prefix": "pkg/b"}), "lens"))
        self.assertEqual(state["areas"][-1]["state"], "failed")
        areas = [{"prefix": f"pkg/{name}", "priority_score": 1.0} for name in "abc"]
        history = state["areas"] + [{"prefix": "pkg/c", "state": "stopped_by_budget"}]
        # The failed and budget-stopped areas never answered, so they are scheduled as unseen, not as revisits.
        chosen = [area["prefix"] for area in audit_campaign.schedule(areas, history, 2, 1)]
        self.assertEqual(sorted(chosen), ["pkg/b", "pkg/c"])

    def test_ranked_areas_are_not_revisited_while_unseen_ones_remain(self):
        areas = [{"prefix": f"pkg/m{n}", "priority_score": 100 - n, "decision_score": 3.0} for n in range(6)]
        history = [{"prefix": f"pkg/m{n}", "gaps": ["open"]} for n in range(4)]
        for wave in (2, 3, 4):
            chosen = [area["prefix"] for area in audit_campaign.schedule(areas, history, 4, wave, "review the service", 0)]
            self.assertEqual(chosen[:2], ["pkg/m4", "pkg/m5"])  # both unseen areas first
            self.assertEqual(len(chosen), 4)                    # revisits only fill what is left
        unranked = [{"prefix": f"pkg/m{n}", "priority_score": 100 - n} for n in range(6)]
        legacy = [area["prefix"] for area in audit_campaign.schedule(unranked, history, 4, 3)]
        self.assertEqual(len([prefix for prefix in legacy if prefix in ("pkg/m4", "pkg/m5")]), 2)

    def test_second_wave_of_ranked_areas_still_opens_unseen_ones(self):
        areas = [{"prefix": f"pkg/m{n}", "priority_score": 100 - n, "decision_score": 3.0} for n in range(8)]
        history = [{"prefix": f"pkg/m{n}", "gaps": ["open"]} for n in range(4)]
        chosen = [area["prefix"] for area in audit_campaign.schedule(areas, history, 4, 2, "review the service", 0)]
        self.assertEqual(len(chosen), 4)
        self.assertGreaterEqual(len([prefix for prefix in chosen if prefix in ("pkg/m4", "pkg/m5", "pkg/m6", "pkg/m7")]), 2)

    def test_final_review_can_use_its_own_significance_model(self):
        state = {"source_supported_candidates": [{"id": "P-1", "area": "pkg",
            "state": "source_supported_candidate"}], "unresolved_hypotheses": [], "rejected_candidates": [],
            "api_events": []}
        args = SimpleNamespace(model="challenge-model", final_model="final-model", parallel_areas=1)
        seen = []
        class FakeAgent:
            def __init__(self, *arguments, **options):
                seen.append(arguments[1])
                self.events = []
        with patch.object(audit_campaign.deep_audit, "Agent", FakeAgent), \
                patch.object(audit_campaign.deep_audit, "final_review", return_value={}):
            audit_campaign.final_review(args, state, object(), Path("."), [], float("inf"))
        self.assertEqual(seen, ["final-model"])

    def test_final_review_overturns_disproved_and_by_design_candidates(self):
        cases = [{"id": f"P-{n}", "area": "pkg", "state": "source_supported_candidate"} for n in range(1, 8)]
        cases[4]["final_review"] = {"verdict": "supported"}
        state = {"source_supported_candidates": list(cases), "unresolved_hypotheses": [], "rejected_candidates": [],
            "api_events": []}
        refs = [{"path": "a.py", "line": 1, "quote": "x", "role": "r"}]
        verdicts = {"P-1": ({"verdict": "supported", "design_intent": "not_documented"}, refs),
            "P-2": ({"verdict": "rejected", "reason": "startup refuses it"}, refs),
            "P-3": ({"verdict": "rejected", "design_intent": "documented_as_intended", "design_reference": "docs/security.md"}, []),
            "P-4": ({"verdict": "rejected", "reason": "no quote to show it"}, []),
            "P-6": ({"verdict": "supported", "design_intent": "outside_documented_security_model", "design_reference": "SECURITY.md"}, refs)}
        seen = []
        def fake(group, agent, toolkit, root, paths):
            seen.append([case["id"] for case in group])
            if any(case["id"] == "P-8" for case in group):
                raise audit_campaign.deep_audit.BudgetStop("Time budget reached")
            # P-7 is missing from the answer, as when a model returns fewer verdicts than candidates.
            return {case["id"]: (*verdicts[case["id"]], {"tool_calls": 1}) for case in group if case["id"] in verdicts}
        cases.append({"id": "P-8", "area": "pkg", "state": "source_supported_candidate"})
        state["source_supported_candidates"].append(cases[-1])
        args = SimpleNamespace(model="m", parallel_areas=2)
        with patch.object(audit_campaign.deep_audit, "final_review", side_effect=fake):
            audit_campaign.final_review(args, state, object(), Path("."), [], float("inf"))
        self.assertEqual(sorted(seen), [["P-1", "P-2", "P-3"], ["P-4", "P-6", "P-7"], ["P-8"]])  # three to a request
        self.assertEqual([case["id"] for case in state["source_supported_candidates"]], ["P-1", "P-5", "P-7", "P-8"])
        self.assertEqual({case["id"]: case["state"] for case in state["rejected_candidates"]},
            {"P-2": "rejected_on_final_review", "P-3": "rejected_on_final_review"})
        # A rejection with no grounded quote, and support that the reviewer also calls intended, go to a person.
        self.assertEqual({case["id"]: case["state"] for case in state["unresolved_hypotheses"]},
            {"P-4": "unresolved_on_final_review", "P-6": "unresolved_on_final_review"})
        # A candidate with no verdict, and one whose request hit its budget, are not recorded: the next invocation retries them.
        self.assertNotIn("final_review", cases[6])
        self.assertNotIn("final_review", cases[7])
        self.assertTrue(any("P-7" in message for message in state["errors"]) and any("P-8" in message for message in state["errors"]))
        retried = []
        def again(group, agent, toolkit, root, paths):
            retried.extend(case["id"] for case in group)
            return {case["id"]: ({"verdict": "supported"}, refs, {}) for case in group}
        with patch.object(audit_campaign.deep_audit, "final_review", side_effect=again):
            audit_campaign.final_review(args, state, object(), Path("."), [], float("inf"))
            audit_campaign.final_review(args, state, object(), Path("."), [], float("inf"), 0)
        self.assertEqual(retried, ["P-7", "P-8"])

if __name__ == "__main__":
    unittest.main()
