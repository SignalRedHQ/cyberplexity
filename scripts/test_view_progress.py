import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from view_progress import Watch, billing_fields, recorded_spend, wave_progress


class SpendTest(unittest.TestCase):
    def test_reported_spend_counts_baseline_and_campaign_once(self):
        baseline = {"billing": {"reported_usd": 0.25, "unpriced_requests": 1}}
        events = [
            {"usage": {"cost": {"total_cost": 0.10}}},
            {"usage": {"cost": {"total_cost": 0.15}}},
            {"usage": {}},
        ]
        self.assertEqual(recorded_spend(baseline, events), (0.5, 2))
        self.assertEqual(recorded_spend(baseline, events), (0.5, 2))

    def test_invalid_receipt_count_does_not_break_progress(self):
        self.assertEqual(recorded_spend({"billing": {"unpriced_requests": "unknown"}}, [{}]), (0, 1))

    def test_known_spend_preserves_resume_floor_and_separates_estimates(self):
        state = {"api_events": [{"endpoint": "local"}, {"usage": {"cost": .1}},
            {"usage": {"cost": {"total_cost": .25, "basis": "list_rate"}}},
            {"cost_usd": .05}, {"usage": {}}],
            "validation_runs": [{"engine": "perplexity_sandbox", "api_events": [{"cost_usd": .2}]}],
            "known_usd": 2}
        self.assertEqual(billing_fields({"billing": {"reported_usd": .5}}, state), {
            "known_usd": 2, "reported_usd": .85, "estimated_usd": .25, "unpriced_requests": 1})

    def test_restarted_wave_counts_only_passes_since_start(self):
        areas = [{"wave": 1}, {"wave": 2, "state": "failed"}, {"wave": 2}]
        log = "Wave 2: 2 areas; lens: example; pass offset: 2"
        self.assertEqual(wave_progress(log, areas), dict(wave=2, done=1, total=2, failed=0))
        self.assertEqual(wave_progress("Wave 2: 1 area", areas)["total"], 0)
        self.assertEqual(wave_progress("Wave 2: 3 areas", areas)["total"], 3)

    def test_resumed_watch_waits_for_billing_and_uses_final_receipt_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            out = root / "project" / "sample.json"
            out.parent.mkdir()
            out.touch()
            out.with_suffix(".stderr.txt").write_text("Wave 2: 1 area; lens: example; pass offset: 1")
            folder = root / "cyberplexity-1-sample project"
            folder.mkdir()
            baseline = folder / "sample project-baseline.json"
            state = folder / "sample project-state.json"
            baseline.write_text("{")
            with patch.object(Watch, "elapsed", return_value=1), patch("view_progress.subprocess.run") as ps:
                for sep in ("=", " "):
                    ps.return_value.stdout = f"cyberplexity --audit-resume{sep}{state} --other"
                    watch = Watch(9999, root, out)
                    self.assertEqual(watch.state, state)
                    self.assertIsNone(watch.snapshot())
                ps.return_value.stdout = ""
                state.write_text("{")
                self.assertIsNone(watch.progress()["reported_usd"])
                baseline.write_text(json.dumps({"billing": {"reported_usd": .3}}))
                state.write_text(json.dumps({"areas": [{"wave": 2}, {"wave": 2}],
                    "api_events": [{"stage": "test:batch", "endpoint": "search", "cost_usd": .1}]}))
                ps.return_value.stdout = ""
                self.assertEqual(watch.snapshot(), baseline)
                progress = watch.progress()
                self.assertEqual(progress["done"], 1)
                self.assertEqual(progress["known_usd"], .4)
                self.assertEqual(progress["last_endpoint"], "search")
                with patch("view_progress.read_checkpoint", side_effect=AssertionError("Reparsed unchanged state")):
                    self.assertEqual(watch.progress()["known_usd"], .4)
                state.write_text("{")
                partial = watch.progress()
                self.assertTrue(partial["stale"])
                self.assertEqual((partial["known_usd"], partial["done"], partial["passes"]), (.4, 1, 2))
                self.assertEqual(partial["updated"], progress["updated"])
                watch.log.unlink()
                state.write_text(json.dumps({"areas": [{"wave": 2}, {"wave": 2}, {"wave": 3}],
                                              "api_events": [{"cost_usd": .2}]}))
                recovered = watch.progress()
                self.assertFalse(recovered["stale"])
                self.assertEqual((recovered["wave"], recovered["passes"], recovered["known_usd"]), (3, 3, .5))
                out.write_text(json.dumps({"billing": {"reported_usd": .5, "estimated_usd": .1}}))
                watch.finished = watch.start + 10
                self.assertEqual(watch.progress()["known_usd"], .6)
                self.assertEqual(watch.progress()["reported_usd"], .5)


if __name__ == "__main__":
    unittest.main()
