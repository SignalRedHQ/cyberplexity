import unittest

from view_progress import recorded_spend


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


if __name__ == "__main__":
    unittest.main()
