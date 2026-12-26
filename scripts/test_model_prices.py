import unittest

import model_prices


class ModelPriceTests(unittest.TestCase):
    def test_cache_buckets_are_subset_of_total_input(self):
        usage = {"input_tokens": 200_000, "output_tokens": 0,
            "input_tokens_details": {"cached_tokens": 160_000, "cache_write_tokens": 20_000}}
        # 20k uncached at $0.10 + 160k cached at $0.01 + 20k written at $0.125.
        self.assertEqual(model_prices.usage_cost("openai/gpt-6-luna", usage), 0.0061)

    def test_a_fresh_context_is_billed_at_the_input_rate(self):
        usage = {"input_tokens": 1_000_000, "output_tokens": 0}
        self.assertEqual(model_prices.usage_cost("anthropic/claude-sonnet-5-5", usage), 2.0)

    def test_context_threshold_switches_the_whole_rate(self):
        short = {"input_tokens": 100_000, "output_tokens": 0}
        long = {"input_tokens": 100_001, "output_tokens": 0}
        self.assertEqual(model_prices.usage_cost("anthropic/claude-haiku-5-5", short), 0.01)
        self.assertAlmostEqual(model_prices.usage_cost("anthropic/claude-haiku-5-5", long), 0.0500005)

    def test_unknown_models_are_unpriced_not_free(self):
        self.assertIsNone(model_prices.usage_cost("unknown/model", {"input_tokens": 100}))
        self.assertIsNotNone(model_prices.usage_cost("perplexity/glm-5.3-flash", {"input_tokens": 100}))

    def test_is_priced_distinguishes_known_models(self):
        self.assertTrue(model_prices.is_priced("openai/gpt-6-luna"))
        self.assertFalse(model_prices.is_priced("unknown/model"))
        self.assertFalse(model_prices.is_priced(""))
        self.assertFalse(model_prices.is_priced(None))

    def test_fallback_prices_unknown_models_conservatively(self):
        usage = {"input_tokens": 1_000_000, "output_tokens": 0}
        # Without fallback an unknown model is None; with it, priced at the most expensive
        # known model so the spend limit errs toward stopping rather than going blind.
        self.assertIsNone(model_prices.usage_cost("unknown/model", usage))
        fallback = model_prices.usage_cost("unknown/model", usage, fallback=True)
        self.assertIsNotNone(fallback)
        self.assertEqual(fallback, model_prices.usage_cost(model_prices.FALLBACK_MODEL, usage))
        # The fallback is at least as expensive as any real model on the same usage.
        for name in model_prices.RATES:
            self.assertGreaterEqual(fallback + 1e-9, model_prices.usage_cost(name, usage))

    def test_fallback_leaves_known_models_unchanged(self):
        usage = {"input_tokens": 500_000, "output_tokens": 1_000}
        self.assertEqual(
            model_prices.usage_cost("anthropic/claude-sonnet-5-5", usage, fallback=True),
            model_prices.usage_cost("anthropic/claude-sonnet-5-5", usage))

    def test_cache_stats_reports_hit_ratio_over_events(self):
        events = [
            {"usage": {"input_tokens": 1_000, "input_tokens_details": {"cached_tokens": 800}}},
            {"usage": {"prompt_tokens": 1_000, "prompt_tokens_details": {"cache_read_input_tokens": 200}}},
            {"usage": {"output_tokens": 50}},   # no input: ignored
            {"status": 429},                    # no usage: ignored
        ]
        stats = model_prices.cache_stats(events)
        self.assertEqual(stats["input_tokens"], 2_000)
        self.assertEqual(stats["cached_input_tokens"], 1_000)
        self.assertEqual(stats["cache_hit_ratio"], 0.5)
        self.assertEqual(stats["requests_with_usage"], 2)

    def test_cache_stats_empty_is_none_ratio_not_crash(self):
        stats = model_prices.cache_stats([])
        self.assertIsNone(stats["cache_hit_ratio"])
        self.assertEqual(stats["input_tokens"], 0)
        # cached is clamped to never exceed the request's input total.
        clamped = model_prices.cache_stats([{"usage": {"input_tokens": 100,
            "input_tokens_details": {"cached_tokens": 10_000}}}])
        self.assertEqual(clamped["cached_input_tokens"], 100)


if __name__ == "__main__":
    unittest.main()
