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


if __name__ == "__main__":
    unittest.main()
