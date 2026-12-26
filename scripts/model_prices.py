"""Per-token list prices for the Perplexity models the audit models can name.

The Agent API reports its own cost, but the Orchestrator Responses and Chat
Completions endpoints report token buckets only. Prefix caching changes the
bill: the growing tool conversation is re-read from cache instead of being
charged as fresh input, and cache writes carry a premium. A flat
input/output price therefore overstates a cached run and hides the win from
a cache-first loop. Keep the rates (and the cache fields) here so both the
audit Agent and the toolkit price the same request the same way.
"""
from __future__ import annotations

# USD per million tokens. "cache_write" is a multiplier on the input rate;
# "threshold"/"over" cover models whose rates rise past a context size.
RATES = {
    "anthropic/claude-haiku-5-5": {
        "input": 0.10, "output": 0.50, "cache_read": 0.01, "cache_write": 1.25,
        "threshold": 100_000, "over": {"input": 0.50, "output": 2.50, "cache_read": 0.05}},
    "anthropic/claude-sonnet-5-5": {
        "input": 2.00, "output": 10.00, "cache_read": 0.10, "cache_write": 1.25},
    "anthropic/claude-sonnet-5-6": {
        "input": 2.00, "output": 10.00, "cache_read": 0.10, "cache_write": 1.25},
    "anthropic/claude-opus-5-5": {
        "input": 4.00, "output": 20.00, "cache_read": 0.20, "cache_write": 1.25},
    "anthropic/claude-opus-4-8": {
        "input": 5.00, "output": 25.00, "cache_read": 0.50, "cache_write": 1.25},
    "openai/gpt-6-luna": {
        "input": 0.10, "output": 0.50, "cache_read": 0.01, "cache_write": 1.25,
        "threshold": 272_000, "over": {"input": 0.20, "output": 0.75, "cache_read": 0.02}},
    "openai/gpt-6.1-sol": {
        "input": 2.00, "output": 10.00, "cache_read": 0.10, "cache_write": 1.25,
        "threshold": 272_000, "over": {"input": 4.00, "output": 15.00, "cache_read": 0.20}},
    "openai/gpt-6.2-sol": {
        "input": 2.00, "output": 10.00, "cache_read": 0.10, "cache_write": 1.25,
        "threshold": 272_000, "over": {"input": 4.00, "output": 15.00, "cache_read": 0.20}},
    "openai/gpt-6.1-terra": {
        "input": 1.00, "output": 5.00, "cache_read": 0.05, "cache_write": 1.25,
        "threshold": 272_000, "over": {"input": 2.00, "output": 7.50, "cache_read": 0.10}},
    "google/gemini-3.7-flash": {
        "input": 0.75, "output": 3.75, "cache_read": 0.075},
    "perplexity/glm-5.3-flash": {
        "input": 0.15, "output": 0.50, "cache_read": 0.03},
}


# When a run names a model we have no rate for, pricing it at the most expensive known
# model keeps the spend limit conservative (it errs toward stopping early) instead of
# treating the cost as zero and never tripping. Highest input+output rate wins the pick.
FALLBACK_MODEL = max(RATES, key=lambda name: RATES[name]["input"] + RATES[name]["output"])


def is_priced(model):
    """Whether MODEL has its own rate row (not just the conservative fallback)."""
    return str(model or "") in RATES


def rates(model, input_tokens=0):
    """The rate row for MODEL at this input size, or None when it is unknown."""
    row = RATES.get(str(model or ""))
    if not row:
        return None
    if row.get("threshold") and input_tokens > row["threshold"]:
        return {**row, **row.get("over", {})}
    return row


def _tokens(usage, *keys):
    for key in keys:
        value = usage.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
    return 0


def usage_cost(model, usage, fallback=False):
    """USD cost of one Response/Chat Completions usage object, or None if unpriced.

    Cached reads and cache writes are subsets of total input (both OpenAI
    formats report the total inclusive of cache buckets). Uncached input is
    the residual; a cache write is billed once at the model's write premium.
    When fallback is set, an unknown model is priced at FALLBACK_MODEL's rate
    rather than returning None, so a caller's spend limit never goes blind.
    """
    if not isinstance(usage, dict):
        return None
    total_input = _tokens(usage, "input_tokens", "prompt_tokens")
    total_output = _tokens(usage, "output_tokens", "completion_tokens")
    detail = usage.get("input_tokens_details") or usage.get("prompt_tokens_details") or {}
    if not isinstance(detail, dict):
        detail = {}
    cached = _tokens(detail, "cached_tokens", "cache_read_input_tokens")
    written = _tokens(detail, "cache_write_tokens", "cache_creation_input_tokens")
    row = rates(model, total_input)
    if not row and fallback:
        row = rates(FALLBACK_MODEL, total_input)
    if not row:
        return None
    uncached = max(0, total_input - cached - written)
    write_multiplier = row.get("cache_write", 1.0)
    cost = (uncached * row["input"] + cached * row["cache_read"]
            + written * row["input"] * write_multiplier + total_output * row["output"])
    return round(cost / 1_000_000, 8)


def cache_stats(events):
    """Prefix-cache coverage across a run's usage events: how much re-sent input was read
    from cache rather than billed fresh. A high ratio is what makes the cached tool loop
    cheap; a low one means the cache is missing and the loop is paying full input rates.
    """
    total_input = cached = with_usage = 0
    for event in events if isinstance(events, list) else []:
        usage = event.get("usage") if isinstance(event, dict) else None
        if not isinstance(usage, dict):
            continue
        tokens_in = _tokens(usage, "input_tokens", "prompt_tokens")
        if not tokens_in:
            continue
        detail = usage.get("input_tokens_details") or usage.get("prompt_tokens_details") or {}
        if not isinstance(detail, dict):
            detail = {}
        total_input += tokens_in
        cached += min(_tokens(detail, "cached_tokens", "cache_read_input_tokens"), tokens_in)
        with_usage += 1
    return {"input_tokens": total_input, "cached_input_tokens": cached,
        "cache_hit_ratio": round(cached / total_input, 3) if total_input else None,
        "requests_with_usage": with_usage}
