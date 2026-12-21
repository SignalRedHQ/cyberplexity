"""Perplexity cost accounting shared by the workers of one run."""
from decimal import Decimal
import math
from threading import Lock


def amount(value):
    if type(value) in (int, float) and value >= 0 and math.isfinite(value):
        return Decimal(str(value))
    return None


def event_cost(event):
    usage = event.get("usage")
    usage = usage if isinstance(usage, dict) else {}
    cost = usage.get("cost")
    for value in (cost.get("total_cost") if isinstance(cost, dict) else cost,
                  usage.get("total_cost"), event.get("cost_usd")):
        price = amount(value)
        if price is not None:
            return price
    return None


def billable_events(state):
    for event in state["api_events"]:
        if event.get("endpoint") != "local":
            yield event
    for run in state.get("validation_runs") or [state.get("validation") or {}]:
        if run.get("engine") == "perplexity_sandbox":
            yield from run.get("api_events", [])


def baseline_cost(base):
    billing = base.get("billing") or {}
    return max(amount(billing.get("known_usd")) or 0,
               (amount(billing.get("reported_usd")) or 0) + (amount(billing.get("estimated_usd")) or 0))


def billing_summary(base, state):
    previous = base.get("billing") or {}
    reported = estimated = Decimal(0)
    missing = 0
    for event in billable_events(state):
        price = event_cost(event)
        usage = event.get("usage")
        cost = usage.get("cost") if isinstance(usage, dict) else None
        if price is None:
            missing += 1
        elif (isinstance(cost, dict) and cost.get("basis") == "list_rate") or event.get("basis") == "List rate":
            estimated += price
        else:
            reported += price
    known = max(baseline_cost(base) + reported + estimated, amount(state.get("known_usd")) or 0)
    return {
        "campaign_reported_usd": float(reported),
        "campaign_estimated_usd": float(estimated),
        "reported_usd": float((amount(previous.get("reported_usd")) or 0) + reported),
        "estimated_usd": float((amount(previous.get("estimated_usd")) or 0) + estimated),
        "known_usd": float(known),
        "unpriced_requests": (previous.get("unpriced_requests") or 0) + missing,
    }


class SpendLimit:
    """Stop admitting requests after completed responses reach the threshold."""
    def __init__(self, limit, base, state):
        self.limit = amount(limit)
        if self.limit is None:
            raise ValueError("Expected a nonnegative USD limit")
        self.lock = Lock()
        saved = sum((event_cost(e) or 0 for e in billable_events(state)), Decimal(0))
        self.total = max(baseline_cost(base) + saved, amount(state.get("known_usd")) or 0)

    @property
    def reached(self):
        with self.lock:
            return self.total >= self.limit

    def record(self, event):
        price = event_cost(event)
        if price is not None:
            with self.lock:
                self.total += price

    def snapshot(self, state):
        with self.lock:
            state["limit_usd"] = float(self.limit)
            state["known_usd"] = float(self.total)
            if self.total >= self.limit:
                state["status"] = "paused_spend_budget"
