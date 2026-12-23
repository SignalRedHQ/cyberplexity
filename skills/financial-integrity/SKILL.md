---
name: financial-integrity
description: Audit code that moves money, credits, points or tokens for value conservation and exploitable economics. Use for payments, wallets, betting and casino payouts, exchanges, rewards, fees and settlement, to find paths where an unprivileged actor extracts more value than they put in.
---

# Financial integrity and value conservation

Audit any code that moves value between parties — payments, wallets, gambling and gaming payouts, exchanges, rewards, fees, settlement — for one question: can an unprivileged actor, over one transaction or a repeatable strategy, end up with more value than they paid in? A rounding call or a price formula is a lead; a finding names the exact lines, the attacker-reachable configuration, and the arithmetic showing value is created.

## The core invariant

For every settlement path, the total credited to all parties must not exceed the total paid in, minus the operator's intended cut. Pick a settlement function and trace both sides: what each party pays (buy-in, stake, bet, price) and what each party is credited (payout, share, winnings, refund). Find any reachable input where out > in, or where the operator's cut drops below its intended minimum.

## What to trace

1. **Rounding direction, and who it favors.** At every place an amount is rounded, truncated, split or formatted — division, `Round`, half-up / half-away-from-zero, `math.Round`, floor, ceil, fixed decimals, string round-trips — ask which way it rounds and whether the user or the operator gains. A payout or a split share rounded **up**, or a price or fee rounded **down**, leaks value every time it fires. Splitting a pot among N winners where each share rounds up can pay out more than the pot; this fires whenever the pot does not divide evenly, and a mode where **every participant is a winner** maximizes how often it fires. A per-transaction leak of a fraction of a cent is a positive-EV money printer when the action is unbounded.

2. **Attacker-controlled economic inputs.** Prices, bet amounts, item values, odds, multipliers and quantities that come from the request are attacker-controlled. A validator that only floors to a precision, enforces a minimum, or caps a maximum does not stop a crafted combination. Check whether the authoritative catalog/server value is used or the user's submitted value; name any field the user controls that feeds a payout or a price.

3. **Edge, fee or rake recomputed on rounded numbers.** Recompute the effective house edge, fee or rake on the actual rounded figures, not the pre-rounding ideal. A strict `<` where `<=` was meant, an edge checked against a rounded-down price, or a minimum that is a fixed fraction of an attacker-influenced price, can let the real edge fall below the intended floor or to zero.

4. **Expected value of a repeatable strategy.** Where outcomes are probabilistic, model the probability-weighted payout against the cost, using the concrete numbers in the code (minimum price, rounding step, number of winners, win modes). If the average payout is greater than or equal to the cost for any reachable configuration — especially a mode where everyone wins, where the player controls both sides of the trade, or can face a non-paying counterparty (a bot, a second account they own) — the operator loses value per play. State the EV arithmetic explicitly.

5. **Missing limits.** A profitable action with no per-user cap, rate limit or ceiling multiplies the leak without bound. Note the absence as part of impact.

Also watch for: negative or overflowing amounts; double credits (retry, idempotency, reversal replays); fee or conversion-rate applied in the wrong direction; mixing currencies or minor-unit precisions; settlement that reads an amount back from a formatted string.

## Evidence and validation

Quote the exact lines for the input the attacker controls, the rounding or price or edge computation, and the credit. Model the EV with the concrete constants from the code, not placeholders. Name a focused test: construct the cheapest or edge configuration and assert, across the outcome distribution, that total credited is at most the pot and the effective edge is at least its minimum — the assertion that would fail. Values fixed only at deployment (level gates, which accounts are bots, configured minimums) go under preconditions, not gaps, when the code shows the path.

Rate by extractable value and reachability: unbounded positive-EV value creation reachable by an ordinary account is critical or high; a leak bounded to dust, or needing a privileged role or an unlikely state, is lower. Rounding that is deliberately in the operator's favor, or a documented, bounded fee, is not a finding.

For the specialist section review, cite supplied evidence IDs for every check, put unread code in gaps, and return the requested JSON only.
