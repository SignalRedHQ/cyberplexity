---
name: financial-integrity
description: Audit code that moves money, credits, points or tokens between parties for value conservation and value-extraction bugs. Use for payments, wallets, ledgers, rewards, refunds, fees, conversions and settlement, to find a path where a caller ends up with more value than the rules entitle them to.
---

# Financial integrity and value conservation

Audit any code that moves value between parties — payments, wallets and ledgers, rewards and refunds, fees and conversions, settlement and payouts — for one question: can an unprivileged caller, in one operation or a repeatable sequence, end up with more value than the rules entitle them to? Do not assume a business model, a fee level, a margin, an expected return or a rounding convention; read what the code actually does. A rounding call or an amount formula is a lead; a finding names the exact lines, the caller-reachable inputs, and the arithmetic showing value is created.

## The invariant

For every path that moves value, the total credited to all parties must not exceed the total debited, minus whatever the code is meant to retain (a fee, spread or margin). Pick a settlement or transfer function and trace both sides: what each party is charged or pays in, and what each party is credited or paid out. Find any reachable input where the amount credited exceeds the amount debited, or where the retained amount drops below what the code's own check requires.

## What to trace

1. **Rounding direction, and who it favors.** At every place an amount is rounded, truncated, split, or converted between units — division, half-up or half-away-from-zero, floor, ceil, fixed decimals, float-to-decimal, or reading an amount back from a formatted string — determine which way it rounds and whether the caller or the system gains. An amount credited, refunded or shared that rounds **up**, or a charge, fee or price that rounds **down**, leaks value every time it runs. Splitting one amount among several recipients where each share rounds up can distribute more than the original; this fires whenever the amount does not divide evenly, and on every operation when the split always has multiple recipients. A per-operation leak of a fraction of the smallest unit becomes real money when the operation has no cap and can be repeated.

2. **Caller-controlled amounts.** Prices, amounts, quantities, rates and multipliers that come from the request are caller-controlled. A check that only floors to a precision, enforces a minimum, or caps a maximum does not stop a crafted combination of otherwise-valid values. Confirm whether an authoritative stored value is used or the caller's submitted value, and name any field the caller controls that feeds an amount credited or a price.

3. **Fee or margin recomputed on the rounded figures.** Recompute the effective fee, spread or margin on the actual rounded amounts, not the pre-rounding ideal. A strict `<` where `<=` was meant, a margin checked against a rounded-down charge, or a minimum expressed as a fixed fraction of a caller-influenced amount, can let the real margin fall below its floor, or to zero.

4. **Repeatable net gain.** Where the outcome of an operation varies, compare the amount credited against the amount paid across the reachable outcomes and their likelihood. If the average amount credited is at least the amount paid for any configuration the caller can choose — including one where the caller controls both sides of the trade, or faces a counterparty that is not charged (a second account they own, an automated participant) — the system loses value on each operation. State that arithmetic with the concrete constants in the code.

5. **Missing limits and related leaks.** Note the absence of a per-caller cap or rate limit, which turns a small leak into an unbounded one. Also watch for: negative or overflowing amounts; double credits from retries, missing idempotency, or reversal and refund replays; a fee or conversion rate applied in the wrong direction; and mixing currencies or minor-unit precisions.

## Evidence and validation

Quote the exact lines for the caller-controlled input, the rounding or amount computation, and the credit. Model any expected-value argument with the concrete constants from the code, not placeholders. Name a focused test: construct the cheapest or edge configuration and assert, across the outcomes, that the total credited is at most the total debited and the retained margin is at least what the code requires — the assertion that would fail. Values fixed only at deployment (configured minimums, which accounts are automated, role gates) go under preconditions, not gaps, when the code shows the path.

Rate by extractable value and reachability: unbounded value creation reachable by an ordinary caller is critical or high; a leak bounded to a trivial amount, or needing a privileged role or an unlikely state, is lower. Rounding deliberately in the system's favor, or a documented, bounded fee, is not a finding.

For the specialist section review, cite supplied evidence IDs for every check, put unread code in gaps, and return the requested JSON only.
