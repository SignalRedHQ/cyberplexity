---
name: financial-reporting
description: Summarize financial coverage in an existing Cyberplexity report or reconcile already recorded transactions. Use for questions about money movement, balances, fees, currency conversion, or settlement records across banking, payments, exchanges, and gaming.
---

# Financial reporting

Start with the saved report and any transaction records or statements the user already supplied. Work locally. No custom input format, list of products or payout table is required.

## Coverage

Identify the project revision and evidence period when present. Distinguish a documented business rule, an observation in the report, a recorded posting and an independently reconciled balance. Cite the report field or redacted record identifier for each claim.

Read `section_selection.state`, `section_selection.sections`, and `special_sections` together. A missing selection decision is a coverage gap. A signal count alone does not document a completed review. The `billing` block describes the cost of running Cyberplexity. Exclude it from the application's financial totals.

## Reconciliation

Use only amounts and relationships already in the evidence. Group entries by account, asset, unit and period. Keep pending, posted, reversed and refunded amounts distinct. Match both sides of an internal transfer by reference so it is not counted as external income. Separate conversions into their original and destination currencies, with quoted rates and fees where recorded. Keep an exchange's account statements separate from blockchain confirmations.

Use decimal amounts or integer minor units at the recorded precision. For each complete account statement compare opening balance plus posted credits minus posted debits against closing balance. Count a fee only once. Report any difference in the original unit. If a unit, balance, exchange rate or posting state is missing, name the missing evidence and leave that comparison unresolved.

Distinguish realized settlement totals from model forecasts. Historical `game_economy` figures describe the assumptions in that report. A sample of settled transactions alone cannot establish the theoretical expected return.

## Output

Lead with what the evidence establishes and the most important unresolved question. For multiple operations use a compact table with operation, currency or asset, supported amount, reconciliation status and evidence. Omit account numbers, addresses and other private identifiers. If the report has no transaction records, give a coverage summary without invented amounts or a request to author a custom table.
