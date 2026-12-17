# Game economics

Game economics is a specialist pack, so it appears only when Perplexity selects it in Agent/full mode or an option forces it. `--section game-economics`, `--game NAME`, `--game-economy FILE` and `--public-economy-evidence FILE.json` force it. A folder named `games` or an automatically discovered table is a selection signal, not an activation by itself. Once selected, Cyberplexity reads `game-economy.json`, `game-economy.yaml`, `game-economy.yml` and their underscore spellings in included project directories. Repeat `--game NAME` to list games; names match case-insensitively.

```bash
target/debug/cyberplexity /path/to/project --game Example variant \
  --dashboard target/reports/economy.html > target/reports/economy.json
```

## A one-play distribution

```json
{
  "games": [
    {
      "name": "Example variant",
      "unit": "points",
      "cost": 10,
      "outcomes": [
        {"weight": 3, "payout": 0},
        {"weight": 1, "payout": 32}
      ]
    }
  ]
}
```

With three zero payouts for every one 32-point payout, the average gross reward is 8 points per play. Subtracting the 10-point entry cost once gives a net expected value of −2 points. The gross return ratio is 0.8. A free play has no return ratio.

Use one distribution per name. Include all outcomes, even a zero payout. Payouts are gross amounts including any return of the entry cost. Each outcome may have a label. Use either integer weights with a positive total or probabilities in [0, 1] that sum to one with up to six decimal places. Use the same unit throughout a game. Costs, payouts and weights must be integers from 0 to 1,000,000,000. Each table supports up to 10,000 outcomes. Each file can contain several games and is limited to 2 MB.

The calculator handles a single unconditional play. It does not model a sequence of plays, player-dependent odds, pending reward balances, conditional bonuses or conversions between currencies. It cannot establish that a table matches deployed behavior. Supply separate names for different variants. Unsupported fields produce explicit gaps.

## Reading the report

The dashboard and `game_economy` JSON section show source candidates, table locations, computed EVs and gaps. Exhaustive declared tables are reported as `ev`. For a supported checkout, `source_scenarios` separately records base-payout variants derived from exact source tables or formulas, with file evidence, assumptions, range of gross returns and the number of modeled variants above 100%. This does not establish realized EV after deployed settings, rounding, rewards, promotions or combined strategies. Unsupported games retain a specific gap. Directories following `games/` in recognized source paths supply possible names; a folder alone supplies no odds. Invalid tables, duplicate names or missing explicitly requested tables mark the run incomplete unless a higher-priority review decision applies.

Use `--economy-refresh-from-report REVIEW.json` with the same project path to recalculate this section after changing source or payout tables. Add `--dashboard OUTPUT.html` to render the updated review, and redirect stdout to a new JSON file. This does not repeat Perplexity API calls or alter the source-audit campaign ledger.

Use `--public-economy-evidence FILE.json` to attach a reviewed, separately sourced public-game assessment. It needs a `scope` string and nonempty `games` array. The dashboard presents it apart from checkout-derived payout scenarios; public rules do not verify the deployed implementation.

Public product comparisons can be attached as reviewed evidence. The generic economics skill does not assume a particular operator or product.
