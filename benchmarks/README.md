# Audit benchmarks

`storefront/` is a synthetic backend used to measure the source-audit workflow with
`scripts/audit_benchmark.py`. `storefront.truth.json` lists its seeded flaws and the safe
look-alike code. Both are kept outside the fixture so the audited tree reads like an ordinary
project. Nothing here is deployed or imported by Cyberplexity.

`aigate/` is a synthetic AI gateway for measuring the AI/LLM specialist lens: its files carry the
pack's signals (so it activates) and seed AI-specific flaws — pickle/`torch.load` and
`trust_remote_code` model loading, SSRF in a model-card fetch, tool-argument command injection, and
cross-tenant memory poisoning, an insecure-output-rendering XSS, a TypeScript MCP command injection,
and a dependency-reachable unsafe-YAML RCE backed by a pinned-vulnerable PyYAML in its
`requirements.txt` (so the run also exercises the OSV/dependency pipeline) — alongside safe
look-alikes in `aigate.truth.json`. Its files sit in module subdirectories so area selection gives
each component its own budget. Run it with
`python3 scripts/audit_benchmark.py --project benchmarks/aigate --truth benchmarks/aigate.truth.json`.
The targets are synthetic, so they are not searchable and cannot be found by diffing a public patch.

## How scoring works

`scripts/audit_benchmark.py` runs the same campaign from the same baseline for each configuration and
scores the report against the truth file. A seeded flaw counts as found when a source-supported
candidate cites a line inside that flaw's function (any language, via an explicit line range in the
truth). It reports **recall** (seeded flaws found over total), **precision on known** (seeded finds
over all supported candidates), and the **false-positive rate** (decoys or other candidates over all
supported) — decoys are safe look-alikes a correct tool should not flag. `summary.json` ranks the
configurations by recall, ties broken by spend, so "better" is a single number.

## Measured result (aigate)

A bounded run (2 waves, 2 passes, 40 tool calls, AI pack active) grounded 7 of 8 seeded flaws at
precision ~1.0 (no safe decoy flagged). Recall scales with budget — 1/7, 2/7, 3/7 at smaller budgets
on the earlier single-area layout, then 6/8 and 7/8 once the fixture was split into per-component
areas — so the limit is budget and fixture reachability, not the tool: the agent identifies nearly
every flaw in its first reconnaissance pass and grounds more as budget allows. These numbers are from
a synthetic fixture under a modest budget and are not a substitute for results on real projects or a
head-to-head against another tool; treat them as a reproducible lower bound, not a headline.
