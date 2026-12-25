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
