# Audit benchmarks

`storefront/` is a synthetic backend used to measure the source-audit workflow with
`scripts/audit_benchmark.py`. `storefront.truth.json` lists its seeded flaws and the safe
look-alike code. Both are kept outside the fixture so the audited tree reads like an ordinary
project. Nothing here is deployed or imported by Cyberplexity.
