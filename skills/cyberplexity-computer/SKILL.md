---
name: cyberplexity-security-audit
description: Audit an authorized GitHub codebase with static scanners, threat modeling, iterative source review, public vulnerability research, and an evidence-first report. Use for security audits, code vulnerability reviews, attack-surface mapping, and optional Breachloom handoff.
---

# Cyberplexity in Perplexity Computer

The attached `source.zip` contains the Cyberplexity harness. All code execution for
the target and harness belongs in Computer's sandbox. Never put API keys in the
archive, a shell command, or a report. Use Computer's connector or credential
vault for GitHub and Breachloom access. Keep this task's files for follow-up.

## Inputs and budgets

Get the authorized repository, exact commit or archive hash, audit goal, and
limits for minutes, waves, areas per wave, scanner time, and validation. If
limits are omitted, use bounded waves, checkpoint progress, and resume on the
next authorized turn; do not equate a paused wave with a completed audit. Avoid a
live target unless the user supplied authorization and scope.

## Static baseline

1. In a shell, run `python3 verify_source.py source.zip` from this skill folder.
   Stop if its manifest check fails. For a public GitHub repository run
   `python3 run_static.py source.zip OWNER/REPO COMMIT OUTPUT_DIRECTORY [MAX_LOCKFILES_PER_MANAGER] [MAX_CODEQL_LANGUAGES] [MAX_CODEQL_SCOPES_PER_LANGUAGE]`. It
   clones the exact commit in the sandbox, installs missing Rust and Semgrep,
   builds the harness, runs applicable discovered dependency audits, and writes
   `baseline.json` and `dashboard.html`. The lockfile limit defaults to six
   per manager; `0` runs all discovered lockfiles.
   For source already present in Computer, use
   `python3 run_static.py source.zip local:/absolute/path/to/git-checkout COMMIT OUTPUT_DIRECTORY`.
   This makes an isolated copy, verifies its checkout hash, and runs the same
   scanner and baseline stages. The path must name a Git checkout root.
   When a CodeQL bundle is
   installed and eligibility under the [CodeQL terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md)
   has been established for the scanned source, set `CYBERPLEXITY_CODEQL_ELIGIBLE=1`;
   the runner then analyzes up to two supported languages by default
   (`0` means all) with one worker and a 4096 MB cap by default. Adjust
   `CYBERPLEXITY_CODEQL_RAM_MB` for the sandbox's capacity. Large
   JavaScript/TypeScript trees use leaf package scopes in
   auto mode; source trees over 3,000 files are divided by directory where possible,
   with two scopes per selected language by default. Skipped scopes
   and source files outside those packages must be reported. Set
   `CYBERPLEXITY_CODEQL_SCOPE_OFFSET=N` to scan later scopes in another wave.
   Set
   `CYBERPLEXITY_CODEQL_SCOPE_MODE=repository` for a full-tree scan or `packages`
   to force package scopes. For mixed-license
   repositories, isolate a clearly eligible source tree and scan that scope
   separately; do not enable CodeQL for the whole checkout. Install the official
   RustSec `cargo-audit` package when Rust lockfiles are in scope; the runner
   scans selected lockfiles with `--file` from outside the checkout. When the Snyk CLI and `SNYK_TOKEN` are available,
   it runs Snyk's dependency audit. Keep its full receipt, including missing
   prerequisites and skipped scopes. If Computer has
   no shell or package installation, record that execution gap accurately.
2. For a private repository, use the connected GitHub account for source
   access. If it cannot provide a complete checkout to the sandbox, request a
   source archive for the static stage. Review connector-accessible code in
   the meantime, but mark scanners and repository-wide coverage not run.
3. Read `python3 report_query.py OUTPUT_DIRECTORY/baseline.json --view chat`.
   Inspect scanner failures, parser errors, lockfile coverage, API specs, entry
   points, roles, guards, inputs and sinks. Scanner matches and dependency
   advisories are leads until versions, reachability and impact are checked.
   Use CodeQL or Snyk when the tools and required credentials are available;
   record each tool's version, scan scope, exit code and missing prerequisite.
   When importing scanner output directly, pass `--scanner-execution receipts.json`
   with `scanner-execution-v1` receipts tied to each report by tool, file and
   parsed result count. Without a receipt, the report must say the original
   scanner run status and scope are unknown. The Computer static runner records
   these execution scopes itself.

## Source audit waves

Run successive waves until the user's budget ends, then preserve a checkpoint
that can resume. Prioritize the user's brief, exposed trust boundaries, money
or privilege flows, and high-risk scanner leads. In each area:
Apply the bundled `skills/threat-modeling/SKILL.md` to actors, assets,
role boundaries, data flows, and invariants. Keep its evidence IDs and gaps in
the checkpoint.

1. Read full relevant functions, callers and callees with line numbers, across
   directories when necessary. Trace the entry point through authentication,
   authorization, validation, state change and sink. Build a concrete threat,
   role and data-flow model. Record paths and line spans actually read. A grep
   result or a file name alone does not mean a path was audited.
2. Generate hypotheses from the code and, where helpful, deliberately search
   HackerOne and Bugcrowd disclosures, GitHub advisories, CVEs and similar
   products. Public write-ups are ideas, not findings about this repository.
   Use Semgrep or CodeQL queries to test patterns when those engines can help;
   inspect the source and counterevidence before promoting a lead.
3. Separate confirmed runtime findings, source-supported candidates, scanner
   signals, unresolved hypotheses and rejected ideas. Every candidate needs a
   specific invariant, entry-to-effect trace, pinned source references,
   counterevidence, impact and next validation step. Challenge it independently.
   In a Computer task ledger, put these in `invariant`, `trace` (or
   `entry_to_effect`), `source_refs` (or `references`), `counterevidence`,
   `impact` and `next_validation`. Keep a lead in `unresolved_hypotheses` until
   these fields are supported; the combiner rejects incomplete source candidates.
   On a later wave, move a rechecked candidate to its new supported or rejected
   state, keep inconclusive revisits explicit, and retain the full review history.
   Record the observed checkout hash from the executed `git rev-parse HEAD`
   command, including its equality check, before accepting source evidence.
4. Checkpoint the full JSON, scanner receipts, area history, open gaps and next
   wave queue after each area. Revisit material gaps instead of relabeling a
   shallow sample as reviewed. Count an attempted area as sampled only after
   a successful source command records a path inside that area; a command that
   names another area leaves this one attempted and unsampled. Respect the time
   and request budgets.
   When resuming from a static baseline, retain separately pinned later scanner
   runs, scanner triage, runtime review and distinct earlier source runs; reject
   a changed baseline or commit instead of silently dropping their evidence.

If the repository has no suitable web target, use bounded local tests, existing
fuzz targets or safe debugging to validate candidates. For an authorized web
app, prepare a Breachloom handoff with target URL, identities, findings and
hypotheses, focused engagement prompt, API specs as separate files, and source
code only if the user opted to upload it. Use Computer's secure credential flow
for the Breachloom API. Record the submitted project and eventual results;
submission alone is not validation.
When Breachloom is unavailable and the user has supplied an authorized web
target, Computer can use its native browser for bounded role and data-flow
checks against that target. Keep actions inside the supplied URL and identity
scope; record the pages, requests or screenshots that establish an observation.
If browser testing is unavailable or blocked, keep the candidate unverified and
record the missing validation step.

## Deliverable and follow-up

Lead with the top verified priorities, then state sampled coverage, scanner
execution gaps and next actions. Write the full machine-readable JSON and a
concise chat projection. Use `report_query.py` with `--view record`, `area`, or
`pointer` for follow-up questions so the user can drill into exact evidence.
`report_query.py` accepts both the schema 8 baseline and a Computer task ledger;
if scanner results are rerun, keep the newest scanner receipt distinct from
older ledger claims. Keep the full snapshot in the Computer session or Project, not just the short
answer. Never call an audit complete until every required stage and area is
accounted for by a receipt or an explicit gap.
