<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/signalred-dark.png" />
    <img src="assets/signalred.png" alt="SignalRed" width="220" />
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/cyberplexity-dark.svg" />
    <img src="assets/cyberplexity.svg" alt="Cyberplexity" width="260" />
  </picture>
</div>

# Cyberplexity

Cyberplexity is a [SignalRed](https://www.signalred.io/) security audit harness for source repositories. It combines scanners, source tracing, public research, and specialist reviews in one evidence-backed JSON report and local viewer.

## Why it exists

Static tools can find useful signals but often leave the harder work to the reviewer: searching a large codebase, indexing the relevant paths, connecting a signal to an actor and asset, and triaging false positives. Cyberplexity uses Perplexity's research and agent stack to do that work systematically. It records which source was read, what remains untested, and whether a claim is a scanner signal, source-supported hypothesis, or validated finding.

| Perplexity tool | Use in Cyberplexity |
| --- | --- |
| [Search](https://docs.perplexity.ai/docs/search/quickstart) | Find public advisories, documentation, disclosures, and comparable product failures that suggest checks. During audit waves the Agent chooses the queries and sites; they go out as one batched request. |
| [Context](https://docs.perplexity.ai/docs/context/quickstart) | Retrieve and inspect the actual pages behind selected links before citing them, scored for relevance and authority, so the Agent reads passages rather than search snippets. |
| [Embeddings](https://docs.perplexity.ai/docs/embeddings/quickstart) | Index the checkout once and reuse it: rank areas, give each wave its most relevant code up front, answer the Agent's semantic code questions across areas, and drop duplicate candidates. |
| [Decisions](https://docs.perplexity.ai/docs/decisions/decisions) | Score which policy and quality observations merit human review, rank source areas by likelihood of a finding from Semgrep, scanner and semantic leads, and screen candidates before the costly challenge pass. |
| [Orchestrator](https://docs.perplexity.ai/docs/orchestrator/quickstart) | Route evidence summaries to an appropriate model in the baseline review. In audit waves it is the gateway for plain completions on a named model: the documented security model, Semgrep plans per lens, identifier extraction and attack chains. |
| [Agent](https://docs.perplexity.ai/docs/agent-api/quickstart) | Read bounded source, build threat and role models, challenge hypotheses, and run iterative audit waves with local read, semantic search, Semgrep and research tools. |

Perplexity Agent and Orchestrator are analysis teammates, not a red team service, they refuse pentesting requests. Source review also cannot establish behavior on a deployed system.

[SignalRed Breachloom](https://www.signalred.io/autonomous-pentest) is an optional paid service built for authorized black box and gray box testing of complex applications and APIs. It tracks coverage from captured evidence, reports gaps, independently validates findings, and adds expert review.
Cyberplexity gives Breachloom a deeper white box starting point: architecture, roles, data flows, source evidence, and testable attack hypotheses. Breachloom's live results can then be imported into the same report without relabeling static leads as proof.

![Cyberplexity workflow dashboard](assets/workflow.png)

*The dashboard shows tool activity, source coverage, and the separate live-validation stage.*

## Quick start

The core harness can run end to end with **your own `PERPLEXITY_API_KEY`**. A Breachloom key or SignalRed account is **not required** for source analysis and reporting. Scanner CLIs are optional inputs; missing tools and skipped scopes are recorded as gaps.

From this repository root, copy the example and put your key in `.env`:

```bash
cp .env.example .env
chmod 600 .env
```

Replace the `PERPLEXITY_API_KEY` placeholder in `.env`. The CLI loads this file when no Perplexity key is already set in the environment. Use `--perplexity-env-file /path/to/other.env` to select another file for a run. `.env` is ignored by Git.

For optional Breachloom access, set `BREACHLOOM_API_URL` and either `BREACHLOOM_API_KEY` or `BREACHLOOM_TOKEN` in the same `.env` file. Its helper scripts read `.env` from the current working directory by default, or another file selected with `--env-file`.

```bash
cargo build --release
mkdir -p reports/example
./target/release/cyberplexity /path/to/repository > reports/example/review.json
python3 scripts/view_reports.py
```

Open `http://127.0.0.1:8765/` and select a report. The viewer accepts schema 8 files under `reports/<project>/` ending in `.json` or `.json.gz` up to 64 MiB after decompression. To refresh an older standalone page from its saved data, run `python3 scripts/render_report_html.py --report reports/example/review.json --output reports/example/review.html`.

To start reviews from the viewer instead, choose **New project**, enter a repository URL or local folder, then **Run review**. The form defaults to Full mode with threat analysis, takes optional additional instructions that are sent to Perplexity as the audit brief, and exposes every CLI option under **Advanced options**. Before the review it runs the dependency and code scanners available on this computer (npm, pnpm and cargo audits, Snyk with `SNYK_TOKEN`, CodeQL once you confirm use rights) and records anything skipped as a gap. The viewer then starts the same release binary, follows its progress, and can stop a run it started; no coding agent is involved. URL projects are cloned into `.cache/checkouts/`. Run files are saved beside the report in `reports/<project>/`.

Review plan groups unsupported version changes under **Excluded advice** when the referenced package, manifest and action disagree or lack evidence. The check establishes package identity only. Verify the proposed version separately. **Export JSON** retains the original evidence, including excluded text.

The command above is an offline baseline. For Perplexity research and iterative source-audit waves, set `PERPLEXITY_API_KEY` and run:

```bash
./target/release/cyberplexity /path/to/repository --full \
  > reports/example/full.json
```

To research comparable public products, add `--project-description "<public project role>"`. This description is sent to Perplexity. Without it, planned searches stay grounded in observed technologies and named peer-product searches are not seeded. The harness rejects upgrade recommendations for packages absent from the reviewed manifests.

Add `--threat-analysis` when Semgrep is installed to run the bundled threat queries and Agent threat-modeling stage. `--embed-source` enables source-window retrieval through Embeddings. See `--help` for budgets, scanner imports, and specialist overrides.

### How a source-audit wave uses Perplexity

Full mode runs the source audit in waves, one security lens per wave. Each wave builds context before the Agent reads any code, in this order:

1. **Index.** Embeddings index the checkout and its documentation once; the vectors are cached by content hash under `~/.cache/cyberplexity/audit-index/` and reused across waves and runs.
2. **Read the docs.** The project's own documentation is searched for its security model, and the main model summarizes who is trusted, what is intended by design and what is out of scope. That summary is part of every audit prompt and of the Decisions triage; the challenge and the final review get the documentation passages closest to each candidate. Like the dependency advisories and Semgrep plans below, it is saved per checkout, so a resumed campaign does not pay for it again.
3. **Collect leads.** The scout model plans Semgrep patterns for the lens and the harness runs them. Search finds advisories for the first 18 pinned dependencies, Context reads the pages, Decisions judges whether the pinned version is affected, and a local import search (Embeddings when that finds nothing) locates where it is used.
4. **Rank.** Decisions scores the areas (the 480 with the strongest leads on a very large checkout) for the likelihood of a finding from the semantic, pattern, scanner and dependency leads. Areas it rates very unlikely are skipped and listed in the report.
5. **Audit.** Areas run in parallel, unseen areas before any revisit. A cheaper scout model does the discovery, starting from the area's most relevant code. A second pass runs only when it has something new to read: an unread file of the area, or code Embeddings matches to an open question. The main model is kept for the challenge and the final review, where it reads the cited code. Each request carries its whole stable prompt as system instructions, because only those are read back from the prompt cache between the rounds of a tool loop. The Agent can search code by meaning, jump to the matching part of a file, run its own Semgrep pattern, query the documentation, and research public sources with its own queries and sites (one batched Search, then Context).
6. **Triage.** A candidate whose quotes did not match code that was read gets one cheap request to re-quote it from the files it opened. Each candidate is then deduplicated (Decisions for candidates citing the same code, Embeddings for restatements elsewhere). Decisions then reads the quoted code, and a claim the code plainly does not show ends there. With the project's documents it scores whether the behavior is documented as intended, and ends the candidate by itself only when all but certain; otherwise the challenge decides with the same documents.
7. **Challenge.** Surviving candidates of one area are challenged together by the main model, which must try to disprove each one and give a design-intent verdict; a by-design verdict counts only when it cites a project document that exists or a page it was shown. A verdict from one challenge can be revisited by the following wave only. Behavior documented as intended is rejected; code that breaks a documented guarantee is marked as such.
8. **Public check and final review.** Only candidates the challenge supported are looked up on the public web (Search, then Context) and in the project's own tracker, and Decisions scores whether each is already known. They then get a last significance review, three to a request, without sight of the earlier verdict: what does the attacker gain that the project's trust model does not already give, does the documentation or a public page call it intended, and does any code refuse the configuration it needs? For that last question the harness finds code where the switch that enables the affected surface meets the control said to be missing, in any language. It runs before any runtime validation.
9. **Combine.** The Orchestrator proposes attack chains from the supported candidates only.

The report records spend per tool, what each contributed and the documented security model under `security_review.perplexity_audit`. Use `--audit-perplexity-tools` to turn stages off (`none` restores the plain Agent loop, `-search` drops one), `--audit-parallel-areas` for concurrency and `--audit-scout-model` to choose the scout.

Public lookups happen only when the audited folder is the root of a checkout whose origin is a public GitHub repository; a project with no public identity is never searched for. For such a project the candidate's one-line title and the first 140 characters of its violating condition go to Perplexity Search with the repository name, and that repository's issues and pull requests are searched for names taken from the cited code (identifiers on the cited line, enclosing function and class names, the file name; never the candidate's text), because web search indexes trackers late. Two lookups do not depend on that identity: advisory searches for pinned dependencies, which send only package names and versions, and the Agent's own `research_public_sources` tool, whose queries the model writes. Set `GITHUB_TOKEN` to lift the anonymous rate limit, or remove `search` from the tool list to turn both off.

`python3 scripts/audit_benchmark.py` measures the workflow on the seeded fixture in `benchmarks/`, or on any checkout with `--project`. On the fixture's 13 seeded flaws, one wave with identical budgets gave (December 2026):

| Workflow | Seeded flaws found (of 13) | Supported candidates | Supported matching no seeded flaw | Spend | Wall time |
| --- | --- | --- | --- | --- | --- |
| Agent loop only (`none`), one run | 12 | 43 | 6 | $3.04 | 17 min |
| All tools, four runs | 12, 13, 12, 13 | 15, 15, 16, 14 | 1, 0, 1, 0 | $0.71–0.81 | 4–5 min |

The all-tools figures are four runs of nearly the same code; the plain-loop figure is a single run, so treat that row as indicative. The all-tools runs that missed a flaw each missed a different one, so a difference of one is noise. About half of the all-tools spend is the challenge, a third the final review and a tenth discovery on the scout model; Embeddings, Decisions, Search, Context and the Orchestrator together cost under $0.10. The plain loop audits one area at a time and does not deduplicate, which accounts for most of its wall time and candidate count. A fixture this small says little about yield on a large codebase: there, expect most waves to end with every candidate rejected.

The whole workflow can also run inside [Perplexity Computer](docs/perplexity-computer.md) using the packaged Computer skill, or in Perplexity Agent Sandbox using a pinned checkout and the remote runner. Those routes can execute Semgrep, available npm/pnpm and Rust dependency audits, Snyk when configured, and CodeQL when its use is permitted. Each scanner gets a scope and execution receipt; unavailable tools do not count as completed scans.

## Review roles and skills

The [Computer audit skill](skills/cyberplexity-computer/SKILL.md) coordinates the general source review. Its [remote test runner](skills/cyberplexity-remote-test/SKILL.md) handles SAST and SCA execution and receipts; these are workflow stages, not separate empty skill stubs. The dedicated [threat-modeling skill](skills/threat-modeling/SKILL.md) guides actor, asset, role, boundary, flow, and invariant analysis. [Cryptography](skills/cryptography-review/SKILL.md), [game economics](skills/game-economics/SKILL.md), and [AWS configuration](skills/aws-configuration-audit/SKILL.md) are specialist packs selected from evidence or forced with `--section ID`. Use `--skip-section ID` to suppress one. All sections feed the same report and dashboard.

## Optional live validation

Breachloom requires a separate key and paid engagement. [Request access through the SignalRed pentest form](https://www.signalred.io/autonomous-pentest). The [handoff skill](skills/cyberplexity-report/SKILL.md#calling-breachloom) documents pentest, finding validation, and post-remediation retest modes. Keep live testing inside an approved scope; static hypotheses remain unverified until runtime evidence supports them.

Reports, credentials, caches, and build output stay outside Git. See [report structure](docs/report-structure.md) for the evidence model.
