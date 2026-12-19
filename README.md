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

## Dashboard tour

[**Workflow**](assets/workflow.png) · [Risk register](assets/risk-register.png) · [Language coverage](assets/language-coverage.png) · [API usage](assets/api-usage.png)

[![Workflow overview showing source coverage and calls to each Perplexity tool](assets/workflow.png)](assets/workflow.png)

**Risk register** · Scan findings by severity and check which ones still need validation.

[![Risk register with severity and validation status for each source lead](assets/risk-register.png)](assets/risk-register.png)

| **Language coverage** | **API usage** |
| :--- | :--- |
| See how many files were checked in each language. | Compare call volume and recorded cost by tool. |
| [![Checked files and coverage gaps by language](assets/language-coverage.png)](assets/language-coverage.png) | [![Perplexity API calls and charges by component](assets/api-usage.png)](assets/api-usage.png) |

## Quick start

There are six ways to run a review. They differ in where the code runs, what you install, and how much of the pipeline you get. Routes 1, 2, 3 and 6 end in one schema 8 JSON report that the viewer opens; routes 4 and 5 say below what they produce.

### Choose how to run

| Route | Runs on | You need | Dependency and code scanners | Source audit | Pick it when |
| --- | --- | --- | --- | --- | --- |
| [1. Local viewer](#1-local-viewer) | Your computer | Rust, Python 3, a Perplexity API key | Runs the ones installed locally before the review | Full wave pipeline, all six Perplexity tools | You want a form, live progress and the report in one place |
| [2. Command line](#2-command-line) | Your computer | Rust, a Perplexity API key | Imports reports you pass in; runs bundled Semgrep queries with `--threat-analysis` | Full wave pipeline | You script reviews, run them in CI, or need exact flags |
| [3. Coding agent](#3-coding-agent) | Your computer, driven by the agent | Any harness that reads `AGENTS.md`, plus route 2's needs | Whatever the agent runs for you | Full wave pipeline | You want to say "review this repository" and have the handoff to Breachloom done too |
| [4. Perplexity Computer](#4-perplexity-computer) | Computer's sandbox | A Computer account and Python 3 to build the plugin once; no API key | Installed and run inside the sandbox | Computer's own research tools following the packaged skill | You want almost no local setup and follow-up questions in one thread |
| [5. Agent Sandbox, source waves](#5-agent-sandbox-source-waves-only) | Perplexity Agent Sandbox | Python 3, a Perplexity API key, a GitHub repository | None | Agent, Search and Context only | You want a quick cloud review with no Rust toolchain |
| [6. Agent Sandbox, scanners and waves](#6-agent-sandbox-scanners-and-waves) | Perplexity Agent Sandbox | Same as route 5 | Installed and run inside the sandbox | Same as route 5, combined with the static baseline | You want scanners and waves without a local toolchain |

Routes 1 to 3 run the same release binary and give the deepest review. Routes 4 to 6 run remotely and use a simpler source audit: they do not use the Embeddings index, Decisions triage or Orchestrator stages described under [How a source-audit wave uses Perplexity](#how-a-source-audit-wave-uses-perplexity).

### Running fully on Perplexity

Every stage of a review can run on Perplexity's servers. Only the optional live validation by Breachloom runs outside Perplexity, on SignalRed's platform.

- **Through the API:** [route 6](#6-agent-sandbox-scanners-and-waves) runs the scanners in Perplexity's Agent Sandbox, then runs the source waves with the Agent, Search and Context tools. It publishes the harness as a custom skill to your API Project. Your machine only starts the run and keeps its state files. Private repositories are read through the GitHub connector on the same API Project. No Rust toolchain, scanners or source checkout are needed locally.
- **Through Perplexity Computer:** with [route 4](#4-perplexity-computer), Computer builds the harness, installs the scanners and reviews the source in its own sandbox, and you sign in with OAuth instead of an API key. You can ask follow-up questions in the same thread. If you run Computer against a connected device, it uses that device instead; choose the Cloud sandbox to keep everything on Perplexity's servers.
- **What you give up:** both routes skip the Embeddings index, Decisions triage and Orchestrator stages, which only the local binary runs (routes 1 to 3). Opening a report in `python3 scripts/view_reports.py` runs a viewer on your machine, but the report can also be read in the Computer thread.

A Breachloom key or SignalRed account is **not required** for any route. Missing scanner tools and skipped scopes are recorded as gaps, never as clean scans.

### Setup for the local routes

Routes 1 to 3 need the key and the binary. From this repository root:

```bash
cp .env.example .env
chmod 600 .env          # then replace the PERPLEXITY_API_KEY placeholder
cargo build --release
```

A `PERPLEXITY_API_KEY` already set in your shell takes precedence over `.env`. Use `--perplexity-env-file /path/to/file.env` to choose a file for one run. `.env` is ignored by Git. The offline baseline needs no key.

For optional Breachloom access, set `BREACHLOOM_API_URL` and either `BREACHLOOM_API_KEY` or `BREACHLOOM_TOKEN` in the same `.env` file. Its helper scripts read `.env` from the current working directory by default, or another file selected with `--env-file`.

### 1. Local viewer

```bash
python3 scripts/view_reports.py
```

Open `http://127.0.0.1:8765/`, choose **New project**, enter a repository URL or local folder, then **Run review**.

- The form defaults to Full mode with threat analysis and exposes every command-line option under **Advanced options**. Optional additional instructions are sent to Perplexity as the audit brief. A summary above **Start review** says what the run will do, how long it may take and what is sent to Perplexity.
- The top of the form says where the Perplexity key comes from, and warns when a key in the environment overrides a different one in `.env`.
- For a local folder it shows the current commit and how many untracked, ignored and modified entries the folder holds. Tick **Review committed files only** to review a fresh copy of that commit instead of the working folder.
- Before the review it runs the dependency and code scanners available on this computer (npm, pnpm and cargo audits, Snyk with `SNYK_TOKEN`, CodeQL once you confirm use rights) and records anything skipped as a gap. The form lists which of them it found. This is the only local route that runs them for you.
- **Validation after each wave** defaults to `auto`, which can run the reviewed project's own tests on this computer. Choose `none` for code you do not trust.
- It then starts the same release binary as route 2, follows its progress, and can stop a run it started. No coding agent is involved.
- URL projects are cloned at their latest commit into `.cache/checkouts/`. Run files are saved beside the report in `reports/<project>/`.

Limits: the viewer listens on localhost only and runs one review per project at a time. For Breachloom it can write the handoff payload and attach returned results; validating findings through a reviewed import is done with the scripts under [Optional live validation](#optional-live-validation).

### 2. Command line

```bash
mkdir -p reports/example
./target/release/cyberplexity /path/to/repository --full --threat-analysis \
  > reports/example/full.json
python3 scripts/view_reports.py     # browse the result
```

- Drop `--full` for an offline baseline that makes no Perplexity calls. `--threat-analysis` needs Semgrep installed.
- The harness reads every file under the folder you give it, including untracked ones. Review a clean clone if the working copy holds notes or secrets.
- A full run is bounded by `--audit-max-minutes` (default 60) and `--audit-max-waves` (default 6). A run that reaches a budget pauses with partial coverage and says so in the report.
- Dependency scanners are not run for you. Pass their reports with `--npm-audit`, `--pnpm-audit`, `--cargo-audit`, `--snyk`, `--codeql` or `--semgrep`. `python3 scripts/view_scan.py /path/to/repository reports/example/scans` runs the installed ones and writes the matching flags to `scans/scan.json`.
- To research comparable public products, add `--project-description "<public project role>"`. This description is sent to Perplexity. Without it, searches stay grounded in observed technologies.
- `--embed-source` enables source-window retrieval through Embeddings. See `--help` for budgets, scanner imports and specialist overrides.

The viewer accepts schema 8 files under `reports/<project>/` ending in `.json` or `.json.gz` up to 64 MiB after decompression. To refresh an older standalone page from its saved data, run `python3 scripts/render_report_html.py --report reports/example/review.json --output reports/example/review.html`.

### 3. Coding agent

Open this repository in Claude Code, Codex, Cursor or another harness that reads `AGENTS.md`, and ask:

> Review /path/to/repository with Cyberplexity.

`AGENTS.md` tells the agent how to build, which key is used, to review a clean checkout, where to write the report, and how to summarize it honestly. The agent runs route 2 for you, so the review itself is identical. What the agent adds is the work around it: cloning, watching progress, reading the report, and the [Breachloom handoff](#optional-live-validation) when you ask for live validation.

Limits: the agent needs permission to run shell commands and reach the Perplexity API. It spends your Perplexity credits; a default full run on a large repository takes about an hour.

### 4. Perplexity Computer

```bash
python3 scripts/computer_plugin_bundle.py --output dist/cyberplexity-computer-plugin.zip
```

Upload the ZIP in Computer under **Plugins → Add custom → Upload plugin or skill**, then ask Computer to audit a repository at a given commit. The plugin carries the harness source, a static runner and the report query tool, and no credentials. Computer builds the harness in its own sandbox, runs the scanners it can install there, reviews source with its own research tools, and keeps a static baseline report and its audit ledger in the thread for follow-up questions. `scripts/combine_computer_static.py` merges the two into one schema 8 report.

Limits: Computer signs in with OAuth, and a Perplexity API key is not used, so the API wave pipeline of routes 1 to 3 does not run here. Private repositories need Computer's GitHub connection. An installed plugin is not evidence that a scanner ran; check the receipts in the result. A Computer thread can also be driven from an MCP client instead of the Computer UI. See [Running Cyberplexity in Perplexity Computer](docs/perplexity-computer.md).

### 5. Agent Sandbox, source waves only

Needs only Python 3 and a Perplexity API key; nothing is built locally.

```bash
python3 scripts/perplexity_cloud.py --github-repo OWNER/REPO \
  --github-ref <40-character commit> \
  --state reports/example/cloud-state.json --output reports/example/cloud-ledger.json
```

The Agent clones the repository inside Perplexity's Sandbox and audits it in waves. Model claims without a successful Sandbox command are discarded. The run resumes from `--state`.

Limits: no scanners, and the output is a campaign ledger rather than a full report unless you also pass `--baseline-report`, `--baseline-commit` and `--enriched-report`. A private repository needs `--github-connector` and the GitHub connector on the same API Project as the key.

### 6. Agent Sandbox, scanners and waves

```bash
python3 scripts/perplexity_full_cloud.py --github-repo OWNER/REPO \
  --github-ref <40-character commit> --state-dir reports/example-cloud
```

This runs the static baseline in the Sandbox first (Semgrep, npm, pnpm and cargo audits, CodeQL with `--codeql-eligible`), then the source waves of route 5, and writes one combined report to `reports/example-cloud/combined.json`, which the viewer lists as project `example-cloud`.

The first run publishes the Cyberplexity harness to your API Project as a custom skill, and later runs reuse it or revise it when the harness changes. Its ID is kept in the ignored file `.cyberplexity-skills.sandbox.json`. Pass `--source-skill-id` to use a skill you published yourself.

Limits: the static stage can take up to `--static-max-minutes` (default 90) and resumes on the next call. The defaults audit one wave of eight areas; raise `--max-waves` and `--areas-per-wave` for more. Private repositories have the same connector requirement as route 5.

### Reading the report

Review plan groups unsupported version changes under **Excluded advice** when the referenced package, manifest and action disagree or lack evidence. The check establishes package identity only. Verify the proposed version separately. **Export JSON** retains the original evidence, including excluded text. The harness rejects upgrade recommendations for packages absent from the reviewed manifests.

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

In the remote routes (4 and 6) each scanner gets a scope and an execution receipt; unavailable tools do not count as completed scans.

## Review roles and skills

The [Computer audit skill](skills/cyberplexity-computer/SKILL.md) coordinates the general source review. Its [remote test runner](skills/cyberplexity-remote-test/SKILL.md) handles SAST and SCA execution and receipts; these are workflow stages, not separate empty skill stubs. The dedicated [threat-modeling skill](skills/threat-modeling/SKILL.md) guides actor, asset, role, boundary, flow, and invariant analysis. [Cryptography](skills/cryptography-review/SKILL.md), [game economics](skills/game-economics/SKILL.md), and [AWS configuration](skills/aws-configuration-audit/SKILL.md) are specialist packs selected from evidence or forced with `--section ID`. Use `--skip-section ID` to suppress one. All sections feed the same report and dashboard.

## Optional live validation

Breachloom requires a separate key and paid engagement. [Request access through the SignalRed pentest form](https://www.signalred.io/autonomous-pentest). The [handoff skill](skills/cyberplexity-report/SKILL.md#calling-breachloom) documents pentest, finding validation, and post-remediation retest modes. Keep live testing inside an approved scope; static hypotheses remain unverified until runtime evidence supports them.

Reports, credentials, caches, and build output stay outside Git. See [report structure](docs/report-structure.md) for the evidence model.
