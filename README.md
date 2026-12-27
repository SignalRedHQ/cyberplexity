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
| [Computer](https://www.perplexity.ai/computer) and the [Perplexity CLI](https://github.com/perplexityai/perplexity) | Run the whole harness server-side in a cloud sandbox with a vault-held key, and drive reviews from the terminal in plain language. |

Perplexity Agent and Orchestrator are analysis teammates, not a red team service, they refuse pentesting requests. Source review also cannot establish behavior on a deployed system.

[SignalRed Breachloom](https://www.signalred.io/autonomous-pentest) is an optional paid service built for authorized black box and gray box testing of complex applications and APIs. It tracks coverage from captured evidence, reports gaps, independently validates findings, and adds expert review.
Cyberplexity gives Breachloom a deeper white box starting point: architecture, roles, data flows, source evidence, and testable attack hypotheses. Breachloom's live results can then be imported into the same report without relabeling static leads as proof.

## Dashboard tour

These screenshots show earlier reviews. Their findings, paths and usage numbers are illustrations only. The dashboard reads those values from the selected report.

[**Workflow**](assets/workflow.png) · [Live progress](assets/live-progress.png) · [Risk register](assets/risk-register.png) · [Language coverage](assets/language-coverage.png) · [API usage](assets/api-usage.png)

[![Workflow overview showing source coverage and calls to each Perplexity tool](assets/workflow.png)](assets/workflow.png)

**Live progress** · Track the current wave, elapsed time, last active tool, and reported spend while the review runs.

[![Intermediate report showing wave progress, a checkpoint, and API calls still awaiting pricing](assets/live-progress.png)](assets/live-progress.png)

**Risk register** · Scan findings by severity and check which ones still need validation.

[![Risk register with severity and validation status for each source lead](assets/risk-register.png)](assets/risk-register.png)

| **Language coverage** | **API usage** |
| :--- | :--- |
| See how many files were checked in each language. | Compare call volume and recorded cost by tool. |
| [![Checked files and coverage gaps by language](assets/language-coverage.png)](assets/language-coverage.png) | [![Perplexity API calls and charges by component](assets/api-usage.png)](assets/api-usage.png) |

## Quick start

A review is one command. It fetches the source, runs the scanners that are installed, runs the harness with all six Perplexity tools and writes one JSON report:

```bash
python3 scripts/review.py https://github.com/OWNER/REPO
```

The only choice is where that command runs.

| | Local | Server-side |
| --- | --- | --- |
| Where the checkout, scanners and harness run | Your computer | A [Perplexity Computer](https://www.perplexity.ai/computer) cloud session |
| Add to the command | nothing (`--where local`) | `--where cloud` |
| Perplexity API key | `PERPLEXITY_API_KEY` or `.env` | A credential saved in your Perplexity vault; the sandbox never holds it |
| You need | Rust, Python 3.11+, and Semgrep for threat analysis | The [Perplexity CLI](https://github.com/perplexityai/perplexity), signed in |
| Source it can read | Any folder or URL you can reach | Commits already pushed to a Git remote |
| Result | `reports/<project>/<name>.json` | The same file, brought back to `reports/<project>/` |

Local and cloud reviews use the same Cyberplexity runner, support all six Perplexity tools, and produce the same JSON report format. Coverage can vary with scanner availability, API responses, and model output. In either mode, [Breachloom](#optional-live-validation) performs optional live validation on SignalRed’s infrastructure.

### Run locally

```bash
cp .env.example .env
chmod 600 .env          # then replace the PERPLEXITY_API_KEY placeholder
cargo build --release
python3 scripts/review.py /path/to/checkout      # or a repository URL
```

Local runs use `PERPLEXITY_API_KEY` from the Cyberplexity `.env` first and fall back to the shell if the file has no valid key. A local `--perplexity-env-file=PATH` takes priority and must contain a valid key. Key files must be UTF-8 and at most 64 KiB. `.env` is ignored by Git.

### Run server-side on Perplexity

```bash
curl -fsSL https://releases.perplexity.ai/install.sh | sh    # the Perplexity CLI, once
perplexity login
perplexity computer credentials add --host api.perplexity.ai # paste your API key at the hidden prompt, once
python3 scripts/review.py https://github.com/OWNER/REPO --where cloud
```

The script starts a Computer session in Perplexity Cloud, which clones this harness at your current commit, installs Rust and Semgrep in its sandbox, builds, and runs the same `scripts/review.py` there. When it ends, the report and its log are saved to `reports/<project>/` here, and the session link is printed so you can ask follow-up questions in that thread.

- **The key stays in the vault.** Inside the sandbox a small forwarder runs behind `pplx credentials run`, and the review reaches `api.perplexity.ai` through it. Neither the review nor the Computer agent sees the key.
- **Source is fetched by Git.** For a local folder the script sends its remote URL and current commit, so push first; uncommitted and unpushed work never leaves your computer. A private repository needs Computer's GitHub connector.
- **Computer is the operator, not the reviewer.** Its instructions are to run the script and return the file. The findings come from the harness, exactly as they do locally.
- It spends Computer credits for the session and API credits for the review. See [Running in Perplexity Cloud](docs/perplexity-computer.md) for how it works, limits and troubleshooting.

### Options, the same in both places

| Option | Meaning |
| --- | --- |
| `--mode full` | `full` (default) uses every Perplexity tool and runs the source audit. `agent`, `online` and `decider` use fewer; `offline` makes no Perplexity calls and needs no key. |
| `--audit-max-waves=6` | Source-audit waves; each wave takes one security lens. `0` continues until another budget ends it. |
| `--audit-max-minutes=60` | Time budget for the source audit. A run that reaches a budget pauses with partial coverage and says so. |
| `--audit-max-usd=20` | Stop new Perplexity API requests at $20 of known spend. A resumed campaign counts its baseline and previously recorded charges. Use `0` to block API requests. |
| `--audit-areas-per-wave=12` | Source areas audited in a wave. |
| `--audit-model=MODEL`, `--audit-scout-model=MODEL`, `--audit-final-model=MODEL` | Choose the challenge, discovery and final-review models. Discovery defaults to `anthropic/claude-haiku-5-5`; challenge and final review default to `openai/gpt-6-luna`; a stronger model can be used only for the last significance review. A discovery request whose input would cross Haiku's 100k-token price tier (where Haiku costs $0.50/$2.50 per million instead of $0.10/$0.50) switches to the main model for that pass, because the main model is cheaper above that line and reads the prompt cache there. |
| `--audit-validation=auto` | What may check a candidate after each wave. `auto` and `local` can run the reviewed project's own tests where the review runs; `none` never executes project code; `breachloom` hands off to [Breachloom](#optional-live-validation). |
| `--instructions "..."` | Additional instructions, sent to Perplexity as the audit brief. |
| `--commit SHA`, `--subdir PATH`, `--clean-copy` | Pin a URL target to a commit, review one subfolder, or review a fresh clone of a local folder's commit instead of its working files. |
| `--no-scan`, `--no-codeql`, `--codeql-eligible` | Skip all scanner subprocesses, skip only CodeQL, or confirm CodeQL use rights for other licensed source. Public GitHub repositories with a recognized open-source license are checked automatically and CodeQL runs by default. A Full campaign still inventories dependencies and old fixes. |
| `--project NAME`, `--name NAME` | Where the report goes: `reports/<project>/<name>.json`. |

The viewer exposes **Perplexity spend limit (USD)** next to the time and wave limits. The cutoff uses reported prices and available estimates. In-flight requests and calls without a price can put the final bill over the limit. Computer session credits and third-party charges are separate. A spend pause appears as `paused_spend_budget` in the report.

Every other harness option passes through unchanged, written as `--flag=value`. Run `target/release/cyberplexity --help` for the full list. Options that name a file on your computer (imported scanner reports, a saved plan) apply to local runs.

- A local folder is read as it is, including untracked and ignored files. Use `--clean-copy` if the working copy holds notes or secrets.
- The scanner step runs npm, pnpm and cargo audits, Semgrep's smart-contract rules where there is on-chain code, Snyk with `SNYK_TOKEN`, and CodeQL by default on verified public GitHub open-source code. For other source with [CodeQL use rights](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli), use `--codeql-eligible`. CodeQL confirmation applies to one review. Use `--no-codeql` to disable CodeQL for that review or set `CYBERPLEXITY_CODEQL_DISABLED=1` in the launcher environment to disable it across reviews. Anything it cannot run is recorded as a gap, never as a clean scan.
- To research comparable public products, add `--project-description="<public project role>"`. That text is sent to Perplexity.

### Ways to start it

These are front ends to the same command, not different reviews.

- **Perplexity CLI.** Open this repository with [`perplexity`](https://github.com/perplexityai/perplexity) and ask, for example, "review github.com/OWNER/REPO, three waves, in the cloud". It loads the [review skill](.agents/skills/cyberplexity-review/SKILL.md) from this repository and runs `scripts/review.py` for you. Other coding agents can follow [AGENTS.md](AGENTS.md) to do the same.
- **Viewer.** `python3 scripts/view_reports.py`, open `http://127.0.0.1:8765/`, choose **New project**, then **Run review**. The form has a **Where it runs** choice, shows every option under **Advanced options**, says where the key comes from and what will be sent to Perplexity, follows progress and can stop a run it started. It listens on localhost only and runs one review per project at a time.
- **Terminal.** The command above. It prints the report path when it ends.

Reports from either place appear in the viewer. It accepts schema 8 files under `reports/<project>/` ending in `.json` or `.json.gz` up to 64 MiB after decompression by default. The viewer lists oversized files separately. For larger reports, run `python3 scripts/view_reports.py --max-report-mib 256`. The same per-file limit applies to live checkpoints.

For optional Breachloom access set `BREACHLOOM_API_URL` and either `BREACHLOOM_API_KEY` or `BREACHLOOM_TOKEN` in `.env` for local runs, or save a credential for the Breachloom host in your Perplexity vault for cloud runs.

## Reading the report

To open a saved report without a server, export a self-contained HTML file.

```sh
python3 scripts/render_report_html.py --report reports/example/review.json.gz --output review.html
```

The exporter accepts `.json` and `.json.gz`. Its default limit is 128 MiB after decompression. Use `--max-report-mib` to change it. Treat the HTML as private because it contains the report data.

Review plan groups unsupported version changes under **Excluded advice** when the referenced package, manifest and action disagree or lack evidence. The check establishes package identity only. Verify the proposed version separately. **Export JSON** retains the original evidence, including excluded text. The harness rejects upgrade recommendations for packages absent from the reviewed manifests.

### How a source-audit wave uses Perplexity

Full mode runs the source audit in waves, one security lens per wave. Each wave builds context before the Agent reads any code, in this order:

1. **Index.** Embeddings index the checkout and its documentation once; the vectors are cached by content hash under `~/.cache/cyberplexity/audit-index/` and reused across waves and runs.
2. **Read the docs.** The project's own documentation is searched for its security model, and the main model summarizes who is trusted, what is intended by design and what is out of scope. That summary is part of every audit prompt and of the Decisions triage; the challenge and the final review get the documentation passages closest to each candidate. Like the dependency advisories and Semgrep plans below, it is saved per checkout, so a resumed campaign does not pay for it again.
3. **Review dependencies and old fixes.** Before the first wave, the harness queries [OSV's package-and-version API](https://google.github.io/osv.dev/post-v1-querybatch/) for every exact registry version in the supported manifests, including transitive lockfile entries and paginated results; local workspace packages are excluded. It fetches advisory conditions for the highest-use leads (`CYBERPLEXITY_ADVISORY_DETAIL_LIMIT=120` by default; `0` removes that detail cap). npm, pnpm, cargo and optional Snyk scanners provide independent package checks. It locates direct imports and follows Cargo/npm lockfile edges back to imported parent packages, uses Decisions to order the leads, and prioritizes those areas. A dependency edge or import is evidence of use, not proof that the vulnerable function or attacker path is reachable. Unresolved version constraints, unparsed lockfiles, missing scanner results, omitted advisory details and incomplete OSV queries stay visible as coverage gaps. It also reads security-related commits from the checkout's Git history and saves their diffs (`CYBERPLEXITY_HISTORICAL_FIX_LIMIT=30` by default). For a public GitHub checkout, Search and Context look for prior advisory and patch references that can identify additional commits. A shallow or truncated history is marked partial. The Agent receives relevant diffs and is asked to review both the patched path and similar paths. A recorded source check does not establish that both were covered. Reports can contain excerpts of historical source, including deleted lines.
4. **Collect and rank leads.** The scout model plans Semgrep patterns for the lens and the harness runs them. Decisions scores the areas (the 480 with the strongest leads on a very large checkout) using semantic, pattern, scanner, dependency-use and historical-fix signals. Areas it rates very unlikely are skipped and listed in the report.
5. **Audit.** Areas run in parallel, unseen areas before any revisit. Tool rounds go to the Orchestrator Responses endpoint, which caches the growing conversation prefix: the code and instructions a tool round re-sends are read from cache instead of billed as fresh input. Before any tool round the harness gives the agent a stable bundle of the area's own source (whole files, ranked sample first, up to 4,000 lines) inside that cached prefix. The same area gets the same bundle on every wave, so a revisit does not re-buy its code; files past the line budget and callers outside the area stay available through the read, semantic and Semgrep tools. A smaller model does discovery by default, and discovery, challenge and final review can be assigned different models. A second pass runs only when it has something new to read: an unread file of the area, or code Embeddings matches to an open question. It traces advisory matches through actual callers and guards, and checks historical security fixes for incomplete repairs and similar paths when those leads apply. The Agent can search code by meaning, jump to the matching part of a file, run its own Semgrep pattern, query the documentation, and research public sources with its own queries and sites (one batched Search, then Context).
6. **Triage.** A candidate whose quotes did not match code that was read gets one cheap request to re-quote it from the files it opened. Each candidate is then deduplicated (Decisions for candidates citing the same code, Embeddings for restatements elsewhere). Decisions then reads the quoted code, and a claim the code plainly does not show ends there. With the project's documents it scores whether the behavior is documented as intended, and ends the candidate by itself only when all but certain; otherwise the challenge decides with the same documents.
7. **Challenge.** Surviving candidates of one area are challenged together by the main model, which must try to disprove each one and give a design-intent verdict; a by-design verdict counts only when it cites a project document that exists or a page it was shown. A verdict from one challenge can be revisited by the following wave only. Behavior documented as intended is rejected; code that breaks a documented guarantee is marked as such.
8. **Public check and final review.** Only candidates the challenge supported are looked up on the public web (Search, then Context) and in the project's own tracker, and Decisions scores whether each is already known. They then get a last significance review, three to a request, without sight of the earlier verdict: what does the attacker gain that the project's trust model does not already give, does the documentation or a public page call it intended, and does any code refuse the configuration it needs? For that last question the harness finds code where the switch that enables the affected surface meets the control said to be missing, in any language. It runs before any runtime validation.
9. **Combine.** The Orchestrator proposes attack chains from the supported candidates only.

The report records spend per tool, what each contributed and the documented security model under `security_review.perplexity_audit`. Discovery defaults to `anthropic/claude-haiku-5-5` and the challenge and final review to `openai/gpt-6-luna`; `--audit-scout-model` and `--audit-final-model` can move either stage. Haiku is cheaper for discovery while a request stays under its 100k-token price tier. Above 100k tokens Haiku's rate is 5x ($0.50/$2.50 per million instead of $0.10/$0.50), and its Orchestrator requests did not read the prompt cache; a discovery request that would cross that tier therefore switches to the main model for the pass, where gpt-6-luna costs $0.10/$0.50 up to 272k and reads the cache. Set `CYBERPLEXITY_TIER_GUARD=0` to measure the switch against no switch. Use `--audit-perplexity-tools` to turn stages off (`none` restores the plain Agent loop, `-search` drops one) and `--audit-parallel-areas` for concurrency.

Public lookups happen only when the audited folder is the root of a checkout whose origin is a public GitHub repository; a project with no public identity is never searched for. For such a project the candidate's one-line title and the first 140 characters of its violating condition go to Perplexity Search with the repository name, and that repository's issues and pull requests are searched for names taken from the cited code (identifiers on the cited line, enclosing function and class names, the file name; never the candidate's text), because web search indexes trackers late. Two lookups do not depend on that identity: the OSV exact-version review, which sends package names and versions to OSV, and the Agent's own `research_public_sources` tool, whose queries the model writes. Set `GITHUB_TOKEN` to lift the anonymous tracker rate limit; remove `search` from the Perplexity tool list to disable Perplexity web lookups. The OSV and local Git-history stages remain part of a Full campaign.

`python3 scripts/audit_benchmark.py` measures the workflow on the seeded fixture in `benchmarks/`, or on any checkout with `--project`. On the fixture's 13 seeded flaws, one wave, two passes, 14 tool calls and a 5-minute cap gave (December 2026):

| Configuration | Seeded flaws found (of 13) | Supported candidates | Decoys or other false supports | Spend | Wall time |
| --- | --- | --- | --- | --- | --- |
| Current default: haiku discovery, gpt-6-luna challenge, area preload, research cap | 11 | 14 | 0 | $0.19 | 5.7 min |
| Ablation: gpt-6-luna discovery, gpt-6-luna challenge, area preload, research cap | 11 | 10 | 0 | $0.23 | 4.1 min |
| Ablation: gpt-6-luna discovery, no research cap | 9 | 9 | 0 | $0.24 | 5.5 min |
| Ablation: gpt-6-luna discovery, no area preload | 8 | 8 | 0 | $0.22 | 5.1 min |
| Ablation: gpt-6-luna discovery, gpt-6.1-sol challenge | 3 | 3 | 0 | $0.52 | 5.3 min |
| Agent loop only (`--perplexity-tools none`), earlier single run at the default budget | 12 | 43 | 6 | $3.04 | 17 min |

The first five rows use the same fixture, baseline and budgets; only the stated lever changes. On this small fixture haiku discovery is cheaper ($0.19 against $0.23) at the same recall; the tier guard only matters once a discovery request crosses 100k tokens. Each missed seeded flaw was seen and left unresolved because a challenge did not finish inside the cap, not because the area was never read. Supported candidates include repeats of one flaw; the recall column counts unique seeded flaws. The plain-loop row is an earlier run with a much larger budget and one area at a time, kept only to show the cost and false-positive difference, not as an equal-budget comparison. On this fixture the cached Responses loop keeps about two thirds of input in cache reads, the research cap cut web research to two calls for a whole wave, and the smaller challenge models cost less and supported more than gpt-6.1-sol. A fixture this small says little about yield on a large codebase: there, expect most waves to end with every candidate rejected.

## Review roles and skills

The [review skill](.agents/skills/cyberplexity-review/SKILL.md) tells the Perplexity CLI how to run a review, and the [Computer skill](skills/cyberplexity-computer/SKILL.md) tells a Computer session to run the whole harness in its sandbox. The [remote test runner](skills/cyberplexity-remote-test/SKILL.md) handles SAST and SCA execution and receipts. The dedicated [threat-modeling skill](skills/threat-modeling/SKILL.md) guides actor, asset, role, boundary, flow, and invariant analysis. [Cryptography](skills/cryptography-review/SKILL.md), [AWS configuration](skills/aws-configuration-audit/SKILL.md), [web3 and smart contracts](skills/web3-security/SKILL.md) and [financial integrity](skills/financial-integrity/SKILL.md) are specialist packs selected from evidence or forced with `--section ID`. Use `--skip-section ID` to suppress one. All sections feed the same report and dashboard. The financial-integrity pack is a source-audit lens for code that moves money, credits or points: it looks for value not being conserved — amounts credited that exceed amounts debited, rounding that favors the caller, fees or margins that round away, and repeatable net-gain paths — without assuming any business model or rounding convention. The financial reporting skill reconciles recorded transactions in an existing report. If the selection agent has no decision for a pack, automatic selection can fall back to matching signals from at least three distinct files. The report records the selection method.

An active pack also steers the source audit: its guidance joins every wave's instructions, and the sites its manifest lists under `research_sites` are searched when the Agent researches without naming a site. The web3 pack covers Solidity, Vyper, Cairo, Move and on-chain Rust (Solana, CosmWasm). It points research at published audit findings ([Solodit](https://solodit.cyfrin.io), the Immunefi, Sherlock and Spearbit report repositories on GitHub) and at the Solidity and Solana documentation, RareSkills and Cyfrin Updraft. For such a project the scanner step also runs the [Decurity smart-contract Semgrep rules](https://github.com/Decurity/semgrep-smart-contracts), fetched into `.cache/tools/` on first use; set `CYBERPLEXITY_SMART_CONTRACT_RULES` to a local copy to avoid the fetch. Its INFO-severity rules fire on ordinary code and are dropped from the import by default; set `CYBERPLEXITY_SMART_CONTRACT_INFO=1` to keep them.

### Financial reporting

The [financial reporting skill](.agents/skills/financial-reporting/SKILL.md) summarizes financial coverage in a saved report. It can also reconcile transaction records you already have. Ask your agent to summarize what the report establishes about payments and settlement, including missing evidence. It needs no list of games or custom payout tables. This skill works after a review and stays separate from the Web3 specialist.

New reports omit the game economics section. Remove `--game`, `--game-economy`, `--public-economy-evidence`, `--economy-refresh-from-report` and references to the old `game-economics` pack from saved commands. The viewer still displays previously saved calculations. No new expected returns are calculated from application code.

## Optional live validation

Breachloom requires a separate key and paid engagement. [Request access through the SignalRed pentest form](https://www.signalred.io/autonomous-pentest). The [handoff skill](skills/cyberplexity-report/SKILL.md#calling-breachloom) documents pentest, finding validation, and post-remediation retest modes. Keep live testing inside an approved scope; static hypotheses remain unverified until runtime evidence supports them.

Reports, credentials, caches, and build output stay outside Git. See [report structure](docs/report-structure.md) for the evidence model.
