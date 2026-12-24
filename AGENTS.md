# Working in Cyberplexity

Cyberplexity is a general-purpose security review harness from [SignalRed](https://www.signalred.io/). Keep source, skills, tests, and examples reusable across projects. Do not turn a past review into default prompts, method-name rules, path exceptions, findings, scores or test data. Use independently invented fixtures and derive report contents from the current evidence.

## Running a review for someone

When a user opens this repository in an agent and asks for a review of a repository, run the harness through its one entry point; do not re-implement its stages by hand.

```sh
python3 scripts/review.py TARGET [--where local|cloud] [options]
```

It fetches the source, runs the installed scanners, runs the release binary with every Perplexity tool and writes `reports/<project>/<name>.json`. `--where cloud` runs the same command in a Perplexity Computer cloud session and brings the report back. The [Perplexity CLI](https://github.com/perplexityai/perplexity) loads the full procedure from `.agents/skills/cyberplexity-review/SKILL.md`; other agents should read that file.

1. Build once with `cargo build --release` for local runs. Rebuild when `src/` is newer than `target/release/cyberplexity`.
2. Review committed source. A local folder is read as it is, including untracked and ignored files; pass `--clean-copy` or a URL with `--commit` when the checkout holds notes, earlier audit output or secrets. Tell the user which commit was reviewed.
3. Use the key the user means. Locally, use the explicit Perplexity env file if selected, otherwise a valid `PERPLEXITY_API_KEY` in the repository `.env` wins over the shell; on a quota or 401 error, compare the two before blaming billing. In the cloud the key is a credential the user saved with `perplexity computer credentials add --host api.perplexity.ai`. Never print a key or ask for one in chat.
4. Keep the default budgets (Full mode, 60 minutes, 6 waves) unless the user sets others, and say so. Harness options pass through as `--flag=value`. Add `--audit-validation=none` when live validation will happen elsewhere or the code is untrusted, so the run does not execute the target's own tests.
5. A full run takes about an hour. Run it in the background, check its log once early for API errors, and report waves, areas and candidates when asked.
6. Report what the JSON says: candidates by severity, areas sampled out of areas found, whether scanners ran, spend, and that source candidates are unverified. Then offer `python3 scripts/view_reports.py`.

For Breachloom validation follow `skills/cyberplexity-report/SKILL.md`: discover scope, target and identities first, relay each finding's `validation_step` and `source_audit.verification.missing_check`, preview before `--submit`, verify the stored audit, then import the results. Findings already in the project's register absorb matching new candidates as duplicates; check the register before launching and trace each duplicate verdict to the audit it came from.

## Skills and sections

The core skills in `skills/` cover planning, evidence interpretation, reporting, threat modeling, Perplexity Computer execution, and remote testing. The threat-modeling skill is attached to Agent threat-query planning and synthesis. The Computer skill tells a Computer session to run the whole harness in its sandbox. The remote-test skill's runner executes the available SAST and dependency scanners. Read the relevant `SKILL.md` before changing its workflow. Specialist packs currently cover cryptography, AWS configuration, web3 smart contracts, financial integrity (a source-audit lens for code that moves money, credits or points: value conservation, rounding direction, fees and repeatable net-gain paths, without assuming a business model), and AI, LLM and agent security (the model-delegation layer: untrusted content reaching a model, memory or tools and then authority, data or a sink, with artifact and deserialization loading, tool dispatch, and shared-dependency and transitive-advisory risk across the AI stack). Each pack has a `SKILL.md` and `section.json` with an ID, title, description, kind, and source signal terms. A manifest may also list `research_sites`: bare host names where that field publishes findings and documentation. When a pack is active its skill text is added to every source-audit wave and those sites become the default for the Agent's public research, so write the skill as audit guidance that stays true for any project of that kind.

To extend a pack, update its skill and manifest, then test selection, evidence grounding, and the report projection. To add a pack, create `skills/<id>/SKILL.md` and `skills/<id>/section.json`; register a new kind in `src/sections.rs` only if the existing `agent_source_signals` behavior cannot express it. Selection uses an Agent decision with source signal IDs, an automatic fallback when a decision is missing and signals span at least three files, or an explicit `--section ID`; `--skip-section ID` suppresses it. A keyword alone is a lead, not proof that the section applies. Offline runs activate specialists only when forced.

For questions about financial coverage and existing transaction records use the [financial reporting skill](.agents/skills/financial-reporting/SKILL.md). It works from existing evidence and is independent of the Web3 specialist.

The JSON report is the record. `section_selection` explains activation and `special_sections` holds specialist results. The shared dashboard in `ui/app.js` renders generic sections. Add optional widgets to that same dashboard when a specialist needs charts or tables; wire their assets through `src/dashboard.rs` and keep the generic view useful without them. `viewer/` selects JSON reports. Do not create a separate report template for a specialist.

## SignalRed Breachloom

[SignalRed Breachloom](https://www.signalred.io/autonomous-pentest) is the optional autonomous pentest platform for authorized live testing. Certified experts validate findings and sign its final report. Cyberplexity supplies source review context and keeps static hypotheses separate from deployed observations. Use the documented handoff and result workflows in `skills/cyberplexity-report/SKILL.md` and `scripts/breachloom.py`; discover approved scope and identities before launch, verify the created assessment, and import reported validation states without presenting them as Cyberplexity's own reproduction. Never launch live tests without an authorized target and scope.

## Publication and checks

- Never commit assessment reports, generated dashboards, scan output, caches, credentials, private source code, or customer identifiers. Use synthetic fixtures and reserved example domains in tests.
- Preserve evidence, uncertainty, coverage gaps, and validation state in reports. A source signal is not a confirmed vulnerability.
- Before committing, run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `bash scripts/test.sh`, `python3 -m unittest discover -s scripts -p 'test_*.py'`, and syntax checks for changed JavaScript files.
- Review `git diff --cached --name-only` and staged contents for generated files and private data. Keep the repository history free of both.
