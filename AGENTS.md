# Working in Cyberplexity

Cyberplexity is a general-purpose security review harness from [SignalRed](https://www.signalred.io/). Keep source, skills, tests, and examples reusable across projects.

## Running a review for someone

When a user opens this repository in a coding agent and asks for a review of a repository, run the local harness; do not re-implement its stages by hand. The README's "Choose how to run" table lists the other routes.

1. Build once with `cargo build --release`. Rebuild when `src/` is newer than `target/release/cyberplexity`.
2. Review committed source. The harness reads every file under the folder it is given, including untracked and ignored ones. If the checkout holds local notes, earlier audit output or secrets, clone the wanted commit to a temporary folder and review that. Tell the user which commit was reviewed.
3. Use the key the user means. A `PERPLEXITY_API_KEY` already in the environment wins over the repository `.env`; pass `--perplexity-env-file .env` to use the file. On a quota or 401 error, compare the two keys before blaming billing.
4. Write to `reports/<project>/<name>.json` and keep stderr beside it. Default to `--full --threat-analysis`. Keep the default budgets (60 minutes, 6 waves) unless the user sets others, and say so. Add `--audit-validation none` when live validation will happen elsewhere, so the run does not execute the target's own tests.
5. A full run takes about an hour. Run it in the background, check its stderr once early for API errors, and report waves, areas and candidates when asked.
6. Report what the JSON says: candidates by severity, areas sampled out of areas found, whether scanners ran, spend, and that source candidates are unverified. Then offer `python3 scripts/view_reports.py`.

The command line imports scanner reports and does not run dependency scanners itself. `python3 scripts/view_scan.py CHECKOUT OUTPUT_DIRECTORY` runs the ones installed here and writes the import flags to `OUTPUT_DIRECTORY/scan.json`; the viewer's **Run review** does both steps.

For Breachloom validation follow `skills/cyberplexity-report/SKILL.md`: discover scope, target and identities first, relay each finding's `validation_step` and `source_audit.verification.missing_check`, preview before `--submit`, verify the stored audit, then import the results. Findings already in the project's register absorb matching new candidates as duplicates; check the register before launching and trace each duplicate verdict to the audit it came from.

## Skills and sections

The core skills in `skills/` cover planning, evidence interpretation, reporting, threat modeling, Perplexity Computer execution, and remote testing. The threat-modeling skill is attached to Agent threat-query planning and synthesis; the Computer skill applies it during source-audit waves. The remote-test skill runs the available SAST and dependency scanners. Read the relevant `SKILL.md` before changing its workflow. Specialist packs currently cover game economics, cryptography, and AWS configuration. Each pack has a `SKILL.md` and `section.json` with an ID, title, description, kind, and source signal terms.

To extend a pack, update its skill and manifest, then test selection, evidence grounding, and the report projection. To add a pack, create `skills/<id>/SKILL.md` and `skills/<id>/section.json`; register a new kind in `src/sections.rs` only if the existing `agent_source_signals` behavior cannot express it. Selection requires source signal IDs and an Agent decision, or an explicit `--section ID`; `--skip-section ID` suppresses it. A keyword alone is a lead, not proof that the section applies. Offline runs activate specialists only when forced.

The JSON report is the record. `section_selection` explains activation; `special_sections` holds generic specialist results, while dedicated data models such as `game_economy` may add structured calculations. The shared dashboard in `ui/app.js` renders generic sections. Add optional widgets to that same dashboard when a specialist needs charts or tables; wire their assets through `src/dashboard.rs` and keep the generic view useful without them. `viewer/` selects JSON reports. Do not create a separate report template for a specialist.

## SignalRed Breachloom

[SignalRed Breachloom](https://www.signalred.io/autonomous-pentest) is the optional autonomous pentest platform for authorized live testing. Certified experts validate findings and sign its final report. Cyberplexity supplies source review context and keeps static hypotheses separate from deployed observations. Use the documented handoff and result workflows in `skills/cyberplexity-report/SKILL.md` and `scripts/breachloom.py`; discover approved scope and identities before launch, verify the created assessment, and import reported validation states without presenting them as Cyberplexity's own reproduction. Never launch live tests without an authorized target and scope.

## Publication and checks

- Never commit assessment reports, generated dashboards, scan output, caches, credentials, private source code, or customer identifiers. Use synthetic fixtures and reserved example domains in tests.
- Preserve evidence, uncertainty, coverage gaps, and validation state in reports. A source signal is not a confirmed vulnerability.
- Before committing, run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `bash scripts/test.sh`, `python3 -m unittest discover -s scripts -p 'test_*.py'`, and syntax checks for changed JavaScript files.
- Review `git diff --cached --name-only` and staged contents for generated files and private data. Keep the repository history free of both.
