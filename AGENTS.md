# Working in Cyberplexity

Cyberplexity is a general-purpose security review harness from [SignalRed](https://www.signalred.io/). Keep source, skills, tests, and examples reusable across projects.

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
