# One security case file, four views

Research checked December 14, 2026. These observations come from public product screens and a sample report; they describe interface patterns, not independently verified product performance.

## What the actual examples show

| Example inspected | Visible pattern | Design decision |
| --- | --- | --- |
| [CodeRabbit finding screen](https://www.coderabbit.ai/content/assets/coderabbit-secure-deep-scan-open-source/product-vulnerability-found.jpg) | Severity, state, source location, CWE, reachability, exploitability, scan scope, a traced entry-to-sink path, tabs for details/runtime verification/activity. | Keep validation, lifecycle, classification, evidence path, and history as separate fields. A static finding has `not_tested` reachability until supported by evidence. |
| [CodeRabbit attack-surface map](https://www.coderabbit.ai/content/assets/coderabbit-secure-deep-scan-open-source/product-attack-surface-map.jpg) | Verified vs stale/unverified points, entry points, trust boundaries, access controls, sinks, and security configuration by submodule. | Build a coverage model from measured points, with a denominator and stale state. File parse counts are not a security verification percentage. |
| [Aikido sample pentest report](https://26076760.fs1.hubspotusercontent-eu1.net/hubfs/26076760/Aikido%20Pentest%20Sample%20Report.pdf) | Executive summary, severity distribution, one-line master findings table, detailed finding pages with description, business impact, reproduction, remediation, then scope/methodology and coverage appendices. | Use a compact index before case details. Technical proof belongs in a restricted detail/appendix view; context and limitations are part of the report, not footnotes. |
| [Aikido report options](https://help.aikido.dev/pentests/coverage-and-findings/pentest-reports) | Management, auditor, detailed, post-remediation, and attestation reports derive from the same assessment. | Project audience-specific views from one snapshot instead of maintaining multiple competing finding stores. |
| [XBOW reports](https://docs.xbow.com/console/reference/reports/) and [finding model](https://docs.xbow.com/console/reference/findings/) | Frozen report snapshots; asset-level finding identity separate from assessment detections; status and severity tracked independently; list API carries summaries, detail API carries proof; retest events can change status. | Keep stable finding IDs, per-run observations, immutable snapshots, and event history. A later retest is a new observation, not an edit to an old report. |
| [Aikido live demo recap](https://www.aikido.dev/blog/ai-pentesting-demo) | Live agent/browser activity, request traces, confirmed finding detail, reproduction steps, fix and retest loop. | Static hypotheses and live proof have distinct states. Breachloom can add proof and retest events without rewriting the static source record. |

## Canonical contract

`security_review` in Cyberplexity JSON is the source for every view. Version 2 includes:

- `snapshot`: project, generation time, assessment kind and unsigned integrity state. The exported file can be edited; a future service should store and hash immutable report revisions.
- `scope` and `coverage`: checked/parsed/unreadable source, imported scanner reports, and an explicit runtime state (`not_performed`, external validation in progress, or external validation completed).
- `risk_summary`: reported scanner severity counts; it does not claim validated risk.
- `findings[]`: stable ID from tool/rule/location; title, category, reported/normalized severity, validation state, lifecycle state, location, evidence records with source report, validation step, impact and remediation state.
- `research`: Perplexity analysis, suggestions and source references kept separate from scanner evidence. `targeted_refreshes` records explicit named-source queries, accepted Search URLs, Context page checks and errors added to an existing review without changing its findings. Optional `local_sources` stores a local retrieval query and scored excerpts with document path, SHA-256, page and chunk provenance. Both remain reference material, not finding proof.
- Optional `api_specs`: repository contract files and declared operations, authentication declarations and route-shape comparisons. The declaration may be stale.
- Optional `threat_model`: executed Semgrep query observations, partial role model, entry points, input and data access indicators, source-to-sink traces, trust boundary inferences and attack-vector candidates. The bundled queries seed common patterns; an Agent review records its investigation gaps and can run two focused local query passes, using the first pass matches to select the second (up to eight generated queries total). An explicit repository-tools option lets the Agent list, search and read bounded local source windows before planning queries; the resulting leads are marked unverified and cannot serve as finding IDs. Route audit cases link contract operations to route shape and associate guards, inputs, sinks and SAST leads only when their locations or explicit flow steps fall inside a matched or uniquely resolved same-file handler span. Each case states unknowns and test ideas; these location links do not prove a signal is reachable from that operation or that a guard dominates a sink. Agent-generated invariants and ideas cite observed IDs and remain hypotheses.
- A Full campaign records dependency counts, matching advisory IDs, available advisory details and source references under `security_review.perplexity_audit.supply_chain_review`. The lists of excluded packages and unresolved declarations are bounded. Use their counts for totals. With `use_site_read_basis=recorded_line_spans`, the import coverage count requires every recorded direct import line to fall within a recorded read range. Older counts reflect files opened. Neither measure establishes runtime reachability.
- `historical_fix_review` records commit metadata, diff excerpts and history collection limits. Treat snapshots containing excerpts as source data. A `complete` collection status describes the Git history query. The `fixes_source_reviewed` count includes commits with at least one source review in `lead_reviews[]`. New snapshots count the two checks separately. The count for both includes checks recorded across different passes over the same commit. Each commit counts once. Missing fields in older reports mean the separate totals are unavailable.
- With explicit Agent code context, `threat_model.shared_code_context` records the number and size of source excerpts sent to Perplexity. The raw excerpts are not written to the snapshot or API trace; Agent-generated observations remain in `agent_analysis` with evidence IDs.
- With repository tools, `threat_model.source_trace` records a separate bounded source investigation for up to four attack ideas. Its cited line quotes are checked against the selected checkout, and it records rejected references and tool usage. `candidate_bypass`, `guard_observed` and `unresolved` are source interpretations; none is a runtime verdict. A focused trace can replace one idea without discarding the other trace records.
- Optional `breachloom_validation`: read-only import of the external audit's reported status and finding states. Exact `C-*` and `S-*` IDs in finding attributes link live findings to static leads; unlinked findings remain visible. Importing a status never rewrites the original static case or scanner evidence.
- `next_actions` and `limitations`.

The current lifecycle fields are an initial snapshot, not a mutable workflow. Cross-tool deduplication, code-path graphs, verified risk scoring, owner assignment, and event history need real evidence and persistence before they can be populated. Stable IDs can change if a finding moves in code; a future matching layer should link moves without silently merging distinct weaknesses.

## Projection rules

| Surface | Shape | Detail policy |
| --- | --- | --- |
| Standalone technical report | `python3 scripts/security_views.py review.json --format technical` | Summary → scope/coverage → selected contract, route, input, sink and case evidence with omitted counts → source traces → finding index and detail → optional local research excerpts → limitations. Full inventories remain in JSON and dashboard. No invented exploit steps. |
| Executive/third-party report | `--format executive` | Summary, reported severities, short queue and next actions. Omits scanner messages, source excerpts and reproduction details. Avoid an attestation claim because Cyberplexity did not perform a pentest. |
| Interactive dashboard | Embedded snapshot under Security review | Filterable queue with detail on demand. Show static validation and evidence next to the case, not as a single severity badge. Later add source-to-sink and coverage maps only when measured. |
| Partner API | `--format partner` yields canonical JSON | List responses should carry ID/title/status/severity/location; detail responses carry evidence and validation. Freeze the returned snapshot and version its schema. Breachloom's normal API receives separate review, registry, API contract and optional source artifacts, plus focused launch instructions; a read-only result export can be imported into a new Cyberplexity snapshot. |
| Native Perplexity chat | `--format chat` | A short top-five queue with stable IDs, a validation action, and an explicit unverified label. The complete case file remains accessible as an artifact; chat text is a projection, not a new source of truth. |

Do not mix audience visibility with validation state. A management view can hide exploit detail without changing a case's status. Conversely, a polished technical report must not elevate scanner output to confirmed exploitation. The snapshot records exactly what this harness observed; Breachloom's live testing creates separate evidence.

## Conditions and review history

The finding dialog and technical report show **Holds if** from `holds_if` or existing `preconditions`. A prerequisite alone does not establish whether a deployment meets it.

**Questions for owners** groups identical questions and keeps the associated record IDs. A source record can supply `owner_question` (text) or `owner_questions` (a list of strings). Otherwise an explicit `holds_if` prompts for confirmation, or an unresolved record can supply a question in `verification.missing_check` appears verbatim. Ordinary preconditions do not create owner tasks. The executive view shows the count and chat previews up to three questions.

**Review history** shows the recorded source challenge and final review separately. Across runs, records must match on both ID and title. Run numbers follow report order. Matching ledger hashes or inventory response IDs identify repeated imports. Revision labels distinguish commits and snapshots when available. Separate runs do not establish reviewer independence. Rejections after a supported challenge retain both reasons in a separate section. Partner JSON retains the original records.

## Prior reports and comparison coverage

The coverage view in `scripts/report_query.py` includes `comparison_evidence` for the primary run and separately for each source addendum. It counts only saved evidence.

- **Scanner imports.** `scanner_triage` reports the number scored by Decider. Source dismissals are separate. A score alone does not resolve an import.
- **Earlier fixes.** History collection and source checks are separate. A check of one diff cannot establish patch completeness.
- **Issue tracker.** Recorded requests, successful responses and supported candidates with tracker references are separate counts. A public estimate alone does not establish a tracker lookup or a confirmed duplicate.
- **Comparable projects.** The view counts structured `analog_hypotheses` and `analogy_leads` separately. Zero means no entries in those fields. A mention in free text is not counted. When present, `cross_project_equivalence` records individual assessments and the number of distinct areas assessed. A recorded match is a review judgment and does not establish a confirmed finding.

The dashboard and technical report show estimates only for completed public checks with a numeric score in range. The two legacy impact counters for public matches split scored records at 0.5. Both are estimates. Missing, invalid or partial results now count under `supported_without_public_estimate`. Older summaries may have counted missing results as low scores.

Records already marked `duplicate_candidate` stay in the snapshot, the dashboard archive and individual record queries. They do not count toward the open queue. A public match score alone never removes an item.
