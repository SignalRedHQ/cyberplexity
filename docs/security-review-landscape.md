# AI code security review landscape (December 2026)

This is a product and output-structure comparison, not a performance ranking. Vendor statements about detection and false-positive rates require independent evaluation on the same repositories.

| Product | Primary job | Reporting pattern relevant to Cyberplexity |
| --- | --- | --- |
| [CodeRabbit Security](https://www.coderabbit.ai/blog/introducing-coderabbit-security) | Repository and PR security review | Maps entry points and trust boundaries, hunts candidates, independently verifies reachability and controls, then keeps evidence and remediation with the finding. Separates AI, PR, dependency and attack-surface views. |
| [Devin Security](https://devin.ai/security) | Code review, scanner triage and optional live validation | Deduplicated findings, validation state, priority, attack-chain narrative, remediation and review outcome. |
| [ZeroPath](https://zeropath.com/) | AI SAST and application security | Emphasizes exploitable paths and business logic context. |
| [Corgea](https://corgea.com/) | AI SAST plus SCA, IaC and remediation | Combines code, dependency, infrastructure and design-review signals in one developer-facing queue. |
| [DryRun Security](https://www.dryrun.security/faqs) | Contextual PR security review | Evaluates how a vulnerable dependency is used and whether advisory conditions apply. |
| [Aikido](https://www.aikido.dev/) | Broad application security platform | Keeps SAST, SCA, attack paths, runtime exposure and pentesting as separate evidence sources. |
| [XBOW](https://xbow.com/blog/introducing-the-xbow-public-api) | Autonomous pentesting | Publishes validated live findings and assessments; a downstream analogue to Breachloom rather than a code scanner. |

The useful shared structure is: executive summary, coverage and limitations, prioritized findings, per-finding source and location, validation status, reachability/impact evidence, next verification step, remediation, and supporting references. Cyberplexity's `security_review` follows that structure but leaves scanner results `unverified` and impact `not_established`. Breachloom handles live validation. A scanner's severity is retained separately from Cyberplexity's normalized label.

## Concrete demo and report observations

| Public example | What its screen or report shows | Design consequence here |
| --- | --- | --- |
| [Devin Security product demo](https://devin.ai/security) | An illustrative triage breakdown separates source, disposition and fix state. Its red-teaming example shows endpoint coverage and an ordered attack chain. The page labels its example counts as illustrative. | Keep scanner origin, validation state and remediation state separate. Show measured route or endpoint coverage only when the assessment supplies it. Preserve an ordered chain when runtime evidence supports one. |
| [CodeRabbit Security walkthrough](https://www.coderabbit.ai/blog/introducing-coderabbit-security) | The illustrated route-to-data example distinguishes authentication from object authorization. Its Map, Hunt, Verify, Fix sequence checks reachability and existing safeguards before publishing a finding. | Link entry, input, guard, asset and sink evidence to a hypothesis. Keep a source trace explicitly unverified until an independent check or runtime test supports the claim. |
| [XBOW findings screen and detail guide](https://docs.xbow.com/console/how-to/explore-and-fix-results/) | The screenshot shows vulnerability, informational and all tabs with filters and configurable columns. The detail view includes description, impact, mitigation, validated exploit steps and an agent trace; external work tracking is separate from finding status. | Provide a filterable dashboard and keep proof, reported status and repair tracking as different fields. The compact findings page should show the case first and let readers open supporting detail. |
| [XBOW report formats](https://docs.xbow.com/console/reference/reports/) | A fixed assessment snapshot can be rendered as an attestation, executive summary or full technical pentest report. | Render chat, executive, technical, dashboard and partner API projections from one versioned case file. Avoid putting exploit details into short audience views. |
| [Aikido live pentest demo](https://www.aikido.dev/blog/ai-pentesting-demo) and [report guide](https://help.aikido.dev/pentests/coverage-and-findings/pentest-reports) | The demo uses scope, identities, API specs, previous reports and live request traces; its report guide separates auditor, management and remediation views. | Keep source and API contracts as separate handoff artifacts, preserve authorized identities and URL, and distinguish live validation from static idea generation. |

These examples are product demonstrations and documentation, not independent measurements of detection quality. A report should put confirmed runtime results above static hypotheses, show repository areas below the finding, and label scanner advisories as unverified. Keep the full evidence in the JSON report.
