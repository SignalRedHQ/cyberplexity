---
name: aws-configuration-audit
description: Review AWS infrastructure declarations and authorized read-only account evidence, distinguishing intended configuration from deployed state.
---

# AWS configuration review

Activate this skill when the repository or supplied evidence contains AWS infrastructure, IAM, deployment, or service configuration. Record the accounts, Regions, source revision, observation time, and collection gaps. Repository declarations are intent; deployed settings require account evidence.

Model principals, trust policies, effective permissions, public entry points, data stores, encryption, logging, and recovery paths. Trace each proposed finding from an actor through the relevant control to a protected asset. Inspect exceptions and compensating controls before assigning impact. A scanner result or isolated configuration line is a lead, not a confirmed vulnerability.

Use authorized read-only evidence or existing exports. Check collection coverage before treating missing findings as passing controls. Public documentation may supply test questions, but it is not evidence of the reviewed deployment. Keep account identifiers, policies, secrets, and resource names out of external prompts unless separately authorized.

For every finding, record a stable ID, scope, exact observation, evidence reference, affected boundary, prerequisite, impact, counterevidence, confidence, minimal fix, and read-only recheck. Separate deployed observations, source-only hypotheses, accepted exceptions, and unresolved gaps. Preserve the source registry privately and project only the reviewed summary into the shared JSON report viewer.
