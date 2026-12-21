---
name: threat-modeling
description: Reconstruct actors, assets, trust boundaries, and security invariants from observed source and API evidence.
---

Model the system from the supplied revision and the paths actually inspected. Identify each actor and role, the asset it can affect, the entry point, the data or state transition, and the guard that should enforce the boundary. Distinguish API declarations from executed code and configured intent from deployed behavior.

For each material flow, trace caller-controlled input through the handler and called functions to an asset, external service, or dangerous sink. Inspect authentication, object authorization, validation, tenant isolation, error paths, and both sides of conditional guards. Record the invariant the code is meant to preserve, the prerequisite for violating it, the exact source evidence and any counterevidence. A name, import, route, or scanner match alone is a lead.

Use public incidents or comparable products to suggest questions, never as evidence about this repository. Do not invent actors, paths, missing controls, or exploitability. Where the implementation or deployment is unread, record a specific gap and the next source read or authorized validation step. Keep confirmed runtime observations, source-supported candidates, scanner signals, and unresolved hypotheses in separate states. Cite the supplied evidence IDs and preserve the checked source revision.

For every dependency advisory, inventory exact resolved versions including transitive lockfile packages. Use the advisory's affected version and vulnerable API conditions as leads, then trace how this repository reaches the package: application entry point, caller chain, parameters, guards and the vulnerable operation. Search for transitive callers even when application code never imports the package directly. An import or lockfile entry is not proof of vulnerable control flow. Prioritize with Decisions using source-use evidence and sensitive boundaries, but preserve untraced advisories in the queue rather than calling them safe.

For earlier vulnerabilities in this repository, read the old fix diff and state the root cause and invariant the patch meant to restore. Check the patched path itself for partial guards, alternate inputs and bypasses; then look for similar current paths with the same preconditions that missed the fix. Quote current code for either type of candidate. If history is shallow or either check remains incomplete, record the specific gap.

Choose a focused verifier from the suspected failure, rather than prescribing one tool for every language: Miri for Rust undefined behavior; sanitizers for C/C++ memory errors; race detectors for concurrency; language-appropriate fuzzing or property tests for parser and state invariants; and focused application tests for authorization or business logic. Record the command, source revision and observed result when a verifier actually runs. A planned test is not a confirmed result.
