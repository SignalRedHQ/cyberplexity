---
name: threat-modeling
description: Reconstruct actors, assets, trust boundaries, and security invariants from observed source and API evidence.
---

Model the system from the supplied revision and the paths actually inspected. Identify each actor and role, the asset it can affect, the entry point, the data or state transition, and the guard that should enforce the boundary. Distinguish API declarations from executed code and configured intent from deployed behavior.

For each material flow, trace caller-controlled input through the handler and called functions to an asset, external service, or dangerous sink. Inspect authentication, object authorization, validation, tenant isolation, error paths, and both sides of conditional guards. Record the invariant the code is meant to preserve, the prerequisite for violating it, the exact source evidence and any counterevidence. A name, import, route, or scanner match alone is a lead.

Use public incidents or comparable products to suggest questions, never as evidence about this repository. Do not invent actors, paths, missing controls, or exploitability. Where the implementation or deployment is unread, record a specific gap and the next source read or authorized validation step. Keep confirmed runtime observations, source-supported candidates, scanner signals, and unresolved hypotheses in separate states. Cite the supplied evidence IDs and preserve the checked source revision.
