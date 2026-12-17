---
name: cryptography-review
description: Review source evidence for cryptographic implementation and configuration risks.
---
Trace algorithm choice, key source and lifetime, nonce or IV generation, randomness, signature verification, password hashing, token protection, and TLS trust boundaries only where the supplied source supports them. A symbol name or import alone does not establish a vulnerability. Distinguish application cryptography from routine library calls, test fixtures and documentation. Cite supplied evidence IDs for every check and name a concrete validation step. Put unread code and deployment-dependent properties in gaps. Return the requested JSON only.
