---
name: web3-security
description: Audit smart contracts and on-chain programs for loss of funds, broken access control and broken protocol invariants, using public audit findings and platform documentation as reference.
---

# Web3 and smart contract security

Audit on-chain code the way a contest auditor does: find a sequence of transactions that an unprivileged or semi-trusted party can send to take value, freeze value, or break an accounting rule the protocol depends on. A pattern match is a lead. A finding names the caller, the call sequence, the state before and after, and what is lost.

## Model before hunting

1. **Actors and trust.** List who can call what: anyone, token holders, liquidity providers, keepers, liquidators, relayers, governance, owner or admin, upgrade authority. Read the project's README, docs and any "known issues" or "trust assumptions" list first. An owner doing what the documentation says the owner may do is not a finding; an admin power that exceeds what is documented, or that anyone can reach, is.
2. **Assets and invariants.** Write the rules the code must keep: total shares against total assets, sum of balances against the token balance held, collateral against debt, one claim per entitlement, nonces used once, a message executed once. Each candidate must say which rule breaks.
3. **External surface.** Every external or public function, instruction handler or entry point, and every call that leaves the program: token transfers, hooks and callbacks, oracles, bridges, other programs.

## What to trace

- **Access control and initialization.** Missing or wrong caller checks; initializers that can be called twice or by anyone; unprotected upgrade or implementation functions; `tx.origin` used for authorization; role changes without a two-step or delay where the docs promise one.
- **Reentrancy and call ordering.** State written after an external call; cross-function and read-only reentrancy through views that other contracts price from; token hooks (ERC-777, ERC-721 and ERC-1155 receivers) and native-value callbacks.
- **Accounting and arithmetic.** Rounding direction that favors the caller; division before multiplication; first-depositor or donation inflation of share price; fee-on-transfer and rebasing tokens credited at the requested amount; decimals mismatches; unchecked blocks and downcasts.
- **Tokens and low-level calls.** Unchecked return values; tokens that return nothing or revert on zero; approvals that can be raced or left behind; `delegatecall` into caller-chosen code; storage layout collisions across proxy upgrades.
- **Oracles and price.** Spot prices from a pool that the same transaction can move; stale or unvalidated feed rounds; missing sequencer or heartbeat checks; a price used across assets with different decimals.
- **Signatures.** Replay across chains, contracts or nonces; missing deadline; malleable or zero-address recovery; hashes built with ambiguous packed encoding.
- **Ordering and liveness.** Missing slippage or deadline bounds; front-running of initialization or of a commit; loops over caller-grown arrays; a push payment that one reverting recipient can block; forced balance changes.
- **Cross-chain and messaging.** Unauthenticated message sender or source chain; a message that can be replayed or executed twice; mismatched accounting between the two sides.
- **Solana and Anchor.** Missing signer or owner checks; accounts not tied to the expected program, mint or authority; type confusion without discriminators; program-derived addresses built from seeds the caller controls or with a non-canonical bump; arbitrary cross-program invocation targets; accounts closed without zeroing and reinitialized; duplicate mutable accounts.
- **Move, CosmWasm and Cairo.** Missing capability or signer checks; resources that can be copied, dropped or left unclaimed; unvalidated message senders and reply handlers; unchecked felt arithmetic and address conversions.

Check the compiler or framework version against behaviors that changed between versions (checked arithmetic, ABI coder, transient storage, account validation defaults) before relying on a language guarantee.

## Using public sources

Research is for ideas and for confirming platform behavior, never proof about this code. When the research tool is offered, search these for the concrete pattern, protocol type or dependency version you saw in source:

- Past findings: solodit.cyfrin.io; on github.com the repositories immunefi-team/Past-Audit-Competitions, sherlock-protocol/sherlock-reports (audits folder) and spearbit/portfolio; immunefi.com write-ups.
- Platform and language behavior: docs.soliditylang.org and solana.com developer documentation.
- Technique explanations: rareskills.io and updraft.cyfrin.io.

Search by mechanism and protocol category ("ERC-4626 first depositor inflation", "Anchor init_if_needed reinitialization"), not by the reviewed project's name alone. If a public report already describes the same issue in this same codebase, say so and cite it: it is known, not new. A comparable finding in another protocol is a hypothesis to test against this code's own guards.

The scanner step runs the Decurity smart-contract Semgrep rules, which carry a severity each. Its INFO-severity rules (such as `basic-arithmetic-underflow` and `basic-oracle-manipulation`) match patterns that appear in almost any contract, so they are dropped from the imported scan by default and should be treated as low-signal context, not findings, if seen; the WARNING, ERROR and MEDIUM rules target concrete exploit shapes. A scanner match is still only a lead: confirm it against the actual guards and reachability before reporting it.

## Evidence and validation

Quote the lines for the entry point, the missing or wrong check, and the state change or transfer. Search for the guard before claiming it is absent: modifiers, inherited contracts, account constraint attributes, library wrappers and checks in the caller. State the preconditions an attacker needs (capital, a role, a token type, a market state) and whether a flash loan supplies them. Name a concrete validation step: a Foundry or Hardhat test, a fork test, an Anchor or program test, or an invariant or fuzz property, with the assertion that would fail. Deployment-dependent facts (which token, which oracle, who holds a role, proxy admin) go under gaps unless configuration in the repository settles them.

Rate by what is lost and how likely the preconditions are: direct theft or permanent freeze of user funds without unusual preconditions is high; loss bounded by dust, by a trusted role acting maliciously, or by unlikely market states is lower. Gas optimizations, style, missing events and centralization that the documentation already declares are not findings.

For the specialist section review, cite supplied evidence IDs for every check and put unread code in gaps. Return the requested JSON only.
