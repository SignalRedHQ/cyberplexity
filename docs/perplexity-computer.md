# Running Cyberplexity in Perplexity Computer

The README's [Choose how to run](../README.md#choose-how-to-run) table compares
every route. This page covers the remote ones in detail: the Computer plugin
(route 4), driving a Computer thread from an MCP client, and the two Agent
Sandbox routes (5 and 6).

Perplexity Computer and the Agent API are separate execution routes. The
[Computer MCP server](https://docs.perplexity.ai/docs/getting-started/integrations/computer-mcp-server)
uses OAuth, not a Perplexity API key. A Computer thread can keep an uploaded
source snapshot and audit ledger for follow-up questions. Its sandbox can run
Python, Node, and Unix commands; available Rust and scanner versions still need
to be checked in that sandbox before claiming a successful run.

## Computer plugin

Build `python3 scripts/computer_plugin_bundle.py --output /private/cyberplexity-computer-plugin.zip`, then upload the ZIP under **Plugins → Add custom → Upload plugin or skill**. The bundle contains a `plugin.json`, one `SKILL.md`, the verified harness source archive, the static runner, and the report query tool. It contains no credentials. A personal plugin should appear under Installed after upload; installation alone does not prove that Computer ran any scanner.

The skill guides Computer to run the pinned static baseline, use its native research tools for source-audit waves, checkpoint the full report, and query evidence in follow-up turns. Computer's [custom credential vault](https://www.perplexity.ai/help-center/en/articles/20260716-using-custom-api-credentials-in-computer) proxies API credentials without exposing raw values to the sandbox. Breachloom calls from Computer must use that route; placing a key in a shell command or archive would defeat it.

## Remote-only test

1. Package source with `python3 scripts/computer_bundle.py --output /private/cyberplexity-source.zip`.
   Inspect the archive list before uploading it. The packager includes the
   reviewed skill ID manifest and skips other hidden files,
   build output, local reports, and common credential file names; it cannot
   establish that source comments or examples contain no sensitive data.
2. Connect to Computer MCP with OAuth. Call `create_attachment_upload`, upload
   the archive to the returned URL, then pass its attachment URL to
   `call_perplexity_computer`. Keep the returned `thread_id` and use it for all
   follow-ups. If a call times out, use `read_thread` before starting another run.
3. In Computer, verify `COMPUTER-MANIFEST.json` hashes, inspect available tools,
   install only missing toolchains in its sandbox, and run the project tests,
   scanner smoke checks, and a representative audit wave there. Record exact
   commands, versions, exit codes, costs, coverage, and artifacts. A claimed
   tool result without an execution record is a gap.
4. Keep the full JSON snapshot attached to the thread. Use `report_query.py`
   inside Computer for a brief answer or drill down by record ID, area, or JSON
   pointer. Further waves can resume from the state file in the same thread.

For a public GitHub repository, `scripts/perplexity_cloud.py` is the lighter
route. It runs source review in the [Agent Sandbox](https://docs.perplexity.ai/docs/agent-api/tools/sandbox)
and needs only a standard-library Python caller and an Agent API key. Private
GitHub access requires the [GitHub connector](https://docs.perplexity.ai/docs/agent-api/tools/connectors)
in the same API Project as that key. With Sandbox and that connector in the same
Agent request, Perplexity can authenticate `git` and `gh` for private checkouts
when the connected account has repository access. A GitHub connection in a
Computer account does not automatically authorize an Agent API Project.

Computer MCP attachment upload can require approval from the calling client.
If that approval is unavailable, stop and report that the remote test did not
run; do not substitute local test results for Computer results.

## Agent Sandbox fallback

If Computer is unavailable for the account, the [Agent API custom skill](https://docs.perplexity.ai/docs/agent-api/skills)
route can carry the same source snapshot into a Perplexity Sandbox. Build a
separate, source-only test skill with
`python3 scripts/agent_sandbox_bundle.py --output /private/cyberplexity-agent-test.zip`.
Its outer ZIP contains one `SKILL.md`, a verifier, a bounded test runner, and a nested source ZIP; the
verifier checks every file hash before extracting the project. Upload this ZIP
to `/v1/skills` in the API Project, then call Agent with `sandbox` and the new
custom skill ID. `scripts/perplexity_full_cloud.py` and
`scripts/perplexity_remote_static.py` do the build and upload themselves when
`--source-skill-id` is omitted: they publish the bundle once, record the hosted
skill in the ignored `.cyberplexity-skills.sandbox.json`, reuse it while the
harness files are unchanged, and publish a new revision when they change. The Agent API key and its Project are separate from Computer
OAuth. This is a remote execution fallback, but it is not evidence that the
Computer workflow itself passed.

Record the uploaded skill revision and retain the Agent response ID. Agent
requests currently select a custom skill by ID and load its active revision;
the request shape used here does not pin a revision. Verify the active revision
before a run if the skill may have changed. In the tested Agent Sandbox image, Python and Node were present while Rust
and Semgrep required installation inside that container. Run the verifier
first, then use the test runner or a scoped source review. A completed Agent
response can be continued with `previous_response_id` for a later question;
the next response gets conversation context, while Sandbox files must be
recreated or fetched again.

For a report that the Agent can query on later turns, use
`scripts/report_projection_bundle.py` to package a full JSON review with
`report_query.py` as a separate custom skill. Record that skill's revision and
keep the Agent response ID. This preserves the data behind the short chat
view and supports record, area, coverage, and JSON-pointer questions.

## Execution and credentials

The Chrome browser extension gives Computer access to browser tabs. A browser
tab does not supply a shell for Semgrep, CodeQL, Rust, or project tests. Those
commands belong in Computer's Linux sandbox or the Agent API Sandbox. The
Agent Sandbox has network access and can install missing packages. Record
each remote build, scan, and test as a separate execution receipt with its
source revision, tool version, scope, outcome, and environment limitations.

Do not place `PERPLEXITY_API_KEY` or `BREACHLOOM_API_KEY` in a skill ZIP, report,
prompt, or repository. The caller's API key authorizes the Agent request but is
not automatically available to code running inside Agent Sandbox. The Sandbox
can use Perplexity's built-in Search, Fetch, and People SDK methods, while the
outer caller can orchestrate Agent, Context, Embeddings, and Decisions API
requests with its own key. A single self-contained Computer run needs a
Computer-managed credential that grants the required API calls; this has not
been verified for this account. Likewise, an optional Breachloom handoff needs
its credential configured outside the uploaded source and supplied only to the
approved execution route.

Use the GitHub connector attached to the same API Project for private Agent
source access. Pair it with Sandbox in the request and leave `allowed_tools` and
connector approval policy unset so its credentials are available to `git` and
`gh`, as described in Perplexity's connector documentation. The pinned-clone
route still requires successful `git` receipts and has not yet been verified on
a private repository. `previous_response_id` carries conversation context between Agent
requests, while a versioned report skill carries the full immutable snapshot;
Sandbox files do not persist across responses. Upload a new snapshot revision
after a wave changes the audit ledger.

For an API-orchestrated cloud campaign, `scripts/perplexity_cloud.py` can pin
`--github-ref` to the static baseline's exact commit. Give it
`--baseline-report`, `--baseline-commit`, and `--enriched-report` together to
checkpoint one combined schema 8 report after every area. The baseline commit
is an operator declaration: the old baseline JSON does not itself prove the
checkout hash. The combined report keeps static scanner evidence, source
candidates, unsuccessful Agent attempts, untouched areas, and exact Sandbox
response IDs distinct. Its cloud path count means paths named in successful
source-read commands, not complete files or traced line coverage. A paused or
incomplete Agent response can retain those verified reads as an explicit gap;
it cannot supply a source conclusion or confirmed finding.
