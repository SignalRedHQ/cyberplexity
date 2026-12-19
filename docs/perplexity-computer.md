# Running in Perplexity Cloud

`python3 scripts/review.py TARGET --where cloud` runs a review server-side. It is the same review as a local run: the same script, binary, scanners, Perplexity calls and options, and the same report file. This page explains how that is arranged, what it needs, and where it stops.

## What happens

1. **On your computer** the script checks that the [Perplexity CLI](https://github.com/perplexityai/perplexity) is signed in and that a credential for `api.perplexity.ai` is saved. It works out which pushed commit of this harness and of the target to use, then starts one headless Computer session with `perplexity computer exec --device cloud`.
2. **In the cloud sandbox** Computer runs three commands it was given: clone the harness at that commit, start `scripts/cloud_run.sh` in the background, and poll its log until it ends. Its instructions forbid reviewing code itself, editing files or retrying.
3. **`cloud_run.sh`** installs Rust and Semgrep if the sandbox lacks them, builds the release binary and calls `scripts/review.py` with your arguments. From here the run is identical to a local one: clone the target, run the dependency and code scanners, run the binary in the chosen mode.
4. **The result** is `reports/<project>/<name>.json` with its log, zipped, shared by the session and unpacked into `reports/<project>/` on your computer. The script prints the report path, and the CLI prints the session link.

A build takes about two minutes in the sandbox. A full review then takes as long as it does locally; `--timeout` (default four hours) bounds the session.

## The API key

A cloud session never holds your Perplexity API key. Save it once:

```sh
perplexity computer credentials add --host api.perplexity.ai
```

The key is read from a hidden prompt and stored in your [credential vault](https://www.perplexity.ai/help-center/en/articles/20260716-using-custom-api-credentials-in-computer). In the sandbox, `pplx credentials run` starts a program behind a proxy that adds the credential to requests for that one host and refuses every other host. A review needs ordinary network access as well, so only `scripts/vault_forward.py` runs behind that proxy. It listens on a loopback port and forwards to `api.perplexity.ai`; the review runs normally with `PERPLEXITY_API_BASE` pointing at it.

- New credentials are set to "Always allow". A headless session cannot answer an approval prompt, so a credential set to "Ask for approval" stops the run.
- Without a usable credential the run ends before the review starts and says which command to run.
- Breachloom validation works the same way with a credential saved for the Breachloom host.

## Source access

The sandbox fetches source by Git.

- A URL target is cloned there, at `--commit` when given.
- For a local folder the script sends the folder's remote URL, its current commit and its path inside the repository. The commit must already be on the remote. Uncommitted and unpushed work is not sent, and the script says so when the folder has any.
- The harness is fetched the same way, at the commit you have checked out, so a cloud run uses the code you are looking at once it is pushed.
- A private repository needs the GitHub connector on your Perplexity account.

## Options

Everything in the README's [options table](../README.md#options-the-same-in-both-places) applies. Harness options pass through unchanged. Options that name a file on your computer, such as imported scanner reports, cannot follow the run to the cloud; the viewer refuses them for a cloud run, and on the command line the harness reports the missing file.

`--audit-validation=auto` can run the reviewed project's own tests. In a cloud run they execute in the sandbox, not on your computer.

## Asking Computer directly

You can also start from a Computer thread instead of the script. In a task that uses the Cloud sandbox, ask:

> Clone github.com/SignalRedHQ/cyberplexity and follow skills/cyberplexity-computer/SKILL.md to review github.com/OWNER/REPO at commit COMMIT, three waves.

That skill tells Computer to run the same `scripts/cloud_run.sh`, so the review is the same one. Cloud sessions do not load `AGENTS.md` or repository skills on their own, which is why the request names the file. To make the skill available in every session, build `python3 scripts/computer_plugin_bundle.py --output dist/cyberplexity-computer-plugin.zip` and upload it under **Plugins → Add custom**. The plugin carries a verified copy of the harness and no credentials.

Follow-up questions work in the same thread: the report stays in the session, and `scripts/report_query.py` answers by record, area or JSON pointer.

## What has been checked

- An offline review of the fixture in `benchmarks/` ran end to end in a cloud session: clone, toolchain install, build, scanner step, binary, and the report returned to `reports/`.
- The forwarder reached an API through a saved vault credential from inside the sandbox, and a host with no saved credential was refused cleanly.
- A Full-mode, one-wave cloud review of the same fixture completed through a saved vault credential (December 2026). Agent, Search, Context, Embeddings, Decisions and the Orchestrator were all called through the forwarder, for $0.58. About one request in five failed with HTTP 502 within 50 ms, before reaching the API; two of ten areas produced no usable answer. The cause is not yet known, so treat cloud coverage as possibly lower than a local run's and check the report's `errors`.
- Breachloom validation from a cloud run uses the same forwarder and has not been run end to end.

## Troubleshooting

| Message | Meaning |
| --- | --- |
| `save your Perplexity API key in your Perplexity credential vault` | No credential for `api.perplexity.ai`. Run the command shown. |
| `commit ... is not on a remote yet` | Push, or give a repository URL. |
| `the session returned no result file` | Open the printed session link. The last lines of the sandbox log are in the session's answer. |
| Exit code 70 or 71 in the answer | The sandbox could not install Rust or build the harness. |
| `Semgrep could not be installed` | Threat analysis was skipped and the report records the gap. |

## Other integrations in this repository

`scripts/perplexity_cloud.py`, `scripts/perplexity_full_cloud.py` and `scripts/perplexity_remote_static.py` drive the Agent API's Sandbox tool directly with an API key. They predate `--where cloud`. The Agent Sandbox cannot be given a key, so those scripts run the scanners and an Agent-only source audit, without the Embeddings, Decisions and Orchestrator stages. Their output is not equivalent to a review made by `scripts/review.py`. Use them only if you cannot use Computer.
