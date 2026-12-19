---
name: cyberplexity-security-audit
description: Audit an authorized GitHub codebase with static scanners, threat modeling, iterative source review, public vulnerability research, and an evidence-first report. Use for security audits, code vulnerability reviews, attack-surface mapping, and optional Breachloom handoff.
---

# Cyberplexity in Perplexity Computer

Cyberplexity is a program. In a Computer session your job is to run it in the
sandbox and report what it wrote, not to perform its review yourself. The run
in the sandbox is the same run a person gets on their own computer: the same
scanners, the same binary, the same Perplexity Search, Context, Embeddings,
Decisions, Orchestrator and Agent calls, and the same JSON report.

Never put API keys in a shell command, a file, a prompt or a report. Keys
come from the credential vault and stay outside the sandbox.

## Inputs

Get the authorized repository URL and, where given, the exact commit, the
audit goal, and limits: minutes, waves, areas per wave and validation. Do not
test a live target unless the user supplied authorization and scope.

## Run the review

1. Get the harness. When this skill came with `source.zip`, run
   `python3 verify_source.py source.zip`, stop if the check fails, and unpack
   it to `~/cyberplexity`. Otherwise clone
   `https://github.com/SignalRedHQ/cyberplexity` to `~/cyberplexity` and
   report the commit you used.
2. Start the review in the background so it outlives the command:

   ```sh
   cd ~/cyberplexity && (set -m; nohup bash scripts/cloud_run.sh REPOSITORY_URL \
     --commit COMMIT --project NAME --name RUN_NAME [options] \
     > ~/cyberplexity/cloud-run.log 2>&1 &)
   ```

   `cloud_run.sh` installs Rust and Semgrep when the sandbox lacks them, builds
   the harness and runs `scripts/review.py` with the arguments given. The
   user's limits are harness options written as `--flag=value`, for example
   `--audit-max-waves=3`, `--audit-max-minutes=30`, `--audit-areas-per-wave=8`,
   `--audit-validation=none`. Free-text guidance goes in `--instructions`.
   The defaults are Full mode, 60 minutes and 6 waves.
3. About once a minute, run `tail -n 4 ~/cyberplexity/cloud-run.log` and check
   for `~/cyberplexity/cloud-exit`. Do only that until the file exists. Long
   quiet periods are normal. Never stop the run or start a second one.
4. `cloud-exit` holds the exit code. Share `~/cyberplexity/cyberplexity-result.zip`,
   which holds the report and its log.

## Credentials

The review calls the Perplexity API through the user's saved credential for
`api.perplexity.ai`. `scripts/review.py` starts a loopback forwarder behind
`pplx credentials run`, so the key never enters the sandbox. If the log says
the API did not accept a saved credential, stop and tell the user to run
`perplexity computer credentials add --host api.perplexity.ai` on their own
computer, or to add it under Settings > Credential vault. Do not ask for the
key in chat. Breachloom validation (`--audit-validation=breachloom`) uses the
saved credential for the Breachloom host in the same way.

A private repository needs the GitHub connector. Without access, say so; do
not substitute a partial review.

## Report and follow-up

Read `python3 scripts/report_query.py reports/NAME/RUN_NAME.json --view chat`.
Lead with source-supported candidates by severity, then areas sampled out of
areas found, the scanners that ran and the ones skipped, spend per Perplexity
tool, and what remains unverified. A source candidate is a hypothesis until
something validates it; a paused run is not a completed audit. Use
`--view record`, `--view area` or `--view pointer` for follow-up questions,
and keep the JSON in the session.

For another wave, run the same command again with a new `--name`. For an
authorized web target, prepare the Breachloom handoff described in
`skills/cyberplexity-report/SKILL.md`; submission alone is not validation.
