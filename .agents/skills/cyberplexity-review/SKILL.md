---
name: cyberplexity-review
description: Run a Cyberplexity security review of a repository and report what it found. Use when asked to audit, review or scan a codebase for security issues with this harness, on this computer or in Perplexity Cloud.
---

# Run a Cyberplexity review

One command does the whole review: it fetches the source, runs the scanners that are installed, runs the harness with every Perplexity tool, and writes `reports/<project>/<name>.json`. Run it; do not re-implement its stages by hand and do not review the code yourself in its place.

```sh
python3 scripts/review.py TARGET [--where local|cloud] [options]
```

`TARGET` is a repository URL or a local folder.

1. **Choose where it runs.** `--where local` (the default) runs on the device this session uses. `--where cloud` runs the same command in a Perplexity Computer cloud session and brings the report back; use it when the user asks for a server-side or cloud run, or when this device lacks Rust. Ask only if the user's request leaves it open and it matters.
2. **Local runs need a build and a key.** Build once with `cargo build --release`, and again when `src/` is newer than `target/release/cyberplexity`. The key comes from `PERPLEXITY_API_KEY` or the repository's `.env`; never print it, and never ask the user to paste it into the chat. For a public GitHub target, suggest setting `GITHUB_TOKEN`: it lets the review mine the project's open and closed security issues as leads and check each candidate's novelty at full rate, instead of the anonymous ~10-requests-per-minute limit that leaves those stages incomplete on a large project.
3. **Cloud runs need a saved credential.** The script checks for one and prints the command when it is missing: the user runs `perplexity computer credentials add --host api.perplexity.ai` themselves. A cloud run fetches pushed commits by Git, so local work must be pushed first.
4. **Pass the user's limits through.** Options the script does not know go to the harness unchanged, written as `--flag=value`: `--audit-max-waves=3`, `--audit-max-minutes=30`, `--audit-areas-per-wave=8`, `--audit-validation=none|auto|local|breachloom`, `--section=ID`. `target/release/cyberplexity --help` lists them all. Free-text guidance goes in `--instructions "..."`. Keep the defaults (Full mode, 60 minutes, 6 waves) unless told otherwise, and say which were used.
5. **Review committed source.** A local folder is read as it is, untracked and ignored files included. Add `--clean-copy` to review a fresh clone of its current commit, and `--commit SHA` to pin a URL target. Use `--audit-validation=none` for code the user does not trust, so its own tests are never executed.
6. **Let it run.** A full review takes about an hour. Start it in the background, check its log once early for API errors, and wait for it to exit. It prints the report path on success.
7. **Report what the JSON says.** Lead with source-supported candidates by severity, then areas sampled out of areas found, which scanners ran and which were skipped, spend, and what remains unverified. A source candidate is a hypothesis until something validates it. Use `python3 scripts/report_query.py REPORT --view chat` for a summary and `--view record --id ID` for one record. Offer `python3 scripts/view_reports.py` to browse it.

Never start live testing against a deployed target without the user's authorization and scope. Breachloom validation follows `skills/cyberplexity-report/SKILL.md`.
