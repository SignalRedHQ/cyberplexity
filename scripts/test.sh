#!/usr/bin/env bash
# Capture the current Rust test run. Never import the bundled example into CI.
set -euo pipefail
mkdir -p target/reports
rm -f target/reports/tests.json
cargo test --locked --color never -- --format pretty --color never --test-threads=1 | tee target/reports/tests.log
jq -Rn '
  [inputs | select(test("^test [^ ]+ \\.\\.\\. (ok|ignored)")) |
    {name:split(" ")[1],status:(if endswith(" ok") then "passed" else "skipped" end)}]
  | if length > 0 and (unique_by(.name)|length) == length then . else error("Empty or duplicate test evidence") end
' target/reports/tests.log > target/reports/tests.json
