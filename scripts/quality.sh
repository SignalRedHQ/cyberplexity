#!/usr/bin/env bash
# Run separately in a trusted project. Cargo can execute build scripts.
set -euo pipefail
umask 077
out="$(mktemp -d "${TMPDIR:-/tmp}/cyberplexity-quality.XXXXXXXX")"
args=()
if [[ -f Cargo.toml ]]; then
  cargo metadata --locked --format-version 1 > "$out/metadata.json"
  cargo clippy --locked --all-targets --message-format=json -- \
    -W clippy::too_many_lines -W clippy::cognitive_complexity \
    -W clippy::similar_names > "$out/clippy.jsonl"
  args+=(--clippy "$out/clippy.jsonl" --cargo-metadata "$out/metadata.json")
fi
if command -v ruff >/dev/null; then
  ruff check --isolated --extend-exclude target,dist,build,vendor,node_modules --no-cache --exit-zero --select F401,F841,E501,C901,I001 \
    --output-format=json . > "$out/ruff.json"
  args+=(--ruff "$out/ruff.json")
else
  echo "Ruff unavailable. Skipping Python checks." >&2
fi
printf 'Collected reports in %s\n' "$out" >&2
if (( $# )); then
  exec "$@" "${args[@]}"
fi
printf '%q '  "${args[@]}"
printf '\n'
