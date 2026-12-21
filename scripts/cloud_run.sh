#!/usr/bin/env bash
# Prepare a fresh Linux sandbox and run one review in it. Started by `scripts/review.py --where cloud`
# inside a Perplexity Computer cloud session; the arguments are passed to scripts/review.py unchanged.
# Always writes cloud-exit (the exit code) and, when the review ran, cyberplexity-result.zip.
set -u
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
finish() { echo "$1" > cloud-exit; exit "$1"; }

if ! command -v cargo >/dev/null; then
  echo "[setup] installing the Rust toolchain"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null || finish 70
fi
if ! command -v semgrep >/dev/null; then
  echo "[setup] installing Semgrep"
  python3 -m pip install --user --quiet --break-system-packages semgrep >/dev/null 2>&1 \
    || python3 -m pip install --user --quiet semgrep >/dev/null 2>&1 \
    || { command -v pipx >/dev/null && pipx install semgrep >/dev/null 2>&1; } \
    || echo "[setup] Semgrep could not be installed; the report will record that gap"
fi
if ! python3 -c 'import tomllib' >/dev/null 2>&1; then
  python3 -m pip install --user --quiet tomli >/dev/null 2>&1 \
    || python3 -m pip install --user --quiet --break-system-packages tomli >/dev/null 2>&1 \
    || finish 72
fi
echo "[setup] building the harness"
cargo build --release --locked 2>&1 | tail -n 3
[ -x target/release/cyberplexity ] || finish 71

python3 scripts/review.py "$@" --in-cloud --result-archive cyberplexity-result.zip
finish $?
