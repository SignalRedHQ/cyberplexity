#!/usr/bin/env python3
"""Run the bundled dependency and code scanners on a local checkout for a viewer run.

Reuses the scanner stages of skills/cyberplexity-remote-test/run_static.py and writes
OUT/scan.json with the import flags for the binary and the execution receipts.
A missing tool, credential or use right is recorded as a gap, never as a clean scan.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/cyberplexity-remote-test"))
import run_static  # noqa: E402

FLAGS = {"npm audit": "--npm-audit", "pnpm audit": "--pnpm-audit", "cargo audit": "--cargo-audit",
         "codeql": "--codeql", "snyk": "--snyk"}
TOOLS = ROOT / ".cache/tools/cargo-audit"


def say(text):
    print("[scanners] " + text, file=sys.stderr, flush=True)


def cargo_audit(target, out):
    """Use an installed cargo-audit, or build one once into the ignored tool cache."""
    cargo = shutil.which("cargo")
    if run_static.lockfile_roots(target, "Cargo.lock") and cargo and not shutil.which("cargo-audit"):
        if not (TOOLS / "bin/cargo-audit").is_file():
            say("building cargo-audit into .cache/tools (first Rust project only; takes a few minutes)")
            TOOLS.mkdir(parents=True, exist_ok=True)
            build = run_static.run([cargo, "install", "cargo-audit", "--locked", "--root", str(TOOLS)], out, 900)
            say("cargo-audit build: " + build["state"])
        os.environ["PATH"] = str(TOOLS / "bin") + os.pathsep + os.environ.get("PATH", "")
    return run_static.cargo_audit_reports(target, out)


def main(target, out):
    out.mkdir(parents=True, exist_ok=True)
    say("npm and pnpm audits")
    sca = run_static.audit_reports(target, out)
    say("cargo audit")
    sca.extend(cargo_audit(target, out))
    say("CodeQL")
    linux = platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")
    codeql = run_static.codeql_reports(target, out, auto_install=linux)
    say("Snyk")
    snyk = run_static.snyk_reports(target, out)
    args = []
    for row in [*sca, *codeql, *snyk]:
        usable = row.get("json_valid") and (row["tool"] != "codeql" or row.get("state") == "completed")
        say(f"{row['tool']} {row.get('lockfile') or row.get('language') or ''}: {row.get('state')}"
            + (f" ({row['reason']})" if row.get("reason") else ""))
        if usable:
            args.append(f"{FLAGS[row['tool']]}={row['output_file']}")
    result = {"args": args, "scanner_execution": run_static.scanner_execution(sca, codeql, snyk)}
    (out / "scan.json").write_text(json.dumps(result))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: view_scan.py CHECKOUT OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
