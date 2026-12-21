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

CONTRACT_RULES = "semgrep smart contracts"
FLAGS = {"npm audit": "--npm-audit", "pnpm audit": "--pnpm-audit", "cargo audit": "--cargo-audit",
         "codeql": "--codeql", "snyk": "--snyk", CONTRACT_RULES: "--semgrep"}
TOOLS = ROOT / ".cache/tools/cargo-audit"
# Community Semgrep rules written from real DeFi exploits. Fetched on first use, never bundled.
RULES_URL = "https://github.com/Decurity/semgrep-smart-contracts"
RULES_CACHE = ROOT / ".cache/tools/semgrep-smart-contracts"
CHAIN_CRATES = ("anchor-lang", "solana-program", "cosmwasm-std", "near-sdk")
SKIP_FOLDERS = {".git", "node_modules", "target", "lib", "out", "artifacts", "cache", ".cache", "vendor"}


def say(text):
    print("[scanners] " + text, file=sys.stderr, flush=True)


def cargo_audit(target, out):
    """Use an installed cargo-audit, or build one once into the ignored tool cache."""
    cargo = shutil.which("cargo")
    failure = None
    if run_static.lockfile_roots(target, "Cargo.lock") and cargo and not shutil.which("cargo-audit"):
        if not (TOOLS / "bin/cargo-audit").is_file():
            say("building cargo-audit into .cache/tools (first Rust project only; takes a few minutes)")
            TOOLS.mkdir(parents=True, exist_ok=True)
            build = run_static.run([cargo, "install", "cargo-audit", "--locked", "--root", str(TOOLS)], out, 900)
            if build["state"] != "completed":
                failure = run_static.cargo_build_failure(build)
            say(failure or "cargo-audit build: completed")
        os.environ["PATH"] = str(TOOLS / "bin") + os.pathsep + os.environ.get("PATH", "")
    rows = run_static.cargo_audit_reports(target, out)
    if failure:
        for row in rows:
            if row["state"] == "missing_tool":
                row.update(state="installation_failed", reason=failure,
                           install={"state": build["state"], "exit_code": build.get("exit_code")})
    return rows


def contract_rule_sets(target):
    """Which rule folders of the smart-contract ruleset apply to this checkout, with the files they cover."""
    counts = {"solidity/security": 0, "cairo": 0, "rust": 0}
    chain_rust = False
    for folder, names, files in os.walk(target):
        names[:] = [name for name in names if name not in SKIP_FOLDERS]
        for name in files:
            suffix = Path(name).suffix.lower()
            if suffix == ".sol":
                counts["solidity/security"] += 1
            elif suffix == ".cairo":
                counts["cairo"] += 1
            elif suffix == ".rs":
                counts["rust"] += 1
            elif name == "Cargo.toml" and not chain_rust:
                try:
                    text = (Path(folder) / name).read_text(errors="replace")[:200_000]
                except OSError:
                    continue
                chain_rust = any(crate in text for crate in CHAIN_CRATES)
    if not chain_rust:  # ordinary Rust is not on-chain code
        counts["rust"] = 0
    return {rules: count for rules, count in counts.items() if count}


def contract_rules():
    """Folder holding the ruleset and the commit it is at: a local copy, the cache, or a fresh clone."""
    given = os.environ.get("CYBERPLEXITY_SMART_CONTRACT_RULES")
    folder = Path(given).expanduser() if given else RULES_CACHE
    if not given and not (folder / "solidity").is_dir():
        say("fetching " + RULES_URL + " into .cache/tools (first smart-contract project only)")
        folder.parent.mkdir(parents=True, exist_ok=True)
        fetched = run_static.run(["git", "clone", "--quiet", "--depth", "1", RULES_URL, str(folder)], ROOT, 300)
        if fetched["state"] != "completed":
            return None, None, "rules could not be fetched: " + fetched.get("stderr_tail", "")[-200:].strip()
    if not folder.is_dir():
        return None, None, "rules folder not found"
    head = run_static.run(["git", "-C", str(folder), "rev-parse", "HEAD"], ROOT, 30)
    return folder, (head.get("stdout_tail") or "").strip()[:40] or None, None


def contract_semgrep(target, out):
    """Run the smart-contract Semgrep rules where the checkout has on-chain code."""
    wanted = contract_rule_sets(target)
    if not wanted:
        return []
    semgrep = shutil.which(os.environ.get("CYBERPLEXITY_SEMGREP_BIN") or "semgrep")
    if not semgrep:
        return [{"tool": CONTRACT_RULES, "state": "missing_tool", "reason": "Semgrep is not installed"}]
    rules, commit, problem = contract_rules()
    if problem:
        return [{"tool": CONTRACT_RULES, "state": "missing_prerequisites", "reason": problem}]
    rows = []
    for name, files in wanted.items():
        if not (rules / name).is_dir():
            continue
        destination = out / f"semgrep-contracts-{name.split('/')[0]}.json"
        receipt = run_static.run([semgrep, "scan", "--config", str(rules / name), "--json", "--quiet", "--metrics", "off",
                                  "--timeout", "20", "--output", str(destination), str(target)], target, 900)
        receipt.update(tool=CONTRACT_RULES, language=name.split("/")[0], scope=f"{RULES_URL} {name} at {commit or 'unknown commit'}",
                       source_files_assigned=files, output_file=str(destination))
        try:
            found = json.loads(destination.read_text(encoding="utf-8"))
            results = found.get("results")
            receipt["json_valid"] = isinstance(results, list)
            if isinstance(results, list):
                receipt["notifications_count"] = len(found.get("errors") or [])
                # The INFO-severity rules (for example basic-arithmetic-underflow) fire on ordinary code
                # and drown the real findings, so they are dropped from the import by default. Set
                # CYBERPLEXITY_SMART_CONTRACT_INFO=1 to keep them.
                keep_info = os.environ.get("CYBERPLEXITY_SMART_CONTRACT_INFO") == "1"
                kept = [row for row in results
                        if keep_info or str((row.get("extra") or {}).get("severity") or "").upper() != "INFO"]
                dropped = len(results) - len(kept)
                if dropped and not keep_info:
                    found["results"] = kept
                    destination.write_text(json.dumps(found))
                receipt.update(results_count=len(kept), info_results_dropped=dropped)
        except (OSError, ValueError, AttributeError):
            receipt["json_valid"] = False
        rows.append(receipt)
    return rows


def main(target, out):
    out.mkdir(parents=True, exist_ok=True)
    say("npm and pnpm audits")
    sca = run_static.audit_reports(target, out)
    say("cargo audit")
    sca.extend(cargo_audit(target, out))
    contracts = contract_semgrep(target, out)
    if contracts:
        say("Semgrep smart-contract rules")
        sca.extend(contracts)
    say("CodeQL")
    linux = platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")
    codeql = run_static.codeql_reports(target, out, auto_install=linux)
    say("Snyk")
    snyk = run_static.snyk_reports(target, out)
    args = []
    for row in [*sca, *codeql, *snyk]:
        usable = row.get("json_valid") and (row["tool"] != "codeql" or row.get("state") in ("completed", "partial_results"))
        say(f"{row['tool']} {row.get('lockfile') or row.get('language') or ''}: {row.get('state')}"
            + (f" ({row['reason']})" if row.get("reason") else ""))
        if usable:
            args.append(f"{FLAGS[row['tool']]}={row['output_file']}")
        elif row.get("lockfile") and row.get("state") not in ("skipped_budget", "missing_tool"):
            say(f"WARNING {row['tool']} {row['lockfile']} has no usable report and is left out of"
                " the assessment; pass a report with --" + FLAGS[row["tool"]].lstrip("-") + "=PATH")
    result = {"args": args, "scanner_execution": run_static.scanner_execution(sca, codeql, snyk)}
    (out / "scan.json").write_text(json.dumps(result))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: view_scan.py CHECKOUT OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
