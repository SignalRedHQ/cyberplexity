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
import time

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


def log_receipts(rows):
    """Show status and counts immediately. Scanner diagnostics can contain private data."""
    labels = {"codeql": "CodeQL", "snyk": "Snyk", CONTRACT_RULES: "Semgrep smart contracts"}
    skipped = {
        "license_eligibility_unverified": "license eligibility could not be verified",
        "missing_tool": "tool unavailable",
        "missing_credentials": "credentials unavailable",
        "missing_prerequisites": "prerequisites unavailable",
        "no_supported_language": "no supported language detected",
        "disabled_by_user": "disabled for this run",
        "skipped_budget": "scope limit reached",
        "skipped_offset": "outside selected range",
        "unscanned_sources": "outside selected scopes",
    }
    for index, row in enumerate(rows, 1):
        tool, state = row["tool"], row.get("state", "unknown")
        name = labels.get(tool, tool)
        if row.get("lockfile"):
            name += " " + Path(row["lockfile"]).name
        elif row.get("language"):
            name += " " + row["language"]
        if len(rows) > 1:
            name += f" [{index}/{len(rows)}]"
        if state in skipped:
            reason = skipped[state]
            if tool == "snyk" and state == "missing_prerequisites":
                reason = "CLI and credentials unavailable"
            say(f"{name}: skipped — {reason} ({state})")
            continue
        details = []
        for phase in ("create", "analyze", "interpret"):
            step = row.get(phase)
            if isinstance(step, dict):
                duration = step.get("elapsed_ms")
                suffix = f" ({duration} ms)" if isinstance(duration, int) else ""
                details.append(f"{phase}={step.get('state', 'unknown')}{suffix}")
        for field, label in (("exit_code", "exit"), ("elapsed_ms", "ms"), ("dependencies_checked", "dependencies"),
                             ("reported_entries_count", "entries"), ("warnings_reported", "warnings"),
                             ("source_files_assigned", "files"), ("results_count", "results"),
                             ("notifications_count", "notifications"), ("info_results_dropped", "info filtered")):
            if type(row.get(field)) is int:
                details.append(f"{label}={row[field]}")
        if row.get("json_valid") is True:
            details.append("valid report")
        elif row.get("json_valid") is False or state in ("completed", "nonzero_exit", "partial_results"):
            details.append("no usable report")
        if state == "completed" and row.get("json_valid") is not True:
            state = "invalid_output"
        say(f"{name}: {state}" + (" · " + " · ".join(details) if details else ""))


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
        say(f"Semgrep smart contracts {name.split('/')[0]}: started · files={files}")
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
    started = time.monotonic()
    say("npm and pnpm audits: checking lockfiles")
    sca = run_static.audit_reports(target, out)
    for tool, lock in (("npm audit", "package-lock.json"), ("pnpm audit", "pnpm-lock.yaml")):
        rows = [row for row in sca if row["tool"] == tool]
        if rows:
            log_receipts(rows)
        else:
            say(f"{tool}: skipped — no {lock} found")
    say("cargo audit: checking lockfiles")
    cargo = cargo_audit(target, out)
    if cargo:
        log_receipts(cargo)
    else:
        say("cargo audit: skipped — no Cargo.lock found")
    sca.extend(cargo)
    say("Semgrep smart contracts: checking applicability")
    contracts = contract_semgrep(target, out)
    if contracts:
        log_receipts(contracts)
        sca.extend(contracts)
    else:
        say("Semgrep smart contracts: skipped — no applicable rules or sources")
    say("CodeQL: checking applicability")
    linux = platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")
    codeql = run_static.codeql_reports(target, out, auto_install=linux)
    log_receipts(codeql)
    say("Snyk: checking prerequisites")
    snyk = run_static.snyk_reports(target, out)
    log_receipts(snyk)
    args = []
    for row in [*sca, *codeql, *snyk]:
        usable = row.get("json_valid") and (row["tool"] != "codeql" or row.get("state") in ("completed", "partial_results"))
        if usable:
            args.append(f"{FLAGS[row['tool']]}={row['output_file']}")
    result = {"args": args, "scanner_execution": run_static.scanner_execution(sca, codeql, snyk)}
    (out / "scan.json").write_text(json.dumps(result))
    say(f"Pre-scan finished in {time.monotonic()-started:.1f}s · reports queued for import={len(args)}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: view_scan.py CHECKOUT OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
