#!/usr/bin/env python3
"""Run a bounded Cyberplexity test matrix inside Perplexity Agent Sandbox."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

from verify_source import verify

MARKER = "CYBERPLEXITY_TEST_RESULTS="


def tail(value):
    if isinstance(value, bytes):
        value = value.decode(errors="replace")
    return str(value or "")[-2500:]


def execute(command, cwd, timeout, env=None):
    started = time.monotonic()
    entry = {"command": command, "timeout_seconds": timeout}
    try:
        result = subprocess.run(command, cwd=cwd, env=env, capture_output=True,
            text=True, errors="replace", timeout=timeout)
        entry.update(status="passed" if result.returncode == 0 else "failed",
            exit_code=result.returncode, stdout_tail=tail(result.stdout),
            stderr_tail=tail(result.stderr))
        if command[:2] == ["semgrep", "scan"]:
            try:
                parsed = json.loads(result.stdout)
                entry["findings_count"] = len(parsed.get("results") or [])
                entry["errors_count"] = len(parsed.get("errors") or [])
                entry["skipped_count"] = len(parsed.get("skipped_rules") or [])
                if entry["errors_count"] or entry["skipped_count"]:
                    entry["status"] = "failed"
            except (ValueError, AttributeError):
                entry["json_parse_error"] = True
                entry["status"] = "failed"
    except FileNotFoundError as exc:
        entry.update(status="missing_tool", exit_code=None, stderr_tail=str(exc))
    except subprocess.TimeoutExpired as exc:
        entry.update(status="timed_out", exit_code=None,
            stdout_tail=tail(exc.stdout), stderr_tail=tail(exc.stderr))
    entry["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return entry


def main(source_zip):
    verified = verify(Path(source_zip))
    root = Path(verified["project_root"])
    versions = [execute(command, root, 15) for command in
        (["uname", "-a"], ["python3", "--version"], ["node", "--version"],
         ["cargo", "--version"], ["rustc", "--version"], ["semgrep", "--version"])]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(root / "scripts")
    checks = [
        execute(["cargo", "fmt", "--all", "--", "--check"], root, 60),
        execute(["cargo", "test", "--locked"], root, 600),
        execute(["python3", "-m", "unittest", "discover", "-s", "scripts", "-p", "test_*.py"],
            root, 240, env),
    ]
    for path in sorted((root / "ui").glob("*.js")):
        checks.append(execute(["node", "--check", str(path.relative_to(root))], root, 20))
    checks.append(execute(["semgrep", "scan", "--config", "rules/threat-surfaces.yml",
        "--json", "--metrics", "off", "--strict", "src", "ui"], root, 240))
    return {"schema_version": "cyberplexity-remote-test-v1", "verified_files": verified["verified_files"],
        "versions": versions, "checks": checks,
        "status": "passed" if all(row["status"] == "passed" for row in versions + checks)
            else "incomplete"}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: run_checks.py source.zip")
    try:
        result = main(sys.argv[1])
        print(MARKER + json.dumps(result, separators=(",", ":")))
        if result["status"] != "passed":
            raise SystemExit(1)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(MARKER + json.dumps({"schema_version": "cyberplexity-remote-test-v1",
            "fatal_error": str(exc)}))
        raise SystemExit(2)
