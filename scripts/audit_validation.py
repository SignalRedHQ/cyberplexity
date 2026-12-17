#!/usr/bin/env python3
"""Bounded validation engines for an audit campaign.

Tests and fuzzers are evidence about the checked checkout, not automatic
vulnerability confirmation. Live web testing is delegated to Breachloom only
when an existing authorized payload and project are supplied explicitly.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

import deep_audit


def load_validation_env(path):
    if not path or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"\s*(?:export\s+)?(BREACHLOOM_API_KEY|BREACHLOOM_TOKEN)\s*=\s*(.*?)\s*", line)
        if match and not os.environ.get(match[1]):
            os.environ[match[1]] = match[2].strip("\"'")


def command_run(argv, cwd, timeout, env=None):
    start = time.monotonic()
    try:
        process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True, env=env)
        try:
            stdout, stderr = process.communicate(timeout=timeout)
            state = "passed" if process.returncode == 0 else "failed"
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
            state = "timed_out"
        combined = (stdout + "\n" + stderr).lower()
        if state == "failed" and (any(marker in combined for marker in (
                "go.mod requires go", "toolchain not available",
                "cannot find package", "no required module provides package", "missing go.sum entry",
                "node_modules missing")) or re.search(r"spawnsync [^\n]+ enoent", combined)):
            state = "environment_blocked"
        return {"command": argv, "cwd": str(cwd), "state": state, "exit_code": process.returncode,
            "elapsed_ms": int((time.monotonic()-start)*1000), "stdout_tail": stdout[-6000:],
            "stderr_tail": stderr[-3000:]}
    except OSError as exc:
        return {"command": argv, "cwd": str(cwd), "state": "could_not_start", "error": str(exc)}


def go_targets(root, cases):
    modules = sorted(root.rglob("go.mod"))
    modules = [path for path in modules if not any(part in ("vendor", "node_modules", "target", "build") for part in path.parts)]
    focus = {str(case.get("area", "")) for case in cases}
    fuzzers = []
    for module in modules:
        for file in module.parent.rglob("*_test.go"):
            if any(part in ("vendor", "node_modules", "target", "build") for part in file.parts):
                continue
            try:
                text = file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for name in re.findall(r"(?m)^func\s+(Fuzz\w+)\s*\(", text):
                path = file.parent.relative_to(module.parent).as_posix()
                score = int(any(str(file.relative_to(root)).startswith(p) for p in focus))
                fuzzers.append((score, module.parent, path, name))
    fuzzers.sort(key=lambda row: (-row[0], str(row[1]), row[2], row[3]))
    return modules, fuzzers


def js_test_targets(root, cases):
    """Find package test scripts nearest the source leads; never install dependencies."""
    root = root.resolve()
    source_paths = [ref.get("path", "") for case in cases
        for ref in case.get("references", []) if isinstance(ref, dict)]
    packages = []
    for source in source_paths:
        if Path(source).suffix.lower() not in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            continue
        file = (root / source).resolve()
        if not file.is_relative_to(root.resolve()):
            continue
        for parent in (file.parent, *file.parents):
            if not parent.is_relative_to(root):
                break
            manifest = parent / "package.json"
            if manifest.is_file():
                packages.append(manifest)
                break
    if not packages and (root / "package.json").is_file():
        packages.append(root / "package.json")
    targets = []
    for manifest in dict.fromkeys(packages):
        try:
            package = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(package, dict) or not isinstance(package.get("scripts"), dict) or not isinstance(package["scripts"].get("test"), str):
            continue
        manager = None
        for parent in (manifest.parent, *manifest.parent.parents):
            if not parent.is_relative_to(root):
                break
            if (parent / "pnpm-lock.yaml").is_file():
                manager = "pnpm"
                break
            if (parent / "yarn.lock").is_file():
                manager = "yarn"
                break
            if (parent / "package-lock.json").is_file():
                manager = "npm"
                break
            if (parent / "bun.lock").is_file() or (parent / "bun.lockb").is_file():
                manager = "bun"
                break
        if not manager:
            manager = str(package.get("packageManager", "npm")).split("@", 1)[0]
        targets.append((manifest.parent, manager))
    return targets


def pinned_checkout(root, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        return False
    try:
        head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True, text=True, timeout=10, check=True).stdout.strip()
        return head == commit and not dirty
    except (OSError, subprocess.SubprocessError):
        return False


def local_validation(root, cases, seconds=180, max_commands=5, prior_commands=()):
    deadline = time.monotonic()+seconds
    prior = {(item.get("cwd"), tuple(item.get("command", []))) for item in prior_commands if isinstance(item, dict)}
    legacy_prior = {tuple(item) for item in prior_commands if isinstance(item, list)}
    def seen(command, directory):
        return (str(directory), tuple(command)) in prior or tuple(command) in legacy_prior
    runs = []
    js_cases = any(Path(ref.get("path", "")).suffix.lower() in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
        for case in cases for ref in case.get("references", []) if isinstance(ref, dict))
    js_targets = js_test_targets(root, cases)
    if js_cases or (root / "package.json").is_file():
        for directory, manager in js_targets[:max_commands]:
            command = [manager, "test"]
            if seen(command, directory):
                continue
            if not shutil.which(manager):
                runs.append({"command": command, "cwd": str(directory), "state": "environment_blocked",
                    "reason": f"{manager} is not installed"})
            else:
                runs.append(command_run(command, directory, min(90, max(1, int(deadline-time.monotonic())))))
            if len(runs) >= max_commands or time.monotonic() >= deadline:
                break
    if not runs and shutil.which("go"):
        modules, fuzzers = go_targets(root, cases)
        go_env = os.environ.copy()
        go_env["GO111MODULE"] = "on"
        go_env.setdefault("GOTOOLCHAIN", "auto")
        for _, module, package, name in fuzzers:
            if len(runs) >= max_commands or time.monotonic() >= deadline:
                break
            target = "." if package == "." else "./" + package
            command = ["go", "test", target, "-run", "^$", "-fuzz", "^"+name+"$", "-fuzztime", "15s"]
            if seen(command, module):
                continue
            runs.append(command_run(command, module, min(45, max(1, int(deadline-time.monotonic()))), go_env))
        if not runs:
            for module_file in modules[:max_commands]:
                module = module_file.parent
                command = ["go", "test", "./...", "-run", "^Test", "-count=1"]
                if seen(command, module):
                    continue
                runs.append(command_run(command, module, min(90, max(1, int(deadline-time.monotonic()))), go_env))
                if len(runs) >= max_commands or time.monotonic() >= deadline:
                    break
    if not runs and shutil.which("cargo"):
        for manifest in sorted(root.rglob("Cargo.toml"))[:max_commands]:
            if any(part in ("vendor", "node_modules", "target", "build") for part in manifest.parts):
                continue
            command = ["cargo", "test", "--locked", "--lib"]
            if seen(command, manifest.parent):
                continue
            runs.append(command_run(command, manifest.parent, min(90, max(1, int(deadline-time.monotonic())))))
            if len(runs) >= max_commands or time.monotonic() >= deadline:
                break
    if not runs and not js_cases:
        for directory, manager in js_targets[:max_commands]:
            command = [manager, "test"]
            if seen(command, directory):
                continue
            if not shutil.which(manager):
                runs.append({"command": command, "cwd": str(directory), "state": "environment_blocked",
                    "reason": f"{manager} is not installed"})
            else:
                runs.append(command_run(command, directory, min(90, max(1, int(deadline-time.monotonic())))))
            if len(runs) >= max_commands or time.monotonic() >= deadline:
                break
    if not runs and shutil.which("pytest") and any(root.rglob("test_*.py")):
        command = [sys.executable, "-m", "pytest", "-q"]
        if not seen(command, root):
            runs.append(command_run(command, root, min(90, max(1, int(deadline-time.monotonic())))))
    return {"engine": "local_test_fuzz", "state": "executed" if runs else "no_supported_runner_or_new_target",
        "runs": runs, "note": "An existing test passing does not prove security; a failing test is not automatically an exploitable vulnerability."}


def sandbox_validation(repo, commit, cases, key, model, connector, seconds=240):
    import perplexity_cloud
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        return {"engine": "perplexity_sandbox", "state": "skipped_unpinned_commit", "runs": []}
    client = perplexity_cloud.CloudAgent(key, model, connector, time.monotonic()+seconds)
    focus = [{k: case.get(k) for k in ("id", "title", "area", "entry_to_effect", "next_test", "references")}
        for case in cases[:4]]
    prompt = ("Use Perplexity Sandbox to clone and check this authorized repository in isolation. "
        f"Repository {perplexity_cloud.repo_url(repo)} at exact commit {commit}. "
        "Run existing focused tests, property tests or fuzz targets related to the cited source leads. "
        "When feasible, write a minimal temporary regression test for one concrete invariant and run it. "
        "Do not push, publish, contact a live service, or mutate the remote repository. "
        "Show executed commands and actual exit status. A model assertion without a sandbox command is insufficient. "
        "Distinguish a test failure from an exploitable vulnerability. "
        f"Source leads: {json.dumps(focus, ensure_ascii=False)[:15000]}. "
        "Return concise JSON with tested_leads, commands, observations, limits.")
    try:
        response, runs = client.call(prompt, "validation", max_steps=16)
    except (RuntimeError, ValueError) as exc:
        return {"engine": "perplexity_sandbox", "state": "failed", "error": str(exc), "runs": [],
            "api_events": client.events}
    return {"engine": "perplexity_sandbox", "state": "executed", "response_id": response["id"],
        "runs": [{"code": item["code"], "exit_code": item["exit_code"], "status": item["status"],
            "duration_ms": item["duration_ms"], "stdout_tail": item["stdout"][-4000:],
            "stderr_tail": item["stderr"][-2000:]} for item in runs],
        "model_summary": deep_audit.agent_text(response)[:8000], "api_events": client.events,
        "note": "Sandbox execution was observed, but exploitability requires a reproducible failing security assertion and impact review."}


def breachloom_validation(base_url, project_id, payload, report, source_dir=None):
    script = Path(__file__).with_name("breachloom.py")
    command = [sys.executable, str(script), "--base-url", base_url,
        "--project-id", project_id, "--payload", str(payload), "--report", str(report), "--submit"]
    if source_dir:
        command.extend(["--source-dir", str(source_dir)])
    environment = os.environ.copy()
    if not environment.get("BREACHLOOM_TOKEN") and environment.get("BREACHLOOM_API_KEY"):
        environment["BREACHLOOM_TOKEN"] = environment["BREACHLOOM_API_KEY"]
    if not environment.get("BREACHLOOM_TOKEN"):
        return {"engine": "breachloom", "state": "missing_token"}
    try:
        result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return {"engine": "breachloom", "state": "submission_timed_out"}
    if result.returncode != 0:
        return {"engine": "breachloom", "state": "submission_failed", "stderr_tail": result.stderr[-1500:]}
    try:
        receipt = json.loads(result.stdout)
    except ValueError:
        return {"engine": "breachloom", "state": "invalid_submit_receipt"}
    return {"engine": "breachloom", "state": "submitted", "audit_id": receipt.get("audit_id"),
        "status": receipt.get("status"), "artifacts": list((receipt.get("artifacts") or {}).keys()),
        "note": "The remote audit was launched; its findings are not available until exported separately."}
