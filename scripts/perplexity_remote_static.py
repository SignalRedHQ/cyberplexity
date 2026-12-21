#!/usr/bin/env python3
"""Resume and retrieve a pinned static baseline executed in Perplexity Sandbox.

Superseded by `scripts/review.py --where cloud`, which runs the full harness with every
Perplexity tool in a Computer cloud session. This Agent Sandbox route runs an Agent-only
source audit without Embeddings, Decisions or Orchestrator.
"""
from __future__ import annotations

import argparse
import sys
import hashlib
import json
import os
from pathlib import Path
import re
import time
from urllib import error, request
import zipfile

import audit_campaign
import deep_audit
import perplexity_cloud
import perplexity_skill_archive

MARKER = "CYBERPLEXITY_STATIC_RESULTS="
BEACON = re.compile(rb'<script type="module" src="https://static\.cloudflareinsights\.com/beacon\.min\.js/[^"<>]+" integrity="[^"<>]+" data-cf-beacon=\'[^\'<>]+\' crossorigin="anonymous"></script>\n?')


def normalize_download(content, expected_bytes, filename):
    if len(content) == expected_bytes:
        return content, None
    if filename == "dashboard.html":
        cleaned, count = BEACON.subn(b"", content)
        if count == 1 and len(cleaned) == expected_bytes:
            return cleaned, "removed_transport_injected_cloudflare_beacon"
    raise ValueError(f"Downloaded {filename} has {len(content)} bytes; response file says {expected_bytes}")


def api(key, path, payload=None, raw=False):
    body = json.dumps(payload).encode() if payload is not None else None
    req = request.Request(perplexity_cloud.API + path, body,
        method="POST" if payload is not None else "GET",
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with request.urlopen(req, timeout=120) as response:
                return response.read() if raw else json.load(response)
        except error.HTTPError as exc:
            retryable = exc.code == 429 or (payload is None and exc.code in (500, 502, 503, 504))
            if not retryable or attempt == 3:
                raise
            hint = exc.headers.get("Retry-After", "")
            delay = int(hint) if hint.isdigit() else 2 ** (attempt + 1)
            time.sleep(min(20, delay))
    raise RuntimeError("Unreachable API retry state")


def prompt(repo, commit, max_lockfiles_per_manager=6, max_codeql_languages=2,
        codeql_eligible=False, codeql_install="auto", cargo_audit_install="auto",
        codeql_step_timeout_seconds=1800, max_codeql_scopes_per_language=2,
        codeql_scope_mode="auto", codeql_scope_offset=0, codeql_disabled=False):
    environment = ["CYBERPLEXITY_CARGO_AUDIT_AUTO_INSTALL=" +
        ("1" if cargo_audit_install == "auto" else "0"),
        "CYBERPLEXITY_SHARE_DIR=/home/user/workspace/cyberplexity-artifacts",
        "CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS=" + str(codeql_step_timeout_seconds),
        "CYBERPLEXITY_CODEQL_SCOPE_MODE=" + codeql_scope_mode,
        "CYBERPLEXITY_CODEQL_SCOPE_OFFSET=" + str(codeql_scope_offset),
        "CYBERPLEXITY_CODEQL_AUTO_INSTALL=" + ("1" if codeql_install == "auto" else "0")]
    if codeql_eligible and not codeql_disabled:
        environment.append("CYBERPLEXITY_CODEQL_ELIGIBLE=1")
    if codeql_disabled:
        environment.append("CYBERPLEXITY_CODEQL_DISABLED=1")
    codeql_setup = ("Prefix every run_static.py command with `" + " ".join(environment) + "`. "
        + ("The caller established CodeQL eligibility for this repository. " if codeql_eligible and not codeql_disabled else "")
        + ("The user explicitly disabled CodeQL for this run. " if codeql_disabled else
            "Run CodeQL by default. The runner verifies public GitHub open-source status and records eligibility gaps. Do not omit the CodeQL stage. "))
    return ("Load the cyberplexity-remote-test skill and run its run_static.py in Perplexity Sandbox "
        f"against GitHub repository {repo} at exact commit {commit}. Use the skill's source.zip "
        f"and write to /tmp/cyberplexity-static. Pass {max_lockfiles_per_manager}, "
        f"{max_codeql_languages}, and {max_codeql_scopes_per_language} as the final "
        "MAX_LOCKFILES_PER_MANAGER, MAX_CODEQL_LANGUAGES, and "
        "MAX_CODEQL_SCOPES_PER_LANGUAGE arguments (0 means all for each). " + codeql_setup +
        "CodeQL can outlast one Sandbox command. Start run_static.py once in the background "
        "with stdout and stderr redirected to a log and its exit code written to a separate status file. "
        "Poll the CYBERPLEXITY_STAGE markers and status file about every four minutes "
        "while the background process runs, preserving tool steps for the final file shares. "
        "Do not restart the process, remove its output "
        "directory, or accept an old marker while it is running. "
        "If Rust or Semgrep is absent, install it from its "
        "official package source and retry the script once. Do not contact a deployed target. "
        "A completed run_static.py receipt is the end of this stage, even if an optional scanner "
        "failed or was skipped; do not rerun or repair those scopes in this response. "
        "As soon as run_static.py returns a completed receipt, share the baseline.json and "
        "dashboard.html copies at the receipt's share_files paths using share_file "
        "before any further inspection or prose. The runner copies only these final artifacts "
        "from /tmp to /home/user/workspace/cyberplexity-artifacts; files left under /tmp "
        "cannot be shared. Include the "
        "CYBERPLEXITY_STATIC_RESULTS receipt. Report failed or missing stages explicitly. "
        "Do not print credentials.")


def extract_receipt(response):
    runs = perplexity_cloud.stdout_items(response)
    matching = [row for row in runs if "run_static.py" in row.get("code", "")
        and row.get("status") == "completed" and row.get("exit_code") == 0]
    value = perplexity_cloud.marker_value(matching, MARKER)
    if value:
        try:
            receipt = json.loads(value)
        except json.JSONDecodeError:
            receipt = None
    else:
        receipt = None
    short = perplexity_cloud.marker_value(matching, "CYBERPLEXITY_STATIC_SUMMARY=")
    summary = json.loads(short) if short else None
    if receipt is None and summary is not None:
        receipt = summary
        receipt["receipt_source"] = "runner_summary_marker"
    elif receipt is not None and summary is not None:
        for key in ("state", "repo", "commit", "report_schema", "report_mode", "report_decision"):
            if summary.get(key) is not None and receipt.get(key) != summary[key]:
                raise ValueError("Static detail and summary markers disagree on " + key)
        for key in ("scanner_scopes", "max_lockfiles_per_manager", "max_codeql_languages",
                "codeql_step_timeout_seconds", "max_codeql_scopes_per_language", "codeql_scope_mode",
                "codeql_scope_offset",
                "codeql_eligible", "codeql_auto_install", "cargo_audit_auto_install"):
            if key in summary:
                receipt[key] = summary[key]
        receipt["receipt_source"] = "runner_detail_and_summary_markers"
    if receipt is None:
        # Older runs printed their long marker to a Sandbox file and parsed it
        # in a second successful command. Keep that provenance explicit.
        for row in reversed(matching):
            code, output = row.get("code", ""), row.get("stdout", "")
            # The Agent may parse and shorten the marker in its Sandbox before
            # returning it. Accept only a successful, explicit marker parser.
            if ("CYBERPLEXITY_STATIC_RESULTS=" in code and "json.loads(l)" in code
                    and output.startswith("exit 0\n")):
                try:
                    parsed = json.loads(output.splitlines()[1])
                except (IndexError, json.JSONDecodeError):
                    parsed = None
                if isinstance(parsed, dict) and parsed.get("state") == "completed":
                    receipt = {**parsed, "receipt_source": "sandbox_parsed_long_marker"}
                    break
            if ("t.index('CYBERPLEXITY_STATIC_RESULTS=')" not in code
                    or "json.loads(line[28:])" not in code or "rc=0\n" not in output):
                continue
            fields = dict(line.split(" ", 1) for line in output.splitlines()
                if line.split(" ", 1)[0] in ("state", "repo", "commit", "report_schema",
                    "report_mode", "report_decision") and " " in line)
            if fields.get("state") == "completed" and fields.get("report_schema", "").isdigit():
                receipt = {**fields, "report_schema": int(fields["report_schema"]),
                    "receipt_source": "sandbox_parsed_long_marker"}
                break
    if receipt is None:
        launches = [index for index, row in enumerate(runs)
            if row.get("status") == "completed" and "run_static.py source.zip" in row.get("code", "")
            and "/tmp/static.log" in row["code"] and "/tmp/static.status" in row["code"]]
        exited = [index for index, row in enumerate(runs)
            if row.get("status") == "completed" and row.get("exit_code") == 0
            and "cat /tmp/static.status" in row.get("code", "")
            and re.search(r"(?m)^0(?:\s|$)", row.get("stdout", ""))]
        fields = ("state", "repo", "commit", "verified_harness_files", "report_schema",
            "report_mode", "report_decision", "baseline_exit_code", "max_lockfiles_per_manager",
            "max_codeql_languages", "max_codeql_scopes_per_language", "codeql_scope_mode",
            "codeql_scope_offset",
            "codeql_step_timeout_seconds", "cargo_audit_auto_install",
            "codeql_eligible", "codeql_auto_install")
        if launches and exited and min(launches) < max(exited):
            for row in reversed(runs[max(exited):]):
                code = row.get("code", "")
                if (row.get("status") == "completed" and row.get("exit_code") == 0
                        and "/tmp/static.log" in code):
                    short = perplexity_cloud.marker_value([row], "CYBERPLEXITY_STATIC_SUMMARY=")
                    if short:
                        try:
                            parsed = json.loads(short)
                        except json.JSONDecodeError:
                            parsed = None
                        if (isinstance(parsed, dict) and parsed.get("state") == "completed"
                                and isinstance(parsed.get("report_schema"), int)):
                            receipt = {**parsed, "receipt_source": "sandbox_background_summary_marker"}
                            break
                # A full runner receipt can exceed the Sandbox output cap. Its
                # first fields are stable; pair that prefix with the verified
                # launch command, zero exit status, and later shared-file checks.
                if (row.get("status") == "completed" and row.get("exit_code") == 0
                        and "/tmp/static.log" in code):
                    prefix = re.search(
                        r'(?m)^CYBERPLEXITY_STATIC_RESULTS=\{"state":"completed",'
                        r'"repo":"([^"\n]+)","commit":"([0-9a-f]{40})",'
                        r'"verified_harness_files":(\d+),"report_schema":(\d+),'
                        r'"report_mode":"([^"\n]+)","report_decision":"([^"\n]+)",'
                        r'"baseline_exit_code":(-?\d+)', row.get("stdout", ""))
                    if prefix:
                        launch_code = runs[min(launches)]["code"]
                        command = re.search(r'python3 run_static\.py source\.zip\s+(\S+)\s+'
                            r'([0-9a-f]{40})\s+/tmp/cyberplexity-static\s+(\d+)\s+(\d+)(?:\s+(\d+))?',
                            launch_code)
                        timeout = re.search(r'CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS=(\d+)',
                            launch_code)
                        scope_mode = re.search(r'CYBERPLEXITY_CODEQL_SCOPE_MODE=(\w+)',
                            launch_code)
                        scope_offset = re.search(r'CYBERPLEXITY_CODEQL_SCOPE_OFFSET=(\d+)',
                            launch_code)
                        if command and timeout and (command.group(1), command.group(2)) == (
                                prefix.group(1), prefix.group(2)):
                            receipt = {"state": "completed", "repo": prefix.group(1),
                                "commit": prefix.group(2),
                                "verified_harness_files": int(prefix.group(3)),
                                "report_schema": int(prefix.group(4)),
                                "report_mode": prefix.group(5),
                                "report_decision": prefix.group(6),
                                "baseline_exit_code": int(prefix.group(7)),
                                "max_lockfiles_per_manager": int(command.group(3)),
                                "max_codeql_languages": int(command.group(4)),
                                "max_codeql_scopes_per_language": int(command.group(5) or 2),
                                "codeql_scope_mode": scope_mode.group(1) if scope_mode else "auto",
                                "codeql_scope_offset": int(scope_offset.group(1)) if scope_offset else 0,
                                "codeql_step_timeout_seconds": int(timeout.group(1)),
                                "codeql_eligible": "CYBERPLEXITY_CODEQL_ELIGIBLE=1" in launch_code,
                                "codeql_auto_install": "CYBERPLEXITY_CODEQL_AUTO_INSTALL=1" in launch_code,
                                "cargo_audit_auto_install": "CYBERPLEXITY_CARGO_AUDIT_AUTO_INSTALL=1" in launch_code,
                                "receipt_source": "sandbox_truncated_marker_launch_and_exit"}
                            break
                if not (row.get("status") == "completed" and row.get("exit_code") == 0
                        and "grep -a CYBERPLEXITY_STATIC_RESULTS /tmp/static.log" in code
                        and "d=json.loads(l)" in code and "for k,v in d.items()" in code):
                    continue
                parsed = {}
                for line in row.get("stdout", "").splitlines():
                    key, _, value = line.partition(" ")
                    if key in fields and value:
                        try:
                            parsed[key] = json.loads(value)
                        except json.JSONDecodeError:
                            parsed.pop(key, None)
                if (parsed.get("state") == "completed" and isinstance(parsed.get("report_schema"), int)
                        and parsed.get("report_decision") in ("review_required", "no_flags_in_checked_evidence")):
                    receipt = {**parsed, "receipt_source": "sandbox_parsed_background_marker"}
                    break
    if receipt is None:
        if not matching:
            raise ValueError("No successful run_static.py Sandbox command or verified background receipt")
        raise ValueError("Static runner did not emit a parseable receipt")
    if "scanner_scopes" not in receipt and isinstance(receipt.get("sca"), list):
        receipt["scanner_scopes"] = [{key: row.get(key) for key in
            ("tool", "lockfile", "state", "exit_code", "json_valid")}
            for row in receipt["sca"]]
    if receipt.get("state") != "completed":
        raise ValueError("Static runner did not complete: " + str(receipt.get("state")))
    return receipt


def validate_codeql_receipt(receipt, disabled):
    """Both detailed and summary records must agree with the user's choice."""
    rows = []
    for field in ("codeql", "scanner_scopes"):
        values = receipt.get(field, [])
        if not isinstance(values, list) or not all(isinstance(row, dict) for row in values):
            raise ValueError("Malformed scanner receipt")
        rows.extend(row for row in values if row.get("tool") == "codeql")
    if not rows or any(not row.get("state") for row in rows):
        raise ValueError("Static receipt omitted the CodeQL stage")
    allowed = ("disabled_by_user", "skipped_budget", "no_supported_language")
    if disabled and any(row["state"] not in allowed for row in rows):
        raise ValueError("Static receipt did not honor the CodeQL opt-out")
    if not disabled and any(row["state"] == "disabled_by_user" for row in rows):
        raise ValueError("Static receipt recorded a CodeQL opt-out that was not requested")


def run(args):
    perplexity_cloud.repo_url(args.github_repo)
    if not re.fullmatch(r"[0-9a-f]{40}", args.github_ref):
        raise ValueError("--github-ref must be a 40-character Git commit")
    if not re.fullmatch(r"skill_[A-Za-z0-9]+", args.source_skill_id):
        raise ValueError("--source-skill-id is invalid")
    lockfile_limit = getattr(args, "max_lockfiles_per_manager", 6)
    codeql_limit = getattr(args, "max_codeql_languages", 2)
    codeql_disabled = bool(getattr(args, "no_codeql", False)) or os.environ.get("CYBERPLEXITY_CODEQL_DISABLED") == "1"
    codeql_eligible = not codeql_disabled and bool(getattr(args, "codeql_eligible", False))
    codeql_install = getattr(args, "codeql_install", "auto")
    cargo_audit_install = getattr(args, "cargo_audit_install", "auto")
    codeql_step_timeout_seconds = getattr(args, "codeql_step_timeout_seconds", 1800)
    codeql_scopes_limit = getattr(args, "max_codeql_scopes_per_language", 2)
    codeql_scope_mode = getattr(args, "codeql_scope_mode", "auto")
    codeql_scope_offset = getattr(args, "codeql_scope_offset", 0)
    if min(lockfile_limit, codeql_limit, codeql_scopes_limit, codeql_scope_offset) < 0:
        raise ValueError("Scanner budgets must be nonnegative")
    if codeql_scope_mode not in ("auto", "repository", "packages"):
        raise ValueError("CodeQL scope mode must be auto, repository, or packages")
    if codeql_install not in ("auto", "never") or cargo_audit_install not in ("auto", "never"):
        raise ValueError("Scanner install mode must be auto or never")
    if not 60 <= codeql_step_timeout_seconds <= 7200:
        raise ValueError("CodeQL step timeout must be 60-7200 seconds")
    deep_audit.load_env(args.env_file)
    key = os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        raise ValueError("PERPLEXITY_API_KEY is required")
    if args.state.exists():
        state = json.loads(args.state.read_text(encoding="utf-8"))
        if any(state.get(k) != value for k, value in (("repo", args.github_repo),
                ("commit", args.github_ref), ("skill_id", args.source_skill_id))):
            raise ValueError("Existing remote static state belongs to another source")
        if state.get("max_lockfiles_per_manager", 6) != lockfile_limit:
            raise ValueError("Existing remote static state used a different lockfile budget")
        if state.get("max_codeql_languages", 2) != codeql_limit:
            raise ValueError("Existing remote static state used a different CodeQL language budget")
        if (state.get("max_codeql_scopes_per_language", 2) != codeql_scopes_limit
                or state.get("codeql_scope_mode", "auto") != codeql_scope_mode
                or state.get("codeql_scope_offset", 0) != codeql_scope_offset):
            raise ValueError("Existing remote static state used a different CodeQL scope budget or mode")
        if (state.get("codeql_eligible", False), state.get("codeql_install", "auto"),
                state.get("codeql_disabled", False)) != (
                codeql_eligible, codeql_install, codeql_disabled):
            raise ValueError("Existing remote static state used different CodeQL eligibility or install settings")
        if state.get("cargo_audit_install", "auto") != cargo_audit_install:
            raise ValueError("Existing remote static state used a different cargo-audit install setting")
        if ("codeql_step_timeout_seconds" in state and
                state["codeql_step_timeout_seconds"] != codeql_step_timeout_seconds):
            raise ValueError("Existing remote static state used a different CodeQL step timeout")
        if state.get("status") == "verified":
            for filename, destination in (("baseline.json", args.baseline),
                    ("dashboard.html", args.dashboard)):
                expected = (state.get("files") or {}).get(filename, {}).get("sha256")
                if not expected or not destination.is_file() or hashlib.sha256(
                        destination.read_bytes()).hexdigest() != expected:
                    raise ValueError("Verified remote artifact changed or disappeared: " + filename)
            return state
        response_id = state["response_id"]
    else:
        tools = [{"type": "sandbox"}]
        if args.github_connector:
            tools.append({"type": "connector", "id": "connector_github", "server_label": "github"})
        payload = {"model": args.model, "input": prompt(args.github_repo, args.github_ref,
            lockfile_limit, codeql_limit, codeql_eligible, codeql_install, cargo_audit_install,
            codeql_step_timeout_seconds, codeql_scopes_limit, codeql_scope_mode,
            codeql_scope_offset, codeql_disabled),
            "tools": tools, "skills": [{"type": "custom", "id": args.source_skill_id}],
            "max_steps": 24 if codeql_disabled else 60, "max_output_tokens": 6000,
            "reasoning": {"effort": "medium"}, "background": True}
        response = api(key, "", payload)
        response_id = response.get("id")
        if not response_id:
            raise RuntimeError("Agent did not return a response ID")
        state = {"repo": args.github_repo, "commit": args.github_ref,
            "skill_id": args.source_skill_id, "response_id": response_id,
            "status": response.get("status"), "model": args.model,
            "max_lockfiles_per_manager": lockfile_limit,
            "max_codeql_languages": codeql_limit,
            "max_codeql_scopes_per_language": codeql_scopes_limit,
            "codeql_scope_mode": codeql_scope_mode,
            "codeql_scope_offset": codeql_scope_offset,
            "codeql_eligible": codeql_eligible, "codeql_install": codeql_install,
            "codeql_disabled": codeql_disabled,
            "codeql_step_timeout_seconds": codeql_step_timeout_seconds,
            "cargo_audit_install": cargo_audit_install}
        audit_campaign.atomic_json(args.state, state)
    deadline = time.monotonic() + args.max_minutes * 60 if args.max_minutes else float("inf")
    while True:
        response = api(key, "/" + response_id)
        status = response.get("status")
        state["status"] = status
        audit_campaign.atomic_json(args.state, state)
        if status not in ("queued", "in_progress"):
            break
        if time.monotonic() >= deadline:
            return state
        time.sleep(min(20, max(0, deadline - time.monotonic())))
    state["usage"] = response.get("usage", {})
    if status not in ("completed", "incomplete"):
        state["error"] = response.get("error")
        audit_campaign.atomic_json(args.state, state)
        return state
    try:
        receipt = extract_receipt(response)
        if receipt.get("commit") != args.github_ref or receipt.get("repo") != args.github_repo:
            raise ValueError("Static receipt source revision does not match the request")
        if receipt.get("max_lockfiles_per_manager") != lockfile_limit:
            raise ValueError("Static receipt did not execute the requested lockfile budget")
        if "max_codeql_languages" in state and receipt.get("max_codeql_languages") != codeql_limit:
            raise ValueError("Static receipt did not execute the requested CodeQL language budget")
        if ("max_codeql_scopes_per_language" in state
                and receipt.get("max_codeql_scopes_per_language") != codeql_scopes_limit):
            raise ValueError("Static receipt did not execute the requested CodeQL scope budget")
        if "codeql_scope_mode" in state and receipt.get("codeql_scope_mode") != codeql_scope_mode:
            raise ValueError("Static receipt did not execute the requested CodeQL scope mode")
        if "codeql_scope_offset" in state and receipt.get("codeql_scope_offset", 0) != codeql_scope_offset:
            raise ValueError("Static receipt did not execute the requested CodeQL scope offset")
        if ("codeql_step_timeout_seconds" in state and
                receipt.get("codeql_step_timeout_seconds") != codeql_step_timeout_seconds):
            raise ValueError("Static receipt did not execute the requested CodeQL step timeout")
        if codeql_eligible and receipt.get("codeql_eligible") is not True:
            raise ValueError("Static receipt did not establish requested CodeQL eligibility")
        if not codeql_disabled and receipt.get("codeql_auto_install") != (codeql_install == "auto"):
            raise ValueError("Static receipt did not execute requested CodeQL install mode")
        validate_codeql_receipt(receipt, codeql_disabled)
        if "cargo_audit_install" in state and receipt.get("cargo_audit_auto_install") != (
                cargo_audit_install == "auto"):
            raise ValueError("Static receipt did not execute requested cargo-audit install mode")
        files = api(key, "/" + response_id + "/files").get("data", [])
        saved = {}
        for filename, destination in (("baseline.json", args.baseline),
                ("dashboard.html", args.dashboard)):
            matches = [row for row in files if row.get("filename") == filename]
            if len(matches) != 1:
                raise ValueError("Expected shared file missing: " + filename)
            content = api(key, "/" + response_id + "/files/" + matches[0]["id"] + "/content", raw=True)
            content, adjustment = normalize_download(content, matches[0]["bytes"], filename)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
            saved[filename] = {"path": str(destination), "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest()}
            if adjustment:
                saved[filename]["transport_adjustment"] = adjustment
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        if baseline.get("schema_version") != receipt.get("report_schema") or not isinstance(
                baseline.get("security_review"), dict):
            raise ValueError("Downloaded baseline failed schema check")
        state["receipt"] = receipt
        state["files"] = saved
        state["status"] = "verified"
        state.pop("error", None)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        state["status"] = "artifact_validation_failed"
        state["error"] = str(exc)
    audit_campaign.atomic_json(args.state, state)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--github-repo", required=True)
    parser.add_argument("--github-ref", required=True)
    parser.add_argument("--source-skill-id",
        help="""API Project custom skill carrying the verified Cyberplexity harness; omit it to publish \
the bundled harness to this API Project, or reuse the one published earlier""")
    parser.add_argument("--github-connector", action="store_true")
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--dashboard", required=True, type=Path)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--model", default="anthropic/claude-sonnet-5-5")
    parser.add_argument("--max-minutes", type=int, default=90,
        help="Maximum local polling time for the background Sandbox job; resume the same response afterward")
    parser.add_argument("--max-lockfiles-per-manager", type=int, default=6,
        help="Audit this many lockfiles per npm/pnpm manager; 0 means all. Every skipped lockfile is recorded")
    parser.add_argument("--max-codeql-languages", type=int, default=2,
        help="Analyze this many supported no-build languages when CodeQL is installed; 0 means all")
    parser.add_argument("--max-codeql-scopes-per-language", type=int, default=2,
        help="Analyze this many package scopes per selected CodeQL language; 0 means all")
    parser.add_argument("--codeql-scope-mode", choices=("auto", "repository", "packages"), default="auto",
        help="Automatically partition large JS/TS monorepos, force whole repository, or force package scopes")
    parser.add_argument("--codeql-scope-offset", type=int, default=0,
        help="Start CodeQL at this zero-based scope index to audit later scopes in another wave")
    parser.add_argument("--codeql-step-timeout-seconds", type=int, default=1800,
        help="Time limit for each CodeQL database or analysis command in remote Sandbox")
    parser.add_argument("--codeql-eligible", action="store_true",
        help="Confirm CodeQL use rights for other source; public GitHub open-source repos are checked by default")
    parser.add_argument("--no-codeql", action="store_true", help="Skip CodeQL while running other scanners")
    parser.add_argument("--codeql-install", choices=("auto", "never"), default="auto",
        help="Install verified per-language CodeQL bundles inside Agent Sandbox when eligible")
    parser.add_argument("--cargo-audit-install", choices=("auto", "never"), default="auto",
        help="Install the official RustSec cargo-audit package inside Agent Sandbox when Rust lockfiles are selected")
    args = parser.parse_args()
    if min(args.max_minutes, args.max_lockfiles_per_manager,
            args.max_codeql_languages, args.max_codeql_scopes_per_language,
            args.codeql_scope_offset) < 0 \
            or not 60 <= args.codeql_step_timeout_seconds <= 7200:
        parser.error("Time and scanner budgets must be nonnegative")
    if not re.fullmatch(r"[0-9a-f]{40}", args.github_ref):
        parser.error("--github-ref must be a 40-character Git commit")
    try:
        perplexity_skill_archive.resolve_source_skill(args)
        state = run(args)
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"perplexity_remote_static: {exc}\n")
    print(json.dumps({"status": state.get("status"), "response_id": state.get("response_id"),
        "error": state.get("error"), "files": state.get("files")}, indent=2))
    if state.get("status") != "verified":
        parser.exit(2)


if __name__ == "__main__":
    print("[superseded] use scripts/review.py --where cloud for the full review; this Agent Sandbox "
          "route skips the Embeddings, Decisions and Orchestrator stages.", file=sys.stderr)
    main()
