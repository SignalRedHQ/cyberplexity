#!/usr/bin/env python3
"""Repair a legacy report whose one CodeQL scope emitted scope-relative paths."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from urllib import request
from urllib.parse import unquote


def github_tree(repo: str, commit: str):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid GitHub repository")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected a pinned 40-character Git commit")
    url = f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1"
    req = request.Request(url, headers={"User-Agent": "cyberplexity-audit",
        "Accept": "application/vnd.github+json"})
    with request.urlopen(req, timeout=60) as response:
        raw = response.read(20 * 1024 * 1024 + 1)
    if len(raw) > 20 * 1024 * 1024:
        raise ValueError("Pinned GitHub tree response exceeds 20 MiB")
    tree = json.loads(raw)
    if tree.get("truncated") or not isinstance(tree.get("tree"), list):
        raise ValueError("Pinned GitHub tree is incomplete")
    return {item["path"] for item in tree["tree"] if item.get("type") == "blob"}, \
        hashlib.sha256(raw).hexdigest()


def repair(report: dict, paths: set[str], repo: str, commit: str, tree_sha256: str,
           source_sha256: str):
    review = report.get("security_review") or {}
    scopes = [row for row in (review.get("scanner_execution") or {}).get("scanner_scopes", [])
        if row.get("tool") == "codeql" and row.get("state") == "completed"]
    if len(scopes) != 1:
        raise ValueError("Expected exactly one completed legacy CodeQL scope")
    scope = scopes[0]["scope"]
    if not isinstance(scope, str) or scope in ("", ".") or ".." in PurePosixPath(scope).parts:
        raise ValueError("Expected a safe subdirectory CodeQL scope")
    if report.get("schema_version") != 8 or review.get("scanner_execution", {}).get("path_repair"):
        raise ValueError("Expected an unrepaired schema 8 report")
    scanner = report.get("security_scanners") or {}
    codeql = [row for row in scanner.get("findings", []) if row.get("tool") == "codeql"]
    if not codeql:
        raise ValueError("No CodeQL signals to repair")
    original = set()
    for row in codeql:
        original.add(row.get("file"))
        original.update(step.get("file") for step in row.get("flow_steps", []))
    if None in original or "" in original:
        raise ValueError("CodeQL signal has an empty path")
    mapping = {}
    for raw in original:
        decoded = unquote(raw)
        relative = PurePosixPath(decoded)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("CodeQL signal has an unsafe path")
        candidate = str(PurePosixPath(scope) / relative)
        if decoded in paths and candidate in paths:
            raise ValueError("CodeQL path is ambiguous at repository and scope roots: " + raw)
        if decoded in paths:
            mapping[raw] = decoded
        elif candidate in paths:
            mapping[raw] = candidate
        else:
            raise ValueError("CodeQL path not found at pinned commit: " + raw)
    changes = 0
    def rewrite(item):
        nonlocal changes
        if not isinstance(item, dict):
            return
        value = item.get("file")
        if value in mapping and value != mapping[value]:
            item["file"] = mapping[value]
            changes += 1
    for row in codeql:
        rewrite(row)
        for step in row.get("flow_steps", []):
            rewrite(step)
    for finding in review.get("findings", []):
        evidences = [item for item in finding.get("evidence", []) if item.get("tool") == "codeql"]
        if not evidences:
            continue
        rewrite(finding.get("location"))
        for evidence in evidences:
            rewrite(evidence.get("location"))
            for step in evidence.get("flow_steps", []):
                rewrite(step)
    review["scanner_execution"]["path_repair"] = {
        "source_baseline_sha256": source_sha256, "repository": repo, "commit": commit,
        "scope": scope, "pinned_tree_response_sha256": tree_sha256,
        "unique_paths_verified": len(mapping), "location_fields_rewritten": changes,
        "method": "scope_relative_codeql_paths_validated_against_pinned_github_tree"}
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--static-state", type=Path, required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output already exists")
    raw = args.report.read_bytes()
    state = json.loads(args.static_state.read_text(encoding="utf-8"))
    if (state.get("status") != "verified" or state.get("repo") != args.repo
            or state.get("commit") != args.commit
            or (state.get("files") or {}).get("baseline.json", {}).get("sha256")
                != hashlib.sha256(raw).hexdigest()):
        raise ValueError("Report does not match verified pinned remote static state")
    report = json.loads(raw)
    paths, tree_hash = github_tree(args.repo, args.commit)
    count = repair(report, paths, args.repo, args.commit, tree_hash,
        hashlib.sha256(raw).hexdigest())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
    print(json.dumps({"output": str(args.output), "location_fields_rewritten": count,
        "unique_paths_verified": report["security_review"]["scanner_execution"]["path_repair"]
            ["unique_paths_verified"]}))


if __name__ == "__main__":
    main()
