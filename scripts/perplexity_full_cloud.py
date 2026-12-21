#!/usr/bin/env python3
"""Run static scanners and iterative source waves in Perplexity Agent Sandbox.

Superseded by `scripts/review.py --where cloud`, which runs the full harness with every
Perplexity tool in a Computer cloud session. This Agent Sandbox route runs an Agent-only
source audit without Embeddings, Decisions or Orchestrator.
"""
from __future__ import annotations

import argparse
import sys
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace
import zipfile

import audit_campaign
import deep_audit
import perplexity_cloud
import perplexity_remote_static
import perplexity_skill_archive
import perplexity_snapshot


def run(args):
    directory = args.state_dir
    directory.mkdir(parents=True, exist_ok=True)
    static_args = SimpleNamespace(github_repo=args.github_repo, github_ref=args.github_ref,
        source_skill_id=args.source_skill_id, github_connector=args.github_connector,
        state=directory / "static-state.json", baseline=directory / "baseline.json",
        dashboard=directory / "baseline.html", env_file=args.env_file,
        model=args.model, max_minutes=args.static_max_minutes,
        max_lockfiles_per_manager=args.max_lockfiles_per_manager,
        max_codeql_languages=args.max_codeql_languages,
        max_codeql_scopes_per_language=getattr(args, "max_codeql_scopes_per_language", 2),
        codeql_scope_mode=getattr(args, "codeql_scope_mode", "auto"),
        codeql_scope_offset=getattr(args, "codeql_scope_offset", 0),
        codeql_eligible=getattr(args, "codeql_eligible", False),
        no_codeql=getattr(args, "no_codeql", False),
        codeql_install=getattr(args, "codeql_install", "auto"),
        codeql_step_timeout_seconds=getattr(args, "codeql_step_timeout_seconds", 1800),
        cargo_audit_install=getattr(args, "cargo_audit_install", "auto"))
    static = perplexity_remote_static.run(static_args)
    if static.get("status") != "verified":
        return {"stage": "static", "status": static.get("status"),
            "response_id": static.get("response_id"), "error": static.get("error")}
    cloud_args = SimpleNamespace(github_repo=args.github_repo, github_ref=args.github_ref,
        github_connector=args.github_connector, state=directory / "cloud-state.json",
        output=directory / "cloud-ledger.json", baseline_report=static_args.baseline,
        baseline_commit=args.github_ref, enriched_report=directory / "combined.json",
        audit_brief=args.audit_brief, env_file=args.env_file, model=args.model,
        areas_per_wave=args.areas_per_wave, max_waves=args.max_waves,
        max_minutes=args.audit_max_minutes, max_requests=args.max_requests,
        agent_output_tokens=args.agent_output_tokens,
        area_max_steps=args.area_max_steps, revisit_max_steps=args.revisit_max_steps,
        focus_prefix=args.focus_prefix, analogy_areas_per_wave=args.analogy_areas_per_wave,
        analogy_search_batches=args.analogy_search_batches,
        similar_product=args.similar_product, initial_lens=args.initial_lens)
    cloud = perplexity_cloud.run(cloud_args)
    conversation = None
    if cloud_args.enriched_report.is_file():
        combined = json.loads(cloud_args.enriched_report.read_text(encoding="utf-8"))
        execution = combined["security_review"].setdefault("scanner_execution", {})
        execution.setdefault("environment", "perplexity_agent_sandbox")
        execution.setdefault("static_response_id", static.get("response_id"))
        execution.setdefault("source_skill_id", args.source_skill_id)
        execution.setdefault("receipt_source",
            (static.get("receipt") or {}).get("receipt_source", "runner_marker"))
        execution.setdefault("scanner_scopes", (static.get("receipt") or {}).get("scanner_scopes", []))
        execution["imported_reports"] = (combined.get("security_scanners") or {}).get("reports", [])
        audit_campaign.atomic_json(cloud_args.enriched_report, combined)
        if getattr(args, "publish_snapshot", False):
            deep_audit.load_env(args.env_file)
            key = os.environ.get("PERPLEXITY_API_KEY")
            if not key:
                raise ValueError("PERPLEXITY_API_KEY is required for snapshot publication")
            conversation = perplexity_snapshot.publish_report(cloud_args.enriched_report,
                directory / "conversation-skill-state.json", key)
    return {"stage": "audit", "status": cloud.get("status"),
        "static_response_id": static.get("response_id"),
        "coverage": cloud.get("coverage"), "combined_report": str(cloud_args.enriched_report),
        "cloud_ledger": str(cloud_args.output), "conversation_skill": conversation}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--github-repo", required=True)
    parser.add_argument("--github-ref", required=True,
        help="Exact 40-character commit shared by both remote stages")
    parser.add_argument("--source-skill-id",
        help="""API Project custom skill carrying the verified Cyberplexity harness; omit it to publish \
the bundled harness to this API Project, or reuse the one published earlier""")
    parser.add_argument("--github-connector", action="store_true")
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--model", default="anthropic/claude-sonnet-5-5")
    parser.add_argument("--static-max-minutes", type=int, default=90,
        help="Maximum local polling time for the remote static job before a resumable pause")
    parser.add_argument("--max-lockfiles-per-manager", type=int, default=6,
        help="Audit this many lockfiles per npm/pnpm manager; 0 means all. Skipped scopes remain in the receipt")
    parser.add_argument("--max-codeql-languages", type=int, default=2,
        help="Analyze this many supported no-build languages when CodeQL is installed; 0 means all")
    parser.add_argument("--max-codeql-scopes-per-language", type=int, default=2,
        help="Analyze this many package scopes per selected CodeQL language; 0 means all")
    parser.add_argument("--codeql-scope-mode", choices=("auto", "repository", "packages"), default="auto",
        help="Automatically partition large JS/TS monorepos, force whole repository, or force package scopes")
    parser.add_argument("--codeql-scope-offset", type=int, default=0,
        help="Start CodeQL at this zero-based scope index for a later scanner wave")
    parser.add_argument("--codeql-step-timeout-seconds", type=int, default=1800,
        help="Time limit for each CodeQL database or analysis command in remote Sandbox")
    parser.add_argument("--codeql-eligible", action="store_true",
        help="Confirm CodeQL use rights for other source; public GitHub open-source repos are checked by default")
    parser.add_argument("--no-codeql", action="store_true", help="Skip CodeQL while running other scanners")
    parser.add_argument("--codeql-install", choices=("auto", "never"), default="auto",
        help="Install CodeQL inside Agent Sandbox when eligible and missing")
    parser.add_argument("--cargo-audit-install", choices=("auto", "never"), default="auto",
        help="Install RustSec cargo-audit inside Agent Sandbox when Rust lockfiles are selected")
    parser.add_argument("--audit-max-minutes", type=int, default=60)
    parser.add_argument("--max-waves", type=int, default=1)
    parser.add_argument("--areas-per-wave", type=int, default=8)
    parser.add_argument("--max-requests", type=int, default=0)
    parser.add_argument("--agent-output-tokens", type=int, default=8000)
    parser.add_argument("--area-max-steps", type=int, default=16)
    parser.add_argument("--revisit-max-steps", type=int, default=24)
    parser.add_argument("--analogy-areas-per-wave", type=int, default=2)
    parser.add_argument("--analogy-search-batches", type=int, default=3)
    parser.add_argument("--focus-prefix", action="append", default=[])
    parser.add_argument("--similar-product", action="append", default=[])
    parser.add_argument("--audit-brief", type=Path)
    parser.add_argument("--initial-lens", choices=perplexity_cloud.audit_campaign.LENS_KEYS)
    parser.add_argument("--publish-snapshot", action="store_true",
        help="Publish the full combined report to an updateable Perplexity custom skill for Agent follow-ups")
    args = parser.parse_args()
    if (min(args.static_max_minutes, args.audit_max_minutes, args.max_waves,
            args.max_lockfiles_per_manager,
            args.max_codeql_languages,
            args.max_codeql_scopes_per_language,
            args.codeql_scope_offset,
            args.max_requests, args.analogy_areas_per_wave) < 0 or args.areas_per_wave < 1
            or not 4 <= args.area_max_steps <= 60 or not 4 <= args.revisit_max_steps <= 60
            or not 1 <= args.analogy_search_batches <= 4
            or not 1000 <= args.agent_output_tokens <= 32000
            or not 60 <= args.codeql_step_timeout_seconds <= 7200):
        parser.error("Invalid budget")
    if not re.fullmatch(r"[0-9a-f]{40}", args.github_ref):
        parser.error("--github-ref must be a 40-character Git commit")
    try:
        perplexity_skill_archive.resolve_source_skill(args)
        result = run(args)
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"perplexity_full_cloud: {exc}\n")
    print(json.dumps(result, indent=2))
    if result["stage"] != "audit":
        parser.exit(2)


if __name__ == "__main__":
    print("[superseded] use scripts/review.py --where cloud for the full review; this Agent Sandbox "
          "route skips the Embeddings, Decisions and Orchestrator stages.", file=sys.stderr)
    main()
