#!/usr/bin/env python3
"""Publish a pinned report as a versioned Perplexity conversation skill."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib import request
import zipfile

import audit_campaign
import deep_audit
import perplexity_skill_archive
import report_projection_bundle


def source_identity(report: dict):
    if report.get("schema_version") != 8:
        raise ValueError("Expected Cyberplexity schema 8")
    audit = (report.get("security_review") or {}).get("perplexity_audit") or {}
    repo, commit = audit.get("source_repository"), audit.get("source_commit")
    if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Report has no pinned source repository")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Report has no pinned source commit")
    return repo, commit


def skill_name(repo, commit):
    slug = re.sub(r"[^a-z0-9-]+", "-", repo.lower().replace("/", "-")).strip("-")[:48].strip("-")
    suffix = hashlib.sha256(repo.encode()).hexdigest()[:8]
    return f"cyberplexity-review-{slug}-{commit[:12]}-{suffix}"


def archive_content_sha256(path: Path):
    """Fingerprint file names and bytes, independent of ZIP timestamps."""
    digest = hashlib.sha256()
    with zipfile.ZipFile(path) as archive:
        for name in sorted(archive.namelist()):
            payload = archive.read(name)
            digest.update(name.encode("utf-8"))
            digest.update(len(payload).to_bytes(8, "big"))
            digest.update(payload)
    return digest.hexdigest()


def publish_report(report_path: Path, state_path: Path, key: str):
    if not report_path.is_file() or report_path.is_symlink():
        raise ValueError("Expected a regular report JSON file")
    payload = report_path.read_bytes()
    report = json.loads(payload)
    repo, commit = source_identity(report)
    digest = hashlib.sha256(payload).hexdigest()
    name = skill_name(repo, commit)
    prior = json.loads(state_path.read_text()) if state_path.is_file() else None
    if prior:
        if (prior.get("source_repository"), prior.get("source_commit"), prior.get("name")) != (
                repo, commit, name):
            raise ValueError("Conversation skill state belongs to another source snapshot")
    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / "conversation.zip"
        details = report_projection_bundle.build(report_path, archive, name=name)
        bundle_digest = archive_content_sha256(archive)
        if prior and prior.get("report_sha256") == digest and \
                prior.get("bundle_content_sha256") == bundle_digest:
            hosted = perplexity_skill_archive._send(request.Request(
                perplexity_skill_archive.API + "/" + prior["skill_id"],
                headers={"Authorization": "Bearer " + key}))
            if (hosted.get("name"), str(hosted.get("latest_revision"))) != (
                    name, str(prior.get("revision"))):
                raise ValueError("Hosted conversation skill differs from local state")
            return prior
        uploaded = perplexity_skill_archive.publish(archive, key,
            prior.get("skill_id") if prior else None,
            prior.get("revision") if prior else None)
    result = {"source_repository": repo, "source_commit": commit,
        "name": name, "report_sha256": digest, "report_bytes": len(payload),
        "skill_id": uploaded["skill_id"], "revision": uploaded["revision"],
        "bundle_bytes": details["bundle_bytes"],
        "bundle_content_sha256": bundle_digest}
    audit_campaign.atomic_json(state_path, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    args = parser.parse_args()
    deep_audit.load_env(args.env_file)
    key = os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        parser.error("PERPLEXITY_API_KEY is required")
    try:
        result = publish_report(args.report, args.state, key)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"perplexity_snapshot: {exc}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
