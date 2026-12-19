#!/usr/bin/env python3
"""Publish a verified custom-skill ZIP to the Perplexity Agent API."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import sys
import tempfile
import time
from urllib import error, parse, request
import zipfile

import deep_audit

API = "https://api.perplexity.ai/v1/skills"
MAX_BYTES = 32 * 1024 * 1024


def inspect_archive(path: Path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_BYTES:
        raise ValueError("Expected a regular skill ZIP of at most 32 MiB")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        files = [item for item in entries if not item.is_dir()]
        if not files or sum(item.file_size for item in files) > MAX_BYTES:
            raise ValueError("Skill ZIP has no files or exceeds 32 MiB uncompressed")
        if len({item.filename for item in files}) != len(files):
            raise ValueError("Skill ZIP contains duplicate filenames")
        roots = set()
        for item in files:
            parts = PurePosixPath(item.filename).parts
            if (len(parts) < 2 or item.filename.startswith("/") or
                    any(part in ("", ".", "..") for part in parts) or
                    (item.external_attr >> 16) & 0o170000 == 0o120000):
                raise ValueError("Skill ZIP contains an unsafe path or symlink")
            roots.add(parts[0])
        if len(roots) != 1:
            raise ValueError("Skill ZIP must have one top-level directory")
        name = roots.pop()
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,100}", name):
            raise ValueError("Invalid skill name")
        skill_path = name + "/SKILL.md"
        if [item.filename for item in files].count(skill_path) != 1:
            raise ValueError("Skill ZIP needs one root SKILL.md")
        header = archive.read(skill_path, pwd=None).decode("utf-8", errors="strict")[:500]
        if not re.search(r"(?m)^name:\s*" + re.escape(name) + r"\s*$", header):
            raise ValueError("SKILL.md name does not match ZIP directory")
    return {"name": name, "archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "archive_bytes": path.stat().st_size, "uncompressed_bytes": sum(item.file_size for item in files)}


def _send(req, attempts=4):
    for attempt in range(attempts):
        try:
            with request.urlopen(req, timeout=120) as response:
                return json.load(response)
        except error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 == attempts:
                raise RuntimeError(f"Perplexity skill HTTP {exc.code}") from None
            hint = exc.headers.get("Retry-After", "")
            time.sleep(min(20, int(hint) if hint.isdigit() else 2 ** (attempt + 1)))


def publish(path: Path, key: str, existing_id=None, expected_revision=None):
    info = inspect_archive(path)
    if bool(existing_id) != bool(expected_revision):
        raise ValueError("Existing ID and expected revision are required together")
    if existing_id:
        if not re.fullmatch(r"skill_[A-Za-z0-9]+", existing_id):
            raise ValueError("Invalid existing skill ID")
        current = _send(request.Request(API + "/" + existing_id,
            headers={"Authorization": "Bearer " + key}))
        if current.get("name") != info["name"] or str(current.get("latest_revision")) != str(expected_revision):
            raise ValueError("Hosted skill name or revision changed")
    boundary = secrets.token_hex(20)
    payload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="{path.name}"\r\nContent-Type: application/zip\r\n\r\n').encode()
    payload += path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    url = API + ("/" + existing_id + "?" + parse.urlencode({"expected_revision": expected_revision})
        if existing_id else "")
    result = _send(request.Request(url, payload, method="PUT" if existing_id else "POST",
        headers={"Authorization": "Bearer " + key,
            "Content-Type": f"multipart/form-data; boundary={boundary}"}))
    if (result.get("name") != info["name"] or
            not re.fullmatch(r"skill_[A-Za-z0-9]+", str(result.get("skill_id", ""))) or
            (existing_id and result["skill_id"] != existing_id)):
        raise ValueError("Unexpected skill upload response")
    return {**info, "skill_id": result["skill_id"],
        "revision": result.get("latest_revision")}


SOURCE_SKILL_STATE = Path(__file__).resolve().parents[1] / ".cyberplexity-skills.sandbox.json"


def ensure_source_skill(key: str, state_path: Path = SOURCE_SKILL_STATE):
    """Publish the harness bundle the Sandbox routes run, and revise it only when its files change.

    The record of the hosted skill stays outside the bundle, so publishing does not change
    what the next build contains.
    """
    import agent_sandbox_bundle
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / "cyberplexity-remote-test.zip"
        details = agent_sandbox_bundle.build(archive)
        with zipfile.ZipFile(archive) as bundle:
            # ZIP bytes carry timestamps; the source manifest and runner files identify the content.
            parts = sorted((item.filename, hashlib.sha256(bundle.read(item)).hexdigest())
                for item in bundle.infolist() if not item.filename.endswith("/source.zip"))
        digest = hashlib.sha256(json.dumps([details["source_manifest_sha256"], parts]).encode()).hexdigest()
        if state.get("content_sha256") == digest and re.fullmatch(r"skill_[A-Za-z0-9]+", str(state.get("skill_id"))):
            return {**state, "action": "reused"}
        result = publish(archive, key, state.get("skill_id"), state.get("revision"))
    record = {"skill_id": result["skill_id"], "revision": result["revision"], "name": result["name"],
        "content_sha256": digest, "source_manifest_sha256": details["source_manifest_sha256"]}
    temp = state_path.with_name(state_path.name + ".tmp")
    temp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    temp.replace(state_path)
    return {**record, "action": "revised" if state.get("skill_id") else "created"}


def resolve_source_skill(args):
    """Fill in args.source_skill_id for a Sandbox route when the caller did not name one."""
    if args.source_skill_id:
        return
    deep_audit.load_env(args.env_file)
    key = os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        raise ValueError("PERPLEXITY_API_KEY is required to publish the harness skill")
    skill = ensure_source_skill(key)
    args.source_skill_id = skill["skill_id"]
    print(f"Harness skill {skill['skill_id']} {skill['action']} (revision {skill['revision']})", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--existing-id")
    parser.add_argument("--expected-revision")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    deep_audit.load_env(args.env_file)
    key = os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        parser.error("PERPLEXITY_API_KEY is required")
    if args.output and args.output.exists():
        parser.error("Output already exists")
    try:
        result = publish(args.archive, key, args.existing_id, args.expected_revision)
        if args.output:
            args.output.write_text(json.dumps(result, indent=2) + "\n")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"perplexity_skill_archive: {exc}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
