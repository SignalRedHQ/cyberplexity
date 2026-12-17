#!/usr/bin/env python3
"""Package Cyberplexity source for a Perplexity Computer sandbox test.

Only explicitly listed source trees and project files are included. Other hidden
files, local reports, build output, caches and common credential names are skipped.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import zipfile

ROOT_FILES = ("Cargo.toml", "Cargo.lock", "README.md", ".cyberplexity-skills.json")
TREES = ("src", "scripts", "tests", "ui", "rules", "skills", "docs")
SKIP_PARTS = {"__pycache__", ".git", ".pytest_cache", ".ruff_cache", "node_modules", "target"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".log"}
SOURCE_SUFFIXES = {".rs", ".py", ".js", ".css", ".html", ".json", ".toml", ".md", ".yml", ".yaml", ".sql"}
SENSITIVE_NAMES = {"credentials.json", "secrets.json", "token.json", "private_key.json"}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx"}


def safe_name(path):
    name = path.name.lower()
    suffix = path.suffix.lower()
    return suffix in SOURCE_SUFFIXES and suffix not in SENSITIVE_SUFFIXES and name not in SENSITIVE_NAMES


def source_files(root):
    paths = [root / name for name in ROOT_FILES if (root / name).is_file() and not (root / name).is_symlink()]
    for tree in TREES:
        folder = root / tree
        if not folder.is_dir():
            continue
        for path in folder.rglob("*"):
            if not path.is_file() or path.is_symlink() or any(part.startswith(".") or part in SKIP_PARTS for part in path.relative_to(root).parts):
                continue
            if path.suffix in SKIP_SUFFIXES or not safe_name(path):
                continue
            paths.append(path)
    return sorted(set(paths))


def build(root, output):
    root = root.resolve()
    if output.exists():
        raise ValueError("Output already exists")
    files = source_files(root)
    manifest = {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in files}
    manifest_bytes = json.dumps({"schema_version": 1, "files": manifest}, indent=2).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files:
            relative = path.relative_to(root).as_posix()
            archive.write(path, "cyberplexity/" + relative)
        archive.writestr("cyberplexity/COMPUTER-MANIFEST.json", manifest_bytes)
    return {"output": str(output), "files": len(files), "bytes": output.stat().st_size,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    print(json.dumps(build(root, args.output), indent=2))


if __name__ == "__main__":
    main()
