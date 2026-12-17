#!/usr/bin/env python3
"""Verify and extract a Cyberplexity source snapshot in Perplexity Sandbox."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tempfile
import zipfile


def verify(archive_path: Path):
    with zipfile.ZipFile(archive_path) as archive:
        all_entries = archive.infolist()
        if len(all_entries) > 1000 or sum(info.file_size for info in all_entries) > 32 * 1024 * 1024:
            raise ValueError("Source archive exceeds verification limits")
        entries = [info for info in all_entries if not info.is_dir()]
        all_names = [info.filename for info in all_entries]
        names = [info.filename for info in entries]
        if len(all_names) != len(set(all_names)):
            raise ValueError("Duplicate archive path")
        for name in all_names:
            path = PurePosixPath(name)
            if ("\\" in name or path.as_posix() != name.rstrip("/")
                    or path.is_absolute() or ".." in path.parts or len(path.parts) < 2
                    or path.parts[0] != "cyberplexity"):
                raise ValueError("Unsafe archive path")
        if any(((info.external_attr >> 16) & 0o170000) == 0o120000 for info in all_entries):
            raise ValueError("Symlink entry is not allowed")
        manifest_name = "cyberplexity/COMPUTER-MANIFEST.json"
        if names.count(manifest_name) != 1:
            raise ValueError("Missing source manifest")
        manifest = json.loads(archive.read(manifest_name))
        expected = manifest.get("files")
        if not isinstance(expected, dict) or set(names) - {manifest_name} != {
                "cyberplexity/" + name for name in expected}:
            raise ValueError("Manifest and archive paths differ")
        for name, digest in expected.items():
            if not isinstance(digest, str) or hashlib.sha256(
                    archive.read("cyberplexity/" + name)).hexdigest() != digest:
                raise ValueError("SHA-256 mismatch: " + name)
        output = Path(tempfile.mkdtemp(prefix="cyberplexity-review-"))
        archive.extractall(output)
    return {"project_root": str(output / "cyberplexity"), "verified_files": len(expected)}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_source.py source.zip")
    print(json.dumps(verify(Path(sys.argv[1]))))
