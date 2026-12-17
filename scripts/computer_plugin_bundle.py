#!/usr/bin/env python3
"""Package Cyberplexity as a Perplexity Computer Agent Plugin."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import tempfile
import zipfile

import computer_bundle

MAX_UNCOMPRESSED = 20 * 1024 * 1024


def build(output: Path):
    root = Path(__file__).resolve().parents[1]
    if output.exists():
        raise ValueError("Output already exists")
    skill = root / "skills" / "cyberplexity-computer"
    runner = root / "skills" / "cyberplexity-remote-test"
    manifest = {
        "name": "cyberplexity-security-audit",
        "version": "0.29.0",
        "description": "Evidence-first security audit waves with local scanners and optional Breachloom handoff in Perplexity Computer.",
        "skills": "./skills/",
        "interface": {"displayName": "Cyberplexity Security Audit",
            "shortDescription": "Iterative source audit and scanner workflow",
            "category": "Developer Tools"},
    }
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "source.zip"
        source_details = computer_bundle.build(root, source)
        entries = {
            "plugin.json": json.dumps(manifest, indent=2).encode(),
            "skills/cyberplexity-security-audit/SKILL.md": (skill / "SKILL.md").read_bytes(),
            "skills/cyberplexity-security-audit/source.zip": source.read_bytes(),
            "skills/cyberplexity-security-audit/verify_source.py": (runner / "verify_source.py").read_bytes(),
            "skills/cyberplexity-security-audit/run_static.py": (runner / "run_static.py").read_bytes(),
            "skills/cyberplexity-security-audit/report_query.py": (root / "scripts" / "report_query.py").read_bytes(),
        }
        if sum(len(data) for data in entries.values()) > MAX_UNCOMPRESSED:
            raise ValueError("Computer plugin exceeds 20 MB uncompressed")
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
    return {"plugin": str(output), "files": len(entries),
        "uncompressed_bytes": sum(len(data) for data in entries.values()),
        "archive_bytes": output.stat().st_size,
        "verified_source_files": source_details["files"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.output), indent=2))


if __name__ == "__main__":
    main()
