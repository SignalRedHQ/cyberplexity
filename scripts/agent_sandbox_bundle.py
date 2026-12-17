#!/usr/bin/env python3
"""Build a Perplexity custom skill carrying a verified source-only test snapshot."""
from __future__ import annotations

import argparse
from pathlib import Path
import tempfile
import zipfile

import computer_bundle


def build(output: Path):
    root = Path(__file__).resolve().parents[1]
    skill = root / "skills" / "cyberplexity-remote-test"
    if output.exists():
        raise ValueError("Output already exists")
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "source.zip"
        details = computer_bundle.build(root, source)
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for name in ("SKILL.md", "verify_source.py", "run_checks.py", "run_static.py"):
                archive.write(skill / name, "cyberplexity-remote-test/" + name)
            archive.write(source, "cyberplexity-remote-test/source.zip")
    return {"bundle": str(output), "source_files": details["files"],
        "source_manifest_sha256": details["manifest_sha256"], "bytes": output.stat().st_size}


def main():
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.output), indent=2))


if __name__ == "__main__":
    main()
