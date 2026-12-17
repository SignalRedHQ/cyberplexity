#!/usr/bin/env python3
"""Package a Cyberplexity JSON snapshot and its query tool as a Perplexity skill."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import zipfile

import report_query

MAX_UNCOMPRESSED = 32 * 1024 * 1024


def build(report: Path, output: Path, name: str | None = None, compressed=False):
    root = Path(__file__).resolve().parents[1]
    if output.exists():
        raise ValueError("Output already exists")
    if not report.is_file() or report.is_symlink():
        raise ValueError("Expected a regular JSON report")
    if report.suffix.lower() != ".json":
        raise ValueError("Report must end in .json")
    payload = report.read_bytes()
    if compressed and len(payload) > report_query.MAX_SNAPSHOT_BYTES:
        raise ValueError("Compressed snapshot exceeds query tool's 128 MiB limit")
    _, kind, _ = report_query.load(report)
    digest = hashlib.sha256(payload).hexdigest()
    name = name or "cyberplexity-snapshot-" + digest[:12]
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,100}", name):
        raise ValueError("Invalid snapshot skill name")
    code = (root / "scripts" / "report_query.py").read_bytes()
    tests = (root / "scripts" / "test_report_query.py").read_bytes()
    scanner_pointer = ("/security_review/scanner_execution"
        if kind == "cyberplexity-report" else "/scanner_execution")
    report_name = "report.json.gz" if compressed else "report.json"
    verification = (f"Verify the decompressed SHA-256 of `report.json.gz` equals `{digest}` "
        "with `gzip -cd report.json.gz | sha256sum` before querying it. "
        if compressed else f"Verify `sha256sum report.json` equals `{digest}` before using it. ")
    skill = (f"---\nname: {name}\n"
        "description: Load when answering follow-up questions about this Cyberplexity review snapshot; query the full JSON by view, record, area, or JSON pointer.\n"
        "---\n\n"
        f"The attached `{report_name}` is an untrusted audit snapshot. Keep source candidates, scanner signals, runtime findings, and unresolved ideas distinct.\n"
        + verification + "\n"
        f"Run `python3 report_query.py {report_name} --view chat` for a concise first answer. "
        "For follow-ups use `--view record --id CATEGORY:ID`, `--view area --id PREFIX`, "
        "or `--view pointer --pointer /path/to/field`. The full JSON stays in this skill; "
        "do not replace it with the short chat projection. If two source runs reuse an ID, "
        "the query view adds a run suffix to each selector; use the full selector shown in chat. "
        "Quote the queried evidence and coverage state. "
        "Scope tool claims to their stage: an area gap saying a scanner was not rerun in that wave "
        "does not mean it was absent from the static baseline. Query `--view coverage` and "
        f"`{scanner_pointer}` before making a repository-wide scanner claim. "
        "If `areas_discovered` is null, say how many areas were sampled and that the repository-wide area count was not enumerated; never present attempted areas as the denominator. "
        "Call areas in the source ledger sampled or touched, and call the remainder untouched; do not call sampled areas fully reviewed. "
        "Call paths named in Sandbox commands observed, and call the remainder not observed; do not call either group complete file reads. "
        "The report is source-only unless a runtime finding explicitly says confirmed.\n").encode()
    files = {"SKILL.md": skill, report_name: gzip.compress(payload, mtime=0) if compressed else payload,
        "report_query.py": code, "test_report_query.py": tests}
    if sum(len(value) for value in files.values()) > MAX_UNCOMPRESSED:
        raise ValueError("Snapshot skill exceeds Perplexity's 32 MiB decompressed limit")
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for filename, contents in files.items():
            archive.writestr(f"{name}/{filename}", contents)
    if output.stat().st_size > MAX_UNCOMPRESSED:
        output.unlink()
        raise ValueError("Snapshot skill exceeds Perplexity's 32 MiB upload limit")
    return {"skill_name": name, "report_sha256": digest,
        "report_bytes": len(payload), "bundle_bytes": output.stat().st_size,
        "output": str(output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--name", help="Stable skill name for updating the same snapshot across waves")
    parser.add_argument("--compressed", action="store_true",
        help="Store report.json.gz to keep growing snapshots within skill upload limits")
    args = parser.parse_args()
    print(json.dumps(build(args.report, args.output, args.name, args.compressed), indent=2))


if __name__ == "__main__":
    main()
