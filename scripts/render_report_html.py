#!/usr/bin/env python3
"""Render a saved Cyberplexity JSON report with the current dashboard UI."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import tempfile
from pathlib import Path


ASSETS = {"/*STYLE*/": "style.css", "/*APP*/": "app.js", "/*MARKDOWN*/": "vendor/markdown-it.min.js", "/*TRACE*/": "trace.js",
    "/*BUGS*/": "bugs.js", "/*QUALITY*/": "quality.js", "/*ECONOMY*/": "economy.js",
    "/*CONTEXT*/": "context.js", "/*WORKFLOW*/": "workflow.js",
    "/*AWS*/": "aws_sections.js"}
MAX_REPORT_BYTES = 128 * 1024 * 1024


def load_report(path: Path) -> dict:
    opener = gzip.open if path.name.endswith(".json.gz") else open
    with opener(path, "rb") as stream:
        payload = stream.read(MAX_REPORT_BYTES + 1)
    if len(payload) > MAX_REPORT_BYTES:
        raise ValueError("Report exceeds 128 MiB after decompression")
    return json.loads(payload)


def render(report: dict, root: Path) -> str:
    if not isinstance(report, dict) or report.get("schema_version") != 8:
        raise ValueError("Expected a Cyberplexity schema-8 report")
    page = (root / "ui" / "index.html").read_text(encoding="utf-8")
    for marker, name in ASSETS.items():
        if page.count(marker) != 1:
            raise ValueError("Dashboard template marker missing or repeated: " + marker)
        content = (root / "ui" / name).read_text(encoding="utf-8")
        if marker == "/*STYLE*/":
            content += "\n" + (root / "ui/aws_audit.css").read_text(encoding="utf-8")
        page = page.replace(marker, content)
    if page.count("REPORT_JSON") != 1:
        raise ValueError("Dashboard report marker missing or repeated")
    payload = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    for raw, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026")):
        payload = payload.replace(raw, escaped)
    return page.replace("REPORT_JSON", payload, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.suffix != ".html" or args.output.is_symlink() or args.output.resolve() == args.report.resolve():
        parser.error("Output must be a distinct regular .html path")
    root = Path(__file__).resolve().parents[1]
    report = load_report(args.report)
    content = render(report, root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=args.output.parent,
                                     delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(temp, args.output)
        finally:
            temp.unlink(missing_ok=True)
    print(json.dumps({"dashboard": str(args.output), "bytes": args.output.stat().st_size}))


if __name__ == "__main__":
    main()
