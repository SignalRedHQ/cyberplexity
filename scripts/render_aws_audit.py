#!/usr/bin/env python3
"""Wrap a projected cloud audit model in Cyberplexity's shared report envelope."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def to_unified_report(model: dict) -> dict:
    if not isinstance(model.get("project"), str) or not model["project"].strip():
        raise ValueError("Model needs a project label")
    if not isinstance(model.get("findings"), list):
        raise ValueError("Model needs a findings array")
    if not isinstance(model.get("observed_at_utc"), str):
        raise ValueError("Model needs an observation time")
    return {"schema_version": 8, "report_kind": "aws", "project": model["project"],
        "generated_at": model["observed_at_utc"], "mode": "offline",
        "scope": "Read-only cloud configuration evidence", "decision": "review_required",
        "summary": {"tests": {}, "languages": {}},
        "inventory": {"rust_files": 0, "manifests": []},
        "research": {"references": [], "batches": []},
        "matches": [], "unreadable": [], "imported_results": [], "trace": [],
        "security_review": {"findings": model["findings"],
            "scope": {"environments": list(model.get("accounts", {})),
                      "evidence": model.get("evidence", {})},
            "coverage": {"gaps": model.get("gaps", [])}},
        "aws_audit": model}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True,
                        help="Projected audit model with project, observation time, and findings")
    parser.add_argument("--json-output", type=Path, required=True)
    args = parser.parse_args()
    output = args.json_output
    if output.suffix != ".json" or output.is_symlink() or output.resolve() == args.model.resolve():
        parser.error("Output must be a distinct regular .json path")
    model = json.loads(args.model.read_text())
    report = to_unified_report(model)
    content = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_name(output.name + f".{os.getpid()}.tmp")
    with temp.open("w", encoding="utf-8") as stream:
        os.chmod(temp, 0o600)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, output)
    print(json.dumps({"json_report": str(output), "findings": len(model["findings"])}))


if __name__ == "__main__":
    main()
