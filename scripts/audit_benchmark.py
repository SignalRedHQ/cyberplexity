#!/usr/bin/env python3
"""Measure the source-audit workflow on the seeded fixture: findings, precision and cost.

Each configuration audits the same checkout from the same baseline with the same
budgets; only the Perplexity context tools differ. A supported candidate counts
for a seeded flaw when one of its grounded references falls inside that flaw's
function (any language, given as an explicit line range). This spends Perplexity
credits: see --help for the budgets.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import subprocess
import sys
import time

import audit_context

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "benchmarks/storefront"


def span_of(root, target):
    """(file, first, last) for a flaw target. A target is a Python function — {"file","function"} or
    ["file","function"(, note)] resolved by AST — or any language's explicit line range,
    {"file","lines":[first, last]}. Line ranges keep the benchmark usable on JS/TS, Go and Rust targets."""
    if isinstance(target, dict):
        file = target["file"]
        if target.get("lines"):
            first, last = target["lines"]
            return (file, int(first), int(last))
        func = target.get("function")
    else:
        file, func = target[0], target[1]
    tree = ast.parse((root / file).read_text())
    node = next(n for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == func)
    first = min([node.lineno] + [d.lineno for d in node.decorator_list])
    return (file, first, node.end_lineno)


def score(root, truth, audit):
    """Match supported candidates to seeded flaws and decoys by grounded reference location."""
    def primary(row):
        return span_of(root, {"file": row["file"], "lines": row["lines"]} if row.get("lines")
            else (row["file"], row["function"]))
    seeded = {row["id"]: [primary(row)] + [span_of(root, pair) for pair in row.get("also", [])]
              for row in truth["seeded"]}
    intended = [span_of(root, row) for row in truth.get("by_design", [])]
    decoy_spans = [span_of(root, pair) for pair in truth["decoys"]]
    def inside(ref, span):
        return ref.get("path") == span[0] and isinstance(ref.get("line"), int) and span[1] <= ref["line"] <= span[2]
    def matches(case):
        refs = case.get("references", []) + (case.get("verification") or {}).get("references", [])
        return {tid for tid, spans in seeded.items() if any(inside(ref, spans[0]) for ref in refs)} or \
            {tid for tid, spans in seeded.items() if any(inside(ref, span) for ref in refs for span in spans[1:])}
    def decoy(case):
        first = (case.get("references") or [{}])[0]
        return any(inside(first, span) for span in decoy_spans) if first else False
    found, extra, decoys, designed = {}, [], [], []
    for case in audit.get("source_supported_candidates", []):
        hit = matches(case)
        first = (case.get("references") or [{}])[0]
        if first and any(inside(first, pair) for pair in intended):
            designed.append(case["title"])
        elif hit:
            for tid in hit:
                found.setdefault(tid, case["title"])
        elif decoy(case):
            decoys.append(case["title"])
        else:
            extra.append(case["title"])
    missed_but_seen = {}
    for family in ("unresolved_hypotheses", "rejected_candidates"):
        for case in audit.get(family, []):
            for tid in matches(case) - set(found):
                missed_but_seen[tid] = f"{family}: {case.get('state')}"
    supported = len(found) + len(decoys) + len(extra)  # by_design excluded: reporting it is correct
    return {"seeded_found": sorted(found), "seeded_missed": sorted(set(seeded) - set(found)),
        "seeded_seen_but_not_supported": missed_but_seen, "decoys_reported": decoys,
        "by_design_reported": designed, "other_supported": extra,
        "titles": found,
        # Scalar metrics so configurations and tools can be compared quantitatively.
        "metrics": {"seeded_total": len(seeded), "seeded_found": len(found),
            "recall": round(len(found) / len(seeded), 3) if seeded else None,
            "decoys_reported": len(decoys),
            "false_positive_rate": round((len(decoys) + len(extra)) / supported, 3) if supported else 0.0,
            "precision_on_known": round(len(found) / supported, 3) if supported else None}}


def run_config(name, tools, args, baseline, out):
    state, report = out / f"{name}-state.json", out / f"{name}-report.json"
    command = [sys.executable, str(ROOT / "scripts/audit_campaign.py"), str(args.project),
        "--report", str(baseline), "--state", str(state), "--output", str(report),
        "--max-waves", str(args.waves), "--areas-per-wave", str(args.areas), "--passes-per-area", str(args.passes),
        "--max-tool-calls", str(args.tool_calls), "--max-minutes", str(args.minutes), "--validation", "none",
        "--max-stagnant-waves", "0", "--model", args.model, "--perplexity-tools", tools,
        "--parallel-areas", str(1 if tools == "none" else args.parallel), "--tool-cache", str(args.tool_cache or out / "tool-cache")]
    for prefix in args.exclude_prefix:
        command += ["--exclude-prefix", prefix]
    if args.scout_model:
        command += ["--scout-model", args.scout_model]
    if args.final_model:
        command += ["--final-model", args.final_model]
    if args.audit_brief:
        command += ["--audit-brief", str(args.audit_brief)]
    started = time.monotonic()
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    (out / f"{name}.log").write_text(done.stderr)
    if not report.is_file():
        raise SystemExit(f"{name}: campaign wrote no report\n{done.stderr[-2000:]}")
    audit = json.loads(report.read_text())["security_review"]["perplexity_audit"]
    events = audit["api_events"]
    usd = sum(audit_context.cost_of(event) for event in events)
    result = {"config": name, "tools": tools, "seconds": round(time.monotonic() - started),
        "requests": len(events), "usd": round(usd, 4),
        "input_tokens": sum((e.get("usage") or {}).get("input_tokens") or 0 for e in events),
        "output_tokens": sum((e.get("usage") or {}).get("output_tokens") or 0 for e in events),
        "areas": len(audit["areas"]), "supported": len(audit["source_supported_candidates"]),
        "unresolved": len(audit["unresolved_hypotheses"]), "rejected": len(audit["rejected_candidates"]),
        "errors": audit["errors"][:8], "impact": audit.get("tool_impact")}
    if args.truth:
        result.update(score(args.project, json.loads(args.truth.read_text()), audit))
        hits = len(result["seeded_found"])
        result["usd_per_seeded_finding"] = round(usd / hits, 4) if hits else None
    return result


def summarize(results):
    """Rank scored configurations so 'measurably better' is a direct read: highest seeded recall first,
    ties broken by lower spend. Only configurations scored against ground truth are ranked."""
    scored = [row for row in results if isinstance(row.get("metrics"), dict)]
    ranked = sorted(scored, key=lambda row: (-(row["metrics"].get("recall") or 0.0), row.get("usd") or 0.0))
    return {"ranked": [{"config": row["config"], "recall": row["metrics"].get("recall"),
        "precision_on_known": row["metrics"].get("precision_on_known"),
        "false_positive_rate": row["metrics"].get("false_positive_rate"),
        "usd": row.get("usd")} for row in ranked],
        "best": ranked[0]["config"] if ranked else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=FIXTURE)
    parser.add_argument("--truth", type=Path, help="Seeded-flaw list; defaults to benchmarks/storefront.truth.json")
    parser.add_argument("--config", action="append", metavar="NAME=TOOLS",
        help="Repeatable. TOOLS is a --perplexity-tools value. Default: legacy=none and full=all")
    parser.add_argument("--out", type=Path, default=ROOT / "target/benchmark")
    parser.add_argument("--baseline", type=Path, help="Reuse an existing baseline report")
    parser.add_argument("--section", action="append", default=[],
        help="Force a specialist section into the baseline so every config measures it (repeatable)")
    parser.add_argument("--audit-brief", type=Path)
    parser.add_argument("--exclude-prefix", action="append", default=[])
    parser.add_argument("--tool-cache", type=Path, help="Reuse an embedding index folder across runs")
    parser.add_argument("--model", default="openai/gpt-6-luna")
    parser.add_argument("--scout-model")
    parser.add_argument("--final-model", help="Model for the last significance review")
    parser.add_argument("--waves", type=int, default=1)
    parser.add_argument("--areas", type=int, default=12)
    parser.add_argument("--passes", type=int, default=2)
    parser.add_argument("--tool-calls", type=int, default=14)
    parser.add_argument("--minutes", type=int, default=40)
    parser.add_argument("--parallel", type=int, default=4)
    args = parser.parse_args()
    args.project = args.project.resolve()
    if args.truth is None and args.project == FIXTURE.resolve():
        args.truth = FIXTURE.with_name("storefront.truth.json")
    out = args.out / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    baseline = args.baseline
    if baseline is None:
        baseline = out / "baseline.json"
        # Section selection runs in the baseline; forcing a section here lets every config measure a
        # specialist pack, which otherwise never activates in the benchmark's reused-baseline flow.
        base_cmd = [str(ROOT / "target/release/cyberplexity"), str(args.project), "--threat-analysis"]
        for section in args.section:
            base_cmd += ["--section", section]
        with baseline.open("wb") as stream:
            done = subprocess.run(base_cmd, stdout=stream, stderr=subprocess.PIPE, cwd=ROOT)
        if not baseline.stat().st_size:
            raise SystemExit("Baseline failed: " + done.stderr.decode()[-800:])
    configs = [item.split("=", 1) for item in (args.config or ["legacy=none", "full=all"])]
    results = []
    for name, tools in configs:
        print(f"Running {name} ({tools})...", file=sys.stderr, flush=True)
        results.append(run_config(name, tools, args, baseline, out))
        (out / "results.json").write_text(json.dumps(results, indent=2))
    print(f"\n{'config':<12}{'seeded':>8}{'supported':>10}{'decoys':>8}{'design':>8}{'other':>7}{'USD':>9}{'USD/find':>10}{'requests':>9}{'in-tok':>10}{'sec':>6}")
    for row in results:
        total = len(row.get("seeded_found", [])) + len(row.get("seeded_missed", []))
        print(f"{row['config']:<12}{str(len(row.get('seeded_found', []))) + '/' + str(total):>8}{row['supported']:>10}"
              f"{len(row.get('decoys_reported', [])):>8}{len(row.get('by_design_reported', [])):>8}{len(row.get('other_supported', [])):>7}{row['usd']:>9.3f}"
              f"{(row.get('usd_per_seeded_finding') or 0):>10.3f}{row['requests']:>9}{row['input_tokens']:>10}{row['seconds']:>6}")
    summary = summarize(results)
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    if summary["ranked"]:
        print(f"\n{'config':<12}{'recall':>8}{'precision':>11}{'fp-rate':>9}{'USD':>9}")
        for row in summary["ranked"]:
            print(f"{row['config']:<12}{(row['recall'] or 0):>8.3f}{(row['precision_on_known'] or 0):>11.3f}"
                  f"{(row['false_positive_rate'] or 0):>9.3f}{(row['usd'] or 0):>9.3f}")
        print(f"Best by recall (ties to lower cost): {summary['best']}")
    print(f"\nDetails: {out / 'results.json'}")


if __name__ == "__main__":
    main()
