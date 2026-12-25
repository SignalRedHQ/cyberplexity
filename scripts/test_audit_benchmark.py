import json
import tempfile
import unittest
from pathlib import Path

import audit_benchmark
import deep_audit


class BenchmarkScoreTests(unittest.TestCase):
    def test_score_matches_async_python_and_line_range_targets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app").mkdir()
            (root / "srv").mkdir()
            # ahandler is an async def (lines 3-5); safe is a decoy (lines 7-8).
            (root / "app/x.py").write_text(
                "import os\n\nasync def ahandler(req):\n    os.system(req)\n    return 0\n\n"
                "def safe(x):\n    return x\n", encoding="utf-8")
            # A non-Python file: ground truth must be expressible as a line range, not a Python function.
            (root / "srv/mcp.js").write_text(
                "export function tool(a) {\n  eval(a)\n}\n", encoding="utf-8")
            truth = {
                "seeded": [
                    {"id": "T1", "file": "app/x.py", "function": "ahandler", "flaw": "command injection"},
                    {"id": "T2", "file": "srv/mcp.js", "lines": [2, 2], "flaw": "eval of tool argument"}],
                "decoys": [["app/x.py", "safe"]],
                "by_design": []}
            audit = {"source_supported_candidates": [
                {"title": "cmd inj", "references": [{"path": "app/x.py", "line": 4}]},
                {"title": "tool eval", "references": [{"path": "srv/mcp.js", "line": 2}]},
                {"title": "false positive", "references": [{"path": "app/x.py", "line": 8}]}]}
            result = audit_benchmark.score(root, truth, audit)
            self.assertEqual(result["seeded_found"], ["T1", "T2"])  # async Python + JS line range both matched
            self.assertEqual(result["seeded_missed"], [])
            self.assertEqual(result["decoys_reported"], ["false positive"])
            self.assertEqual(result["metrics"]["recall"], 1.0)
            self.assertEqual(result["metrics"]["seeded_total"], 2)
            self.assertEqual(result["metrics"]["precision_on_known"], round(2 / 3, 3))

    def test_aigate_fixture_is_benchmark_ready(self):
        # Resolve exactly as the benchmark does: paths are relative to --project (benchmarks/aigate),
        # not to benchmarks/. (A double-prefix here once slipped past because the test used the wrong root.)
        project = audit_benchmark.ROOT / "benchmarks" / "aigate"
        truth = json.loads((audit_benchmark.ROOT / "benchmarks" / "aigate.truth.json").read_text())
        # A seeded row is a Python function (file, function) or an explicit line range {file, lines}.
        seeded = [{"file": row["file"], "lines": row["lines"]} if row.get("lines")
            else (row["file"], row["function"]) for row in truth["seeded"]]
        # 'also' locations (alternate groundings for a seeded flaw) must resolve too.
        seeded += [tuple(pair) for row in truth["seeded"] for pair in row.get("also", [])]
        decoys = [tuple(pair) if isinstance(pair, list) else pair for pair in truth["decoys"]]
        for target in seeded + decoys:
            # Resolves each target; a function form parses via AST, a line range does not need the source.
            file, first, last = audit_benchmark.span_of(project, target)
            expected = target["file"] if isinstance(target, dict) else target[0]
            self.assertEqual(file, expected)
            self.assertLessEqual(first, last)
        # The AI pack's own signal terms appear in at least three fixture files, so the specialist activates.
        terms = json.loads((audit_benchmark.ROOT / "skills/ai-ml-security/section.json").read_text())["signal_terms"]
        signal_files = sum(1 for path in project.rglob("*.py")
            if any(term in path.read_text().lower() for term in terms))
        self.assertGreaterEqual(signal_files, 3)

    def test_aigate_fixture_splits_into_several_areas(self):
        # Module subdirectories make each component its own audit area with its own tool-call budget,
        # instead of all seven seeded flaws competing for one flat area's cap (the measured 3/7 ceiling).
        project = audit_benchmark.ROOT / "benchmarks" / "aigate"
        paths = sorted(str(p.relative_to(project)) for p in project.rglob("*") if p.suffix in (".py", ".ts"))
        areas = deep_audit.choose_areas(paths, "", {}, 100, [])[0]
        self.assertGreaterEqual(len(areas), 4)

    def test_summarize_ranks_by_recall_then_cost(self):
        results = [
            {"config": "small", "usd": 0.5, "metrics": {"recall": 0.8, "precision_on_known": 0.7,
                "false_positive_rate": 0.3}},
            {"config": "large", "usd": 2.0, "metrics": {"recall": 0.8, "precision_on_known": 0.6,
                "false_positive_rate": 0.4}},
            {"config": "best", "usd": 1.0, "metrics": {"recall": 0.9, "precision_on_known": 0.8,
                "false_positive_rate": 0.2}},
            {"config": "legacy", "usd": 0.1}]  # no ground-truth metrics: excluded from the ranking
        summary = audit_benchmark.summarize(results)
        # Highest recall wins; equal recall breaks to the cheaper config; unscored configs drop out.
        self.assertEqual([row["config"] for row in summary["ranked"]], ["best", "small", "large"])
        self.assertEqual(summary["best"], "best")

    def test_span_of_accepts_line_range_without_parsing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # No such file exists: an explicit line range must not require reading or parsing source.
            self.assertEqual(audit_benchmark.span_of(root, {"file": "go/main.go", "lines": [10, 20]}),
                ("go/main.go", 10, 20))


if __name__ == "__main__":
    unittest.main()
