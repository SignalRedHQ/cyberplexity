#!/usr/bin/env python3
"""Check the conversation snapshot transport without contacting Perplexity."""
import hashlib
import gzip
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import report_projection_bundle
import report_query


class ReportProjectionBundleTests(unittest.TestCase):
    def test_bundle_carries_exact_report_and_query_code(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "review.json"
            report.write_text(json.dumps({"schema_version": 8, "security_review": {}}))
            output = Path(directory) / "snapshot.zip"
            details = report_projection_bundle.build(report, output)
            with zipfile.ZipFile(output) as archive:
                names = archive.namelist()
                self.assertEqual(len(names), 4)
                self.assertEqual(sum(name.endswith("/SKILL.md") for name in names), 1)
                prefix = details["skill_name"] + "/"
                self.assertEqual(archive.read(prefix + "report.json"), report.read_bytes())
                self.assertEqual(hashlib.sha256(archive.read(prefix + "report.json")).hexdigest(),
                    details["report_sha256"])
                self.assertIn(b"--view pointer", archive.read(prefix + "SKILL.md"))
                self.assertIn(b"def query(", archive.read(prefix + "report_query.py"))
            stable = Path(directory) / "stable.zip"
            details = report_projection_bundle.build(report, stable, name="cyberplexity-review-demo")
            self.assertEqual(details["skill_name"], "cyberplexity-review-demo")
            with zipfile.ZipFile(stable) as archive:
                self.assertIn("cyberplexity-review-demo/SKILL.md", archive.namelist())
            with self.assertRaisesRegex(ValueError, "Invalid snapshot skill name"):
                report_projection_bundle.build(report, Path(directory) / "invalid.zip", name="bad/name")
            compressed = Path(directory) / "compressed.zip"
            report_projection_bundle.build(report, compressed,
                name="cyberplexity-review-demo", compressed=True)
            with zipfile.ZipFile(compressed) as archive:
                self.assertEqual(gzip.decompress(archive.read(
                    "cyberplexity-review-demo/report.json.gz")), report.read_bytes())
                self.assertIn(b"report.json.gz --view chat", archive.read(
                    "cyberplexity-review-demo/SKILL.md"))
                payload = Path(directory) / "report.json.gz"
                payload.write_bytes(archive.read("cyberplexity-review-demo/report.json.gz"))
                self.assertEqual(report_query.load(payload)[2], details["report_sha256"])

    def test_refuses_non_json_and_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "review.txt"
            report.write_text("{}")
            output = Path(directory) / "snapshot.zip"
            with self.assertRaisesRegex(ValueError, "end in .json"):
                report_projection_bundle.build(report, output)
            report = report.with_suffix(".json")
            report.write_text("{}")
            output.write_bytes(b"existing")
            with self.assertRaisesRegex(ValueError, "already exists"):
                report_projection_bundle.build(report, output)


if __name__ == "__main__":
    unittest.main()
