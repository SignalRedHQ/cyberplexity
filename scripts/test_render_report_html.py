"""The dashboard renderer accepts the compressed conversation snapshot."""
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import render_report_html


class RenderReportHtmlTests(unittest.TestCase):
    def test_plain_and_compressed_size_limits_use_decompressed_bytes(self):
        with TemporaryDirectory() as directory:
            report = {"schema_version": 8, "note": "x" * (1024 * 1024)}
            payload = json.dumps(report).encode()
            for name, data in [("saved.json", payload), ("saved.json.gz", gzip.compress(payload))]:
                with self.subTest(name=name):
                    path = Path(directory) / name
                    path.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, "--max-report-mib"):
                        render_report_html.load_report(path, len(payload) - 1)
                    self.assertEqual(render_report_html.load_report(path, len(payload)), report)

    def test_nonfinite_numbers_do_not_produce_unreadable_json(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "saved.json"
            for token in ("NaN", "Infinity", "-Infinity", "1e800"):
                with self.subTest(token=token):
                    path.write_text('{"schema_version":8,"value":' + token + '}')
                    with self.assertRaisesRegex(ValueError, "Non-finite"):
                        render_report_html.load_report(path)

    def test_compressed_snapshot_loads_without_a_manual_decompression_step(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json.gz"
            with gzip.open(path, "wb") as stream:
                stream.write(b'{"schema_version":8,"security_review":{}}')
            self.assertEqual(render_report_html.load_report(path)["schema_version"], 8)


if __name__ == "__main__":
    unittest.main()
