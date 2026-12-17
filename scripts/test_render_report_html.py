"""The dashboard renderer accepts the compressed conversation snapshot."""
import gzip
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import render_report_html


class RenderReportHtmlTests(unittest.TestCase):
    def test_compressed_snapshot_loads_without_a_manual_decompression_step(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json.gz"
            with gzip.open(path, "wb") as stream:
                stream.write(b'{"schema_version":8,"security_review":{}}')
            self.assertEqual(render_report_html.load_report(path)["schema_version"], 8)


if __name__ == "__main__":
    unittest.main()
