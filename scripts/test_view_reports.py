import gzip
import importlib.util
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from http.server import ThreadingHTTPServer
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("view_reports", Path(__file__).with_name("view_reports.py"))
viewer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(viewer)


class ViewerTest(unittest.TestCase):
    def test_catalog_keeps_process_and_audit_states_distinct(self):
        with tempfile.TemporaryDirectory() as temp:
            reports = Path(temp)
            folder = reports / "example"
            folder.mkdir()
            (folder / "review.json").write_text(json.dumps({
                "schema_version": 8,
                "security_review": {"perplexity_audit": {"state": "paused_time_budget_reached"}},
            }))
            with patch.object(viewer, "REPORTS", reports):
                row = viewer.catalog()["reports"][0]
            self.assertEqual(row["source_campaign_state"], "paused_time_budget_reached")
            self.assertFalse(row["breachloom_attached"])

    def test_private_project_folders(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "reports"
            with patch.object(viewer, "REPORTS", root):
                record = {"name": "example", "repository": temp}
                project = viewer.create_project(record)
                self.assertEqual(project["order"], "newest")
                self.assertEqual(viewer.projects(), [project])
                self.assertEqual(viewer.catalog()["reports"], [])
                with self.assertRaises(FileExistsError):
                    viewer.create_project(record)
                for name in ("../escape", ".hidden", "nested/folder"):
                    with self.assertRaises(ValueError):
                        viewer.create_project(dict(record, name=name))
                for url in ("https://example.org/repo?private=1", "https://user@example.org/repo"):
                    with self.assertRaises(ValueError):
                        viewer.create_project(dict(record, repository=url))
                self.assertEqual(viewer.projects(), [project])

    def test_viewer_uses_same_inclusive_size_limit_for_checkpoints_and_decompressed_files(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            payload = json.dumps({"schema_version": 8, "text": "x" * 4096}).encode()
            report = folder / "report.json.gz"
            report.write_bytes(gzip.compress(payload))
            checkpoint = folder / "checkpoint.json"
            checkpoint.write_bytes(payload)
            with patch.object(viewer.view_progress, "MAX_REPORT_BYTES", len(payload) - 1):
                with self.assertRaises(viewer.view_progress.ReportTooLarge):
                    viewer.read_report(report)
                self.assertIsNone(viewer.view_progress.read_checkpoint(checkpoint))
            with patch.object(viewer.view_progress, "MAX_REPORT_BYTES", len(payload)):
                self.assertEqual(viewer.read_report(report)[0], payload)
                self.assertEqual(viewer.view_progress.read_checkpoint(checkpoint), json.loads(payload))

    def test_catalog_and_http_routes(self):
        with tempfile.TemporaryDirectory() as temp:
            reports = Path(temp)
            (reports / "project-a").mkdir()
            (reports / "project-a" / "review.json").write_text(json.dumps({"schema_version": 8, "project": "A"}))
            (reports / "project-a" / "state.json").write_text(json.dumps({"schema_version": "campaign-state-v1"}))
            (reports / "project-a" / "array.json").write_text("[]")
            (reports / "project-a" / "invalid-number.json").write_text('{"schema_version":8,"cost":NaN}')
            (reports / "project-a" / "partial.json").write_text("{")
            (reports / "project-a" / "broken.json.gz").write_bytes(b"truncated")
            compressed = gzip.compress(b'{"schema_version":8,"project":"B"}')
            (reports / "project-a" / "sample #1.json.gz").write_bytes(compressed)
            (reports / "project-b").mkdir()
            (reports / "project-b" / "cloud.json").write_text(json.dumps({"schema_version": 8, "report_kind": "aws", "aws_audit": {}}))
            with patch.object(viewer, "REPORTS", reports):
                self.assertEqual(len(viewer.catalog()["reports"]), 3)
                self.assertIsNone(viewer.report_file("../project-a/review.json"))
                self.assertIsNone(viewer.report_file("project-a/../review.json"))
                server = ThreadingHTTPServer(("127.0.0.1", 0), viewer.Handler)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    with urlopen(base + "/api/reports") as response:
                        rows = json.load(response)["reports"]
                    self.assertEqual({row["path"] for row in rows},
                                     {"project-a/review.json", "project-a/sample #1.json.gz", "project-b/cloud.json"})
                    with urlopen(base + "/assets/app.js") as response:
                        script = response.read().decode()
                    self.assertIn("function perplexityWorkflow()", script)
                    self.assertIn("function awsPage(", script)
                    self.assertNotIn("/*WORKFLOW*/", script)
                    self.assertNotIn("/*AWS*/", script)
                    with urlopen(base + "/reports/project-a/review.json") as response:
                        self.assertEqual(json.load(response)["schema_version"], 8)
                    with urlopen(base + "/reports/project-a/sample%20%231.json.gz") as response:
                        self.assertEqual(json.load(response)["project"], "B")
                    for name in ("array.json", "invalid-number.json", "partial.json", "state.json", "broken.json.gz"):
                        with self.assertRaises(HTTPError) as error:
                            urlopen(base + "/reports/project-a/" + name)
                        self.assertEqual(error.exception.code, 404)
                    with patch.object(viewer.view_progress, "MAX_REPORT_BYTES", 12):
                        limited = viewer.catalog()
                        self.assertEqual(limited["reports"], [])
                        self.assertIn("project-a/sample #1.json.gz", limited["oversized"])
                        self.assertIn("project-a/review.json", limited["oversized"])
                        self.assertEqual(limited["size_limit_bytes"], 12)
                        with self.assertRaises(HTTPError) as error:
                            urlopen(base + "/reports/project-a/sample%20%231.json.gz")
                        self.assertEqual(error.exception.code, 413)
                    with self.assertRaises(HTTPError) as blocked:
                        urlopen(base + "/reports/project-a/%2e%2e/review.json")
                    self.assertEqual(blocked.exception.code, 404)
                    with self.assertRaises(HTTPError) as blocked_host:
                        urlopen(Request(base + "/api/reports", headers={"Host": "attacker.example"}))
                    self.assertEqual(blocked_host.exception.code, 403)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join()


if __name__ == "__main__":
    unittest.main()
