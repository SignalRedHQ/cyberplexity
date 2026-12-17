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
    def test_catalog_and_http_routes(self):
        with tempfile.TemporaryDirectory() as temp:
            reports = Path(temp)
            (reports / "project-a").mkdir()
            (reports / "project-a" / "review.json").write_text(json.dumps({"schema_version": 8, "project": "A"}))
            (reports / "project-a" / "state.json").write_text(json.dumps({"schema_version": "campaign-state-v1"}))
            (reports / "project-b").mkdir()
            (reports / "project-b" / "cloud.json").write_text(json.dumps({"schema_version": 8, "report_kind": "aws", "aws_audit": {}}))
            with patch.object(viewer, "REPORTS", reports):
                self.assertEqual(len(viewer.catalog()["reports"]), 2)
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
                                     {"project-a/review.json", "project-b/cloud.json"})
                    with urlopen(base + "/assets/app.js") as response:
                        script = response.read().decode()
                    self.assertIn("function perplexityWorkflow()", script)
                    self.assertIn("function awsPage(", script)
                    self.assertNotIn("/*WORKFLOW*/", script)
                    self.assertNotIn("/*AWS*/", script)
                    with urlopen(base + "/reports/project-a/review.json") as response:
                        self.assertEqual(json.load(response)["schema_version"], 8)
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
