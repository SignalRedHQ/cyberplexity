import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SPEC = importlib.util.spec_from_file_location("breachloom", Path(__file__).with_name("breachloom.py"))
breachloom = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(breachloom)

PROJECT = "11111111-1111-4111-8111-111111111111"
SCOPE = "22222222-2222-4222-8222-222222222222"
IDENTITY = "33333333-3333-4333-8333-333333333333"


class BreachloomHandoffTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "app.py").write_text("print('hello')\n")
        (self.source / ".env").write_text("secret=do-not-upload\n")
        (self.source / "node_modules").mkdir()
        (self.source / "node_modules" / "dep.js").write_text("ignored")
        self.report = self.root / "report.json"
        self.report.write_text(json.dumps({"schema_version": 8, "security_scanners": {"count": 1},
            "security_review": {"findings": [{"id": "F-1", "title": "Review me"}],
                "audit_addenda": [{"source_supported_candidates": [{"id": "P-1", "title": "Later source lead",
                    "state": "source_supported", "next_test": "Check the route with a test identity"}]}],
                "threat_model": {"audit_cases": [{"id": "C-1", "attack_ideas": [{"step": "Compare roles"}]}],
                                 "source_trace": {"traces": [{"idea_index": 0, "assessment": "candidate_bypass"}]}},
                "api_specs": {"files": [{"file": "openapi.yaml", "format": "openapi", "operations": 1}],
                              "operations": [{"path": "/users/{id}", "method": "GET"}]}}}))
        self.payload = self.root / "payload.json"
        self.payload.write_text(json.dumps({"scope_version_id": SCOPE, "primary_url": "https://target.example",
                                            "credential_set_ids": [IDENTITY], "testing_requirements": "Validate cases"}))
        self.args = ["--base-url", "https://breachloom.example", "--project-id", PROJECT,
                     "--payload", str(self.payload), "--report", str(self.report),
                     "--source-dir", str(self.source)]

    def test_dry_run_describes_distinct_artifacts_and_identity(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            breachloom.main(self.args)
        preview = json.loads(output.getvalue())
        self.assertEqual(preview["credential_set_ids"], [IDENTITY])
        self.assertEqual(preview["primary_url"], "https://target.example")
        self.assertEqual({item["kind"] for item in preview["artifacts"]},
                         {"general_documentation", "api_documentation", "source_archive"})
        data = breachloom.source_bytes(self.source, None)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.namelist(), ["app.py"])

    def test_submit_uploads_registry_specs_and_source_then_launches_with_all_ids(self):
        calls = []
        def fake_request(url, token, media, body):
            calls.append((url, media, body))
            return {"id": str(len(calls)), "status": "queued"}
        output = io.StringIO()
        with patch.object(breachloom, "request", fake_request), patch.dict(breachloom.os.environ, {"BREACHLOOM_TOKEN": "test-token"}), contextlib.redirect_stdout(output):
            breachloom.main([*self.args, "--submit"])
        self.assertEqual(len(calls), 5)
        self.assertIn("kind=api_documentation", calls[2][0])
        self.assertIn(b"/users/{id}", calls[2][2])
        self.assertIn(b"C-1", calls[1][2])
        self.assertIn(b"source_campaign_candidates", calls[1][2])
        self.assertIn(b"P-1", calls[1][2])
        self.assertIn(b"source_trace", calls[1][2])
        self.assertIn("kind=source_archive", calls[3][0])
        launch = json.loads(calls[4][2])
        self.assertEqual(launch["credential_set_ids"], [IDENTITY])
        self.assertIn("Later source-wave leads", launch["testing_requirements"])
        self.assertIn("P-1", launch["testing_requirements"])
        self.assertEqual(launch["upload_artifact_ids"], ["1", "2", "3", "4"])
        self.assertEqual(json.loads(output.getvalue())["audit_id"], "5")

    def test_workflow_type_override_reaches_preview_and_launch(self):
        preview = io.StringIO()
        with contextlib.redirect_stdout(preview):
            breachloom.main([*self.args, "--workflow-type", "project_retest"])
        self.assertEqual(json.loads(preview.getvalue())["workflow_type"], "project_retest")
        calls = []
        def fake_request(url, token, media, body):
            calls.append((url, body))
            return {"id": str(len(calls)), "status": "queued"}
        with patch.object(breachloom, "request", fake_request), patch.dict(breachloom.os.environ, {"BREACHLOOM_TOKEN": "test-token"}), contextlib.redirect_stdout(io.StringIO()):
            breachloom.main([*self.args, "--workflow-type", "project_validation", "--submit"])
        self.assertEqual(json.loads(calls[-1][1])["workflow_type"], "project_validation")

    def test_triage_requires_an_import(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            breachloom.main([*self.args, "--workflow-type", "finding_triage"])

    def test_prepared_archive_rejects_parent_paths(self):
        path = self.root / "unsafe.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("../secret.txt", "x")
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            breachloom.source_bytes(None, path)

    def test_wave_campaign_leads_and_hypotheses_reach_registry_and_focus(self):
        report = {"security_review": {
            "perplexity_audit": {"source_supported_candidates": [
                {"id": "P-2", "title": "Wave lead", "next_test": "Use a test account"}],
                "unresolved_hypotheses": [{"id": "P-3", "title": "Open question"}]},
            "hypothesis_registry": [{"id": "H-1", "claim": "Check ownership"}]}}
        items = breachloom.artifacts(report, json.dumps(report).encode(), None)
        registry = json.loads(next(data for name, _, _, _, data in items if name == "registry"))
        self.assertEqual(registry["source_campaign_candidates"][0]["id"], "P-2")
        self.assertEqual(registry["source_campaign_unresolved"][0]["id"], "P-3")
        self.assertEqual(registry["hypothesis_registry"][0]["id"], "H-1")
        self.assertIn("P-2", breachloom.campaign_focus(report))

    def test_api_key_and_url_load_from_env_file_for_discovery(self):
        config = self.root / ".env"
        config.write_text("BREACHLOOM_API_URL=https://configured.example/\nBREACHLOOM_API_KEY=test-api-key\n")
        output = io.StringIO()
        with patch.dict(breachloom.os.environ, {"BREACHLOOM_TOKEN": "", "BREACHLOOM_API_KEY": "", "BREACHLOOM_API_URL": ""}), \
                patch.object(breachloom, "discover_project", return_value={"project_id": PROJECT}) as discover, \
                contextlib.redirect_stdout(output):
            breachloom.main(["--project-id", PROJECT, "--env-file", str(config), "--discover"])
        discover.assert_called_once_with("https://configured.example/", PROJECT, "test-api-key")
        self.assertEqual(json.loads(output.getvalue())["project_id"], PROJECT)

    def test_discovery_returns_identity_labels_without_secret(self):
        rows = {
            "/scope-versions": [{"id": SCOPE, "version": 2}],
            "/targets": [{"id": PROJECT, "canonical_value": "https://target.example/",
                "enabled": True, "approval_status": "approved"}],
            "/credentials": [{"id": IDENTITY, "name": "admin", "kind": "username_password",
                "actor_label": "admin", "actor_role": "admin", "enabled": True,
                "secret": "must-not-leak"}]}
        class Response:
            def __init__(self, data): self.data = data
            def __enter__(self): return self
            def __exit__(self, *_): return False
            def read(self, *_): return json.dumps(self.data).encode()
        def fake_open(req, timeout):
            return Response(next(value for suffix, value in rows.items() if req.full_url.endswith(suffix)))
        with patch.object(breachloom.urllib.request, "urlopen", side_effect=fake_open):
            result = breachloom.discover_project("https://breachloom.example", PROJECT, "key")
        self.assertEqual(result["enabled_test_identities"][0]["id"], IDENTITY)
        self.assertNotIn("must-not-leak", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
