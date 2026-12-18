import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("breachloom_results", Path(__file__).with_name("breachloom_results.py"))
results = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(results)

PROJECT = "11111111-1111-4111-8111-111111111111"
AUDIT = "22222222-2222-4222-8222-222222222222"
FINDING = "33333333-3333-4333-8333-333333333333"


class BreachloomResultsTest(unittest.TestCase):
    def setUp(self):
        self.report = {"security_review": {"findings": [{"id": "S-1"}],
            "threat_model": {"audit_cases": [{"id": "C-1"}]}}}
        self.base = f"https://breachloom.example/api/v1/projects/{PROJECT}"

    def test_exact_attributes_link_reported_validation_without_inference(self):
        def fetch(url, token):
            if url.endswith("/audits"):
                return [{"id": AUDIT, "status": "completed"}]
            if "?audit_run_id=" in url:
                return [{"id": FINDING}]
            return {"id": FINDING, "audit_run_id": AUDIT, "title": "Verified issue",
                "status": "confirmed", "severity": "high", "confidence": 0.9,
                "description": "Observed the response status.", "impact": "Status disclosure.",
                "remediation": "Validate the destination.",
                "locations": ["https://breachloom.example/path"],
                "attributes": {"cyberplexity_case_ids": ["C-1", "C-unknown"],
                               "cyberplexity_signal_ids": ["S-1"]},
                "proof_of_concept": "Steps", "evidence": [{"id": "E-1"}], "retests": []}
        result = results.collect("https://breachloom.example", PROJECT, AUDIT, self.report, "token", fetch)
        self.assertFalse(result["partial"])
        self.assertEqual(result["findings"][0]["case_ids"], ["C-1"])
        self.assertEqual(result["findings"][0]["signal_ids"], ["S-1"])
        self.assertEqual(result["unknown_source_ids"], ["C-unknown"])
        self.assertEqual(result["findings"][0]["status"], "confirmed")
        self.assertEqual(result["findings"][0]["description"], "Observed the response status.")
        self.assertEqual(result["findings"][0]["remediation"], "Validate the destination.")
        self.assertNotIn("proof_of_concept", result["findings"][0])
        self.assertEqual(result["state"], "source_reported")

    def test_unlinked_finding_stays_unlinked_during_running_audit(self):
        def fetch(url, token):
            if url.endswith("/audits"):
                return [{"id": AUDIT, "status": "running"}]
            if "?audit_run_id=" in url:
                return [{"id": FINDING}]
            return {"id": FINDING, "audit_run_id": AUDIT, "title": "C-1 in title",
                "status": "proposed", "attributes": {}, "evidence": []}
        result = results.collect("https://breachloom.example", PROJECT, AUDIT, self.report, "token", fetch)
        self.assertTrue(result["partial"])
        self.assertEqual(result["unlinked_findings"], 1)
        self.assertEqual(result["findings"][0]["case_ids"], [])

    def test_rejects_detail_from_another_audit(self):
        def fetch(url, token):
            if url.endswith("/audits"):
                return [{"id": AUDIT, "status": "completed"}]
            if "?audit_run_id=" in url:
                return [{"id": FINDING}]
            return {"id": FINDING, "audit_run_id": PROJECT}
        with self.assertRaisesRegex(ValueError, "does not belong"):
            results.collect("https://breachloom.example", PROJECT, AUDIT, self.report, "token", fetch)

    def test_ignores_project_findings_from_other_audits(self):
        foreign = "44444444-4444-4444-8444-444444444444"
        def fetch(url, token):
            if url.endswith("/audits"):
                return [{"id": AUDIT, "status": "completed"}]
            if "?audit_run_id=" in url:
                return [{"id": foreign, "audit_run_id": PROJECT},
                        {"id": FINDING, "audit_run_id": AUDIT}]
            if url.endswith("/findings/" + foreign):
                self.fail("foreign audit detail must not be fetched")
            return {"id": FINDING, "audit_run_id": AUDIT, "title": "Selected",
                    "status": "proposed", "attributes": {}}
        result = results.collect("https://breachloom.example", PROJECT, AUDIT,
            self.report, "token", fetch)
        self.assertEqual(result["finding_count_reported"], 1)

    def test_related_findings_require_exact_host_and_keep_audit_status(self):
        foreign = "44444444-4444-4444-8444-444444444444"
        def fetch(url, token):
            if url.endswith("/audits"):
                return [{"id": AUDIT, "status": "running"},
                    {"id": PROJECT, "status": "incomplete"}]
            if "?audit_run_id=" in url:
                return [{"id": foreign, "audit_run_id": PROJECT, "status": "confirmed"}]
            return {"id": foreign, "audit_run_id": PROJECT, "status": "confirmed",
                    "title": "Other assessment", "affected_hosts": ["app.example"],
                    "evidence_references": [{"id": "E-1"}]}
        result = results.collect("https://breachloom.example", PROJECT, AUDIT,
            self.report, "token", fetch, related_hosts=["app.example"])
        self.assertEqual(len(result["related_project_findings"]), 1)
        self.assertEqual(result["related_project_findings"][0]["audit_status"], "incomplete")
        self.assertEqual(result["related_project_findings"][0]["evidence_reference_count"], 1)
        other = results.collect("https://breachloom.example", PROJECT, AUDIT,
            self.report, "token", fetch, related_hosts=["not-app.example"])
        self.assertEqual(other["related_project_findings"], [])

    def test_applied_import_links_exact_finding_id_even_when_attributes_dropped(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "findings.jsonl"
            source.write_text(json.dumps({"title": "Original title", "attributes":
                {"cyberplexity_case_ids": ["S-1"]}}) + "\n")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            def fetch(url, token):
                if url.endswith("/audits"):
                    return [{"id": AUDIT, "status": "completed"}]
                if "/finding-imports/" in url:
                    return {"audit_run_id": AUDIT, "status": "applied",
                        "source_sha256": digest, "candidates":
                        [{"source_key": "row-1", "finding_id": FINDING}]}
                if "?audit_run_id=" in url:
                    return [{"id": FINDING}]
                return {"id": FINDING, "audit_run_id": AUDIT,
                    "title": "Changed title", "status": "rejected", "attributes": {},
                    "history": [{"action": "validated", "rationale": "Not reachable in deployment"}]}
            result = results.collect("https://breachloom.example", PROJECT, AUDIT,
                self.report, "token", fetch, import_id=PROJECT, source_jsonl=source)
            self.assertEqual(result["unlinked_findings"], 0)
            self.assertEqual(result["findings"][0]["signal_ids"], ["S-1"])
            self.assertEqual(result["findings"][0]["verdict_reason"], "Not reachable in deployment")
            source.write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "hash does not match"):
                results.collect("https://breachloom.example", PROJECT, AUDIT,
                    self.report, "token", fetch, import_id=PROJECT, source_jsonl=source)


    def test_json_array_import_links_by_row_id_and_keeps_unlisted_findings(self):
        other = "44444444-4444-4444-8444-444444444444"
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "findings.json"
            source.write_text(json.dumps([{"id": "S-1", "title": "First"},
                {"id": "S-unknown", "title": "Second"}], indent=1))
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            candidates = [{"source_key": "S-1", "finding_id": FINDING},
                {"source_key": "S-unknown", "finding_id": other}]
            def fetch(url, token):
                if url.endswith("/audits"):
                    return [{"id": AUDIT, "status": "completed"}]
                if "/finding-imports/" in url:
                    return {"audit_run_id": AUDIT, "status": "applied",
                        "source_sha256": digest, "candidates": candidates}
                if "?audit_run_id=" in url:
                    return [{"id": FINDING}]
                finding_id = url.rsplit("/", 1)[1]
                return {"id": finding_id, "audit_run_id": AUDIT, "attributes": {},
                    "status": "confirmed" if finding_id == FINDING else "duplicate"}
            result = results.collect("https://breachloom.example", PROJECT, AUDIT,
                self.report, "token", fetch, import_id=PROJECT, source_jsonl=source)
            rows = {row["id"]: row for row in result["findings"]}
            self.assertEqual(rows[FINDING]["signal_ids"], ["S-1"])
            self.assertEqual(rows[FINDING]["link_basis"], "exact_applied_import_receipt")
            self.assertEqual(rows[other]["status"], "duplicate")
            self.assertEqual(rows[other]["signal_ids"], [])
            self.assertEqual(result["unknown_source_ids"], ["S-unknown"])
            candidates[0]["source_key"] = "S-missing"
            with self.assertRaisesRegex(ValueError, "invalid row reference"):
                results.collect("https://breachloom.example", PROJECT, AUDIT,
                    self.report, "token", fetch, import_id=PROJECT, source_jsonl=source)


if __name__ == "__main__":
    unittest.main()
