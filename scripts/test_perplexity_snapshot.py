import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import perplexity_snapshot


class SnapshotPublicationTests(unittest.TestCase):
    def test_creates_then_revises_same_skill_for_pinned_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            state = root / "skill-state.json"
            data = {"schema_version": 8, "security_review": {"snapshot": {"project": "demo"},
                "perplexity_audit": {"source_repository": "owner/repo",
                    "source_commit": "a" * 40}}}
            report.write_text(json.dumps(data))
            with mock.patch.object(perplexity_snapshot.perplexity_skill_archive,
                    "publish", return_value={"skill_id": "skill_abc", "revision": "1"}) as upload:
                first = perplexity_snapshot.publish_report(report, state, "redacted")
            self.assertEqual(upload.call_args.args[2:], (None, None))
            self.assertEqual(first["skill_id"], "skill_abc")
            with mock.patch.object(perplexity_snapshot.perplexity_skill_archive,
                    "_send", return_value={"name": first["name"],
                        "latest_revision": "1"}) as hosted, \
                    mock.patch.object(perplexity_snapshot.perplexity_skill_archive,
                        "publish") as upload:
                self.assertEqual(perplexity_snapshot.publish_report(report, state, "redacted"), first)
                hosted.assert_called_once()
                upload.assert_not_called()
            data["security_review"]["executive_summary"] = "New wave"
            report.write_text(json.dumps(data))
            with mock.patch.object(perplexity_snapshot.perplexity_skill_archive,
                    "publish", return_value={"skill_id": "skill_abc", "revision": "2"}) as upload:
                second = perplexity_snapshot.publish_report(report, state, "redacted")
            self.assertEqual(upload.call_args.args[2:], ("skill_abc", "1"))
            self.assertEqual(second["revision"], "2")
            self.assertNotEqual(second["report_sha256"], first["report_sha256"])

    def test_revises_skill_when_query_bundle_changes_but_report_does_not(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            state = root / "skill-state.json"
            report.write_text(json.dumps({"schema_version": 8, "security_review": {
                "perplexity_audit": {"source_repository": "owner/repo",
                    "source_commit": "a" * 40}}}))
            with mock.patch.object(perplexity_snapshot.perplexity_skill_archive,
                    "publish", return_value={"skill_id": "skill_abc", "revision": "1"}):
                first = perplexity_snapshot.publish_report(report, state, "redacted")
            saved = json.loads(state.read_text())
            saved["bundle_content_sha256"] = "outdated"
            state.write_text(json.dumps(saved))
            with mock.patch.object(perplexity_snapshot.perplexity_skill_archive,
                    "publish", return_value={"skill_id": "skill_abc", "revision": "2"}) as upload:
                second = perplexity_snapshot.publish_report(report, state, "redacted")
            self.assertEqual(upload.call_args.args[2:], ("skill_abc", "1"))
            self.assertEqual(first["report_sha256"], second["report_sha256"])
            self.assertEqual(first["bundle_content_sha256"], second["bundle_content_sha256"])

    def test_refuses_source_revision_change_under_same_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            state = root / "skill-state.json"
            report.write_text(json.dumps({"schema_version": 8, "security_review": {
                "perplexity_audit": {"source_repository": "owner/repo",
                    "source_commit": "b" * 40}}}))
            state.write_text(json.dumps({"source_repository": "owner/repo",
                "source_commit": "a" * 40, "name": "old"}))
            with self.assertRaisesRegex(ValueError, "another source snapshot"):
                perplexity_snapshot.publish_report(report, state, "redacted")


if __name__ == "__main__":
    unittest.main()
