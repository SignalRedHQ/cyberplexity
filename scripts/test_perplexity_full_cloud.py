"""The hosted static result must gate the source campaign."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import unittest
from unittest import mock

import perplexity_full_cloud


class FullCloudTests(unittest.TestCase):
    def args(self, directory):
        return SimpleNamespace(state_dir=Path(directory), github_repo="owner/repo",
            github_ref="a" * 40, source_skill_id="skill_abc", github_connector=False,
            env_file=Path(directory) / ".env", model="model", static_max_minutes=1,
            max_lockfiles_per_manager=4,
            max_codeql_languages=1, codeql_eligible=True, codeql_install="auto",
            cargo_audit_install="auto",
            audit_max_minutes=1, areas_per_wave=1, max_waves=1, max_requests=1,
            agent_output_tokens=8000, area_max_steps=16, revisit_max_steps=24,
            focus_prefix=[], similar_product=[], analogy_areas_per_wave=0,
            analogy_search_batches=3,
            audit_brief=None, initial_lens=None)

    def test_static_failure_stops_before_source_campaign(self):
        with TemporaryDirectory() as directory, \
                mock.patch.object(perplexity_full_cloud.perplexity_remote_static,
                    "run", return_value={"status": "in_progress", "response_id": "resp-1"}), \
                mock.patch.object(perplexity_full_cloud.perplexity_cloud, "run") as cloud:
            result = perplexity_full_cloud.run(self.args(directory))
            self.assertEqual(result["stage"], "static")
            cloud.assert_not_called()

    def test_verified_static_result_flows_to_pinned_cloud_campaign(self):
        with TemporaryDirectory() as directory, \
                mock.patch.object(perplexity_full_cloud.perplexity_remote_static,
                    "run", return_value={"status": "verified", "response_id": "resp-1"}), \
                mock.patch.object(perplexity_full_cloud.perplexity_cloud, "run",
                    return_value={"status": "paused_request_budget", "coverage": {"areas_touched": 1}}) as cloud:
            result = perplexity_full_cloud.run(self.args(directory))
            self.assertEqual(result["stage"], "audit")
            forwarded = cloud.call_args.args[0]
            self.assertEqual(forwarded.baseline_commit, "a" * 40)
            self.assertEqual(forwarded.github_ref, "a" * 40)
            self.assertEqual(forwarded.baseline_report, Path(directory) / "baseline.json")

    def test_lockfile_budget_reaches_static_stage(self):
        with TemporaryDirectory() as directory, \
                mock.patch.object(perplexity_full_cloud.perplexity_remote_static,
                    "run", return_value={"status": "in_progress"}) as static:
            perplexity_full_cloud.run(self.args(directory))
            self.assertEqual(static.call_args.args[0].max_lockfiles_per_manager, 4)
            self.assertEqual(static.call_args.args[0].max_codeql_languages, 1)
            self.assertTrue(static.call_args.args[0].codeql_eligible)
            self.assertEqual(static.call_args.args[0].codeql_install, "auto")
            self.assertEqual(static.call_args.args[0].cargo_audit_install, "auto")

    def test_post_scan_scope_survives_full_cloud_resume(self):
        with TemporaryDirectory() as directory:
            def cloud_run(args):
                args.enriched_report.write_text(json.dumps({"schema_version": 8,
                    "security_scanners": {"reports": [{"tool": "codeql", "file": "scan.sarif"}]},
                    "security_review": {"scanner_execution": {"scanner_scopes": [
                        {"tool": "codeql", "language": "javascript-typescript",
                            "state": "completed", "report_file": "scan.sarif"}]}}}))
                return {"status": "paused_request_budget", "coverage": {}}
            static = {"status": "verified", "response_id": "resp-1",
                "receipt": {"scanner_scopes": [{"tool": "codeql", "state": "missing_tool"}]}}
            with mock.patch.object(perplexity_full_cloud.perplexity_remote_static,
                    "run", return_value=static), \
                    mock.patch.object(perplexity_full_cloud.perplexity_cloud,
                        "run", side_effect=cloud_run):
                perplexity_full_cloud.run(self.args(directory))
            combined = json.loads((Path(directory) / "combined.json").read_text())
            scopes = combined["security_review"]["scanner_execution"]["scanner_scopes"]
            self.assertEqual(scopes[0]["state"], "completed")
            self.assertEqual(combined["security_review"]["scanner_execution"]["imported_reports"],
                [{"tool": "codeql", "file": "scan.sarif"}])

    def test_optional_snapshot_publication_uses_combined_report(self):
        with TemporaryDirectory() as directory:
            args = self.args(directory)
            args.publish_snapshot = True
            def cloud_run(cloud_args):
                cloud_args.enriched_report.write_text(json.dumps({"schema_version": 8,
                    "security_review": {"scanner_execution": {}}}))
                return {"status": "paused_request_budget", "coverage": {}}
            with mock.patch.object(perplexity_full_cloud.perplexity_remote_static,
                    "run", return_value={"status": "verified", "response_id": "resp-1"}), \
                    mock.patch.object(perplexity_full_cloud.perplexity_cloud,
                        "run", side_effect=cloud_run), \
                    mock.patch.object(perplexity_full_cloud.deep_audit, "load_env"), \
                    mock.patch.dict(perplexity_full_cloud.os.environ, {"PERPLEXITY_API_KEY": "key"}), \
                    mock.patch.object(perplexity_full_cloud.perplexity_snapshot,
                        "publish_report", return_value={"skill_id": "skill_abc"}) as publish:
                result = perplexity_full_cloud.run(args)
            self.assertEqual(result["conversation_skill"], {"skill_id": "skill_abc"})
            self.assertEqual(publish.call_args.args[0], Path(directory) / "combined.json")
            self.assertEqual(publish.call_args.args[1], Path(directory) / "conversation-skill-state.json")


if __name__ == "__main__":
    unittest.main()
