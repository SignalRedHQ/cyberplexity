import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

import perplexity_skill_archive


class SkillArchiveTests(unittest.TestCase):
    def make(self, path, files):
        with zipfile.ZipFile(path, "w") as archive:
            for name, content in files.items():
                archive.writestr(name, content)

    def test_valid_bundle_and_revision_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.zip"
            self.make(path, {"cyberplexity-test/SKILL.md":
                "---\nname: cyberplexity-test\n---\n", "cyberplexity-test/data.json": "{}"})
            self.assertEqual(perplexity_skill_archive.inspect_archive(path)["name"],
                "cyberplexity-test")
            responses = [{"name": "cyberplexity-test", "latest_revision": "4"},
                {"name": "cyberplexity-test", "skill_id": "skill_abc", "latest_revision": "5"}]
            with mock.patch.object(perplexity_skill_archive, "_send", side_effect=responses) as send:
                result = perplexity_skill_archive.publish(path, "redacted", "skill_abc", "4")
            self.assertEqual(result["revision"], "5")
            self.assertEqual(send.call_count, 2)
            self.assertEqual(send.call_args.args[0].get_method(), "PUT")
            with mock.patch.object(perplexity_skill_archive, "_send", return_value={
                    "name": "cyberplexity-test", "latest_revision": "5"}) as send:
                with self.assertRaisesRegex(ValueError, "revision changed"):
                    perplexity_skill_archive.publish(path, "redacted", "skill_abc", "4")
                self.assertEqual(send.call_count, 1)

    def test_rejects_unsafe_or_mismatched_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.zip"
            for files in (
                    {"../bad/SKILL.md": "---\nname: bad\n---\n"},
                    {"cyberplexity-test/SKILL.md": "---\nname: another\n---\n"},
                    {"cyberplexity-test/data.json": json.dumps({})}):
                self.make(path, files)
                with self.assertRaises(ValueError):
                    perplexity_skill_archive.inspect_archive(path)
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("cyberplexity-test/SKILL.md",
                    "---\nname: cyberplexity-test\n---\n")
                archive.writestr("cyberplexity-test/data.json", "{}")
                archive.writestr("cyberplexity-test/data.json", "[]")
            with self.assertRaisesRegex(ValueError, "duplicate filenames"):
                perplexity_skill_archive.inspect_archive(path)


if __name__ == "__main__":
    unittest.main()
