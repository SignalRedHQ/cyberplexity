#!/usr/bin/env python3
"""Exercise local indexing and retrieval without downloading model weights."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("local_sources", Path(__file__).with_name("local_sources.py"))
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)


class Vector:
    def __init__(self, values):
        self.values = values

    def tolist(self):
        return self.values


class FakeModel:
    def passage_embed(self, texts):
        return (Vector([1.0, 0.0] if "authorization" in text.lower() else [0.0, 1.0]) for text in texts)

    def query_embed(self, text):
        return [Vector([1.0, 0.0])]


class LocalSourcesTest(unittest.TestCase):
    def test_index_query_and_no_model_download(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root / "pentest.md"
            source.write_text("Authorization bypass found in an account endpoint.")
            out = root / "index"
            old_model = local.model
            calls = []

            def fake_model(cache, name, download=False):
                calls.append(download)
                return FakeModel()

            local.model = fake_model
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    local.index(type("Args", (), {"sources": [source], "out": out,
                        "model": local.MODEL, "model_cache": root, "download_model": False})())
                result = io.StringIO()
                with contextlib.redirect_stdout(result):
                    local.query(type("Args", (), {"index": out, "query": "authorization bypass",
                        "limit": 5, "model_cache": root})())
            finally:
                local.model = old_model
            data = json.loads(result.getvalue())
            self.assertEqual(calls, [False, False])
            self.assertEqual(data["hits"][0]["source"], str(source.resolve()))
            self.assertEqual(data["hits"][0]["score"], 1.0)
            self.assertIn("Authorization bypass", data["hits"][0]["text"])
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
