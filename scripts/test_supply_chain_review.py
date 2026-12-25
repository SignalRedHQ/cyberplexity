import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import supply_chain_review as review


class SupplyChainReviewTests(unittest.TestCase):
    def test_inventory_keeps_every_exact_version_and_reports_constraints(self):
        report = {"inventory": {"manifests": [
            {"manifest": "Cargo.lock", "components": [
                {"name": "alpha", "version": "1.0.0", "kind": "locked"},
                {"name": "alpha", "version": "2.0.0", "kind": "locked"}]},
            {"manifest": "requirements.txt", "components": [
                {"name": "bravo", "version": "==3.0", "kind": "requirement"},
                {"name": "charlie", "version": ">=4", "kind": "requirement"}]},
            {"manifest": "package.json", "components": [
                {"name": "delta", "version": "5.1.0", "kind": "dependencies"},
                {"name": "echo", "version": "^6.0", "kind": "dependencies"}]}]}}
        rows, unresolved = review.dependencies(report)
        self.assertEqual({(row["package"], row["version"]) for row in rows},
            {("alpha", "1.0.0"), ("alpha", "2.0.0"), ("delta", "5.1.0"), ("bravo", "3.0")})
        self.assertEqual({row["package"] for row in unresolved}, {"charlie", "echo"})
        self.assertTrue(next(row for row in rows if row["package"] == "alpha")["transitive_candidate"])
        self.assertTrue(next(row for row in rows if row["package"] == "delta")["declared_direct"])

    def test_uv_and_poetry_locks_add_exact_transitive_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "uv.lock").write_text(
                '[[package]]\nname = "aiohttp"\nversion = "3.8.0"\n\n'
                '[[package]]\nname = "local-pkg"\nversion = "0.0.0"\nsource = { editable = "." }\n',
                encoding="utf-8")
            (root / "poetry.lock").write_text(
                '[[package]]\nname = "jinja2"\nversion = "3.1.2"\n', encoding="utf-8")
            report = {"inventory": {"manifests": [
                {"manifest": "pyproject.toml", "components": [
                    {"name": "aiohttp", "version": ">=3", "kind": "require"}]}]}}
            rows, _ = review.dependencies(report, root)
            by_name = {(row["package"], row["version"]) for row in rows}
            # Both locks parsed; aiohttp pinned exactly, jinja2 is a transitive lock-only package.
            self.assertIn(("aiohttp", "3.8.0"), by_name)
            self.assertIn(("jinja2", "3.1.2"), by_name)
            jinja = next(row for row in rows if row["package"] == "jinja2")
            self.assertTrue(jinja["transitive_candidate"])
            self.assertEqual(jinja["ecosystem"], "PyPI")
            # Lock entries without a plain version (editable/local) are skipped.
            self.assertNotIn("local-pkg", {row["package"] for row in rows})
            # Without a root the behaviour is unchanged (inventory only).
            self.assertEqual([r["package"] for r in review.dependencies(report)[0]], [])

    def test_yarn_and_pnpm_locks_add_exact_npm_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "yarn.lock").write_text(
                '# yarn lockfile v1\n\n'
                '"@scope/ui@^1.0.0", "@scope/ui@^1.1.0":\n  version "1.2.3"\n\n'
                'lodash@^4.17.0:\n  version "4.17.21"\n\n'
                'left-pad@npm:1.3.0:\n  version "1.3.0"\n', encoding="utf-8")
            (root / "pnpm-lock.yaml").write_text(
                "lockfileVersion: '6.0'\n\npackages:\n\n"
                "  /@babel/core@7.20.0:\n    resolution: {integrity: sha512-x}\n\n"
                "  /debug@4.3.4(supports-color@8.1.1):\n    resolution: {integrity: sha512-y}\n", encoding="utf-8")
            js = {(row["package"], row["version"]) for row in review.js_lock_rows(root)}
            self.assertEqual(js, {("@scope/ui", "1.2.3"), ("lodash", "4.17.21"),
                ("left-pad", "1.3.0"), ("@babel/core", "7.20.0"), ("debug", "4.3.4")})
            self.assertTrue(all(row["ecosystem"] == "npm" for row in review.js_lock_rows(root)))
            rows, _ = review.dependencies({"inventory": {"manifests": []}}, root)
            self.assertIn(("lodash", "4.17.21"), {(r["package"], r["version"]) for r in rows})

    def test_lock_parents_builds_python_dependency_edges(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "poetry.lock").write_text(
                '[[package]]\nname = "parentpkg"\nversion = "1.0.0"\n'
                '[package.dependencies]\nchildpkg = ">=2.0"\n', encoding="utf-8")
            (root / "uv.lock").write_text(
                '[[package]]\nname = "uvparent"\nversion = "1.0.0"\n'
                '[[package.dependencies]]\nname = "uvchild"\n', encoding="utf-8")
            parents = review.lock_parents(root, [])
            # A transitive Python advisory can now be traced up to the package that pulls it in.
            self.assertEqual(parents[("PyPI", "childpkg")], {"parentpkg"})
            self.assertEqual(parents[("PyPI", "uvchild")], {"uvparent"})

    def test_import_sites_finds_imports_inside_a_notebook(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            notebook = json.dumps({"cells": [
                {"cell_type": "markdown", "source": ["# load a model"]},
                {"cell_type": "code", "source": ["import torch\n", "torch.load(path)"]}]})
            (root / "demo.ipynb").write_text(notebook, encoding="utf-8")
            # Read raw, the import sits inside a JSON string and the line-anchored pattern misses it;
            # read as extracted code, the reachability scan finds it.
            hits = review.import_sites(root, ["demo.ipynb"], "torch", "PyPI")
            self.assertEqual([h["path"] for h in hits], ["demo.ipynb"])

    def test_import_sites_maps_pypi_dist_name_to_import_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "settings.py").write_text("import yaml\n\nyaml.load(data)\n", encoding="utf-8")
            # Distribution 'pyyaml' is imported as 'yaml'; the advisory must still find the usage.
            hits = review.import_sites(root, ["settings.py"], "pyyaml", "PyPI")
            self.assertEqual([h["path"] for h in hits], ["settings.py"])
            # A package whose names match still works via the derived module.
            (root / "net.py").write_text("import aiohttp\n", encoding="utf-8")
            self.assertEqual([h["path"] for h in review.import_sites(root, ["net.py"], "aiohttp", "PyPI")], ["net.py"])

    def test_lock_parents_reads_pip_compile_via_edges(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "aiohttp==3.8.0\n    # via\n    #   fastapi\n    #   my-app\n"
                "fastapi==0.95.0\n    # via -r requirements.in\n"
                "starlette==0.27.0\n    # via fastapi\n", encoding="utf-8")
            parents = review.lock_parents(root, [{"manifest": "requirements.txt"}])
            # Both block and inline "# via" forms give edges; the "-r requirements.in" file reference is skipped.
            self.assertEqual(parents[("PyPI", "aiohttp")], {"fastapi", "my-app"})
            self.assertEqual(parents[("PyPI", "starlette")], {"fastapi"})
            self.assertNotIn(("PyPI", "fastapi"), parents)

    def test_lock_parents_builds_npm_dependency_edges(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "yarn.lock").write_text(
                '# yarn lockfile v1\n\n'
                '"@scope/ui@^1.0.0":\n  version "1.2.3"\n  dependencies:\n'
                '    lodash "^4.17.0"\n    "@babel/core" "^7.0.0"\n', encoding="utf-8")
            (root / "sub").mkdir()
            at = "@"  # built at runtime so the fixture's package key is not email-masked in source
            (root / "sub/pnpm-lock.yaml").write_text(
                "packages:\n\n  /debug" + at + "4.3.4:\n    resolution: {integrity: sha512-x}\n"
                "    dependencies:\n      ms: 2.1.2\n      '@scope/helper': 1.0.0\n    dev: false\n", encoding="utf-8")
            parents = review.lock_parents(root, [])
            self.assertEqual(parents[("npm", "lodash")], {"@scope/ui"})
            self.assertEqual(parents[("npm", "@babel/core")], {"@scope/ui"})
            self.assertEqual(parents[("npm", "ms")], {"debug"})
            self.assertEqual(parents[("npm", "@scope/helper")], {"debug"})

    def test_yarn_berry_dependency_edges_use_colon_form(self):
        # Berry writes deps as `name: "range"` (colon), classic as `name "range"`; both must yield edges.
        berry = ('"@scope/ui@npm:^1.0.0":\n  version: 1.2.3\n  dependencies:\n'
            '    lodash: "npm:^4.17.0"\n    "@babel/core": "npm:^7.0.0"\n')
        self.assertEqual(sorted(review._yarn_edges(berry)),
            [("@scope/ui", "@babel/core"), ("@scope/ui", "lodash")])

    def test_osv_query_sends_go_version_without_v_prefix(self):
        captured = {}

        def opener(req, timeout):
            captured["body"] = json.loads(req.data.decode())
            return io.BytesIO(json.dumps({"results": [{} for _ in captured["body"]["queries"]]}).encode())

        rows = [{"ecosystem": "Go", "package": "golang.org/x/net", "version": "0.0.0-20211209124913-491a49abca63"},
                {"ecosystem": "Go", "package": "github.com/gin-gonic/gin", "version": "1.9.0"}]
        review.query_osv(rows, opener=opener)
        sent = {q["version"] for q in captured["body"]["queries"]}
        # OSV's Go ecosystem expects the bare version, the way osv-scanner queries it; a leading v never matches.
        self.assertEqual(sent, {"0.0.0-20211209124913-491a49abca63", "1.9.0"})
        self.assertFalse(any(version.startswith("v") for version in sent))

    def test_go_sum_and_pipfile_lock_add_exact_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "go.sum").write_text(
                "github.com/gin-gonic/gin v1.9.0 h1:aaa=\n"
                "github.com/gin-gonic/gin v1.9.0/go.mod h1:bbb=\n"
                "golang.org/x/net v0.0.0-20210101000000-abcdef123456 h1:ccc=\n", encoding="utf-8")
            (root / "Pipfile.lock").write_text(json.dumps({
                "default": {"requests": {"version": "==2.25.1"}, "loose": {"version": ">=1"}},
                "develop": {"pytest": {"version": "==7.4.0"}}}), encoding="utf-8")
            (root / "esc").mkdir()
            (root / "esc/go.sum").write_text(
                "github.com/!burnt!sushi/toml v1.2.0 h1:zzz=\n", encoding="utf-8")
            go = {(row["package"], row["version"]) for row in review.go_sum_rows(root)}
            self.assertEqual(go, {("github.com/gin-gonic/gin", "1.9.0"),
                ("golang.org/x/net", "0.0.0-20210101000000-abcdef123456"),
                # !-escaped uppercase decoded to the real module path OSV expects.
                ("github.com/BurntSushi/toml", "1.2.0")})
            self.assertTrue(all(row["ecosystem"] == "Go" for row in review.go_sum_rows(root)))
            pip = {(row["package"], row["version"]) for row in review.pipfile_rows(root)}
            # Exact pins from both groups; a non-exact constraint ("loose") is skipped.
            self.assertEqual(pip, {("requests", "2.25.1"), ("pytest", "7.4.0")})

    def test_osv_checks_all_versions_and_follows_per_package_pagination(self):
        sent = []
        def opener(req, timeout):
            payload = json.loads(req.data)
            sent.append(payload)
            if len(sent) == 1:
                results = [{"vulns": [{"id": "A"}], "next_page_token": "next"},
                    {"vulns": [{"id": "B"}]}]
            else:
                results = [{"vulns": [{"id": "C"}]}]
            return io.BytesIO(json.dumps({"results": results}).encode())
        rows = [{"ecosystem": "PyPI", "package": name, "version": "1.0", "manifests": ["requirements.txt"]}
            for name in ("alpha", "bravo")]
        result = review.query_osv(rows, opener=opener)
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["checked_versions"], 2)
        self.assertEqual(result["advisory_matches"][0]["advisory_ids"], ["A", "C"])
        self.assertEqual(sent[1]["queries"][0]["page_token"], "next")

    def test_osv_failure_is_partial_not_clean(self):
        rows = [{"ecosystem": "npm", "package": "alpha", "version": "1"}]
        def unavailable(_req, timeout):
            raise OSError("network down")
        result = review.query_osv(rows, opener=unavailable)
        self.assertEqual((result["state"], result["checked_versions"]), ("partial", 0))
        self.assertTrue(result["errors"])

    def test_advisory_details_keep_conditions_and_report_detail_budget(self):
        def opener(req, timeout):
            identifier = req.full_url.rsplit("/", 1)[-1]
            return io.BytesIO(json.dumps({"id": identifier, "summary": "Affected parser method",
                "details": "Only when option X is enabled", "references": [{"url": "https://example.org/a"}]}).encode())
        matches = [{"advisory_ids": ["A", "B"]}, {"advisory_ids": ["B", "C"]}]
        detail = review.advisory_details(matches, limit=2, opener=opener)
        self.assertEqual(detail["total_ids"], 3)
        self.assertEqual(detail["fetched_ids"], 2)
        self.assertEqual(detail["omitted_ids"], ["C"])
        self.assertIn("option X", detail["records"]["A"]["details"])

    def test_advisory_details_extract_fixed_versions(self):
        record = {"id": "GHSA-x", "summary": "RCE", "details": "",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "widget"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.3.1"}]}]}]}

        def opener(req, timeout):
            return io.BytesIO(json.dumps(record).encode())

        detail = review.advisory_details([{"advisory_ids": ["GHSA-x"]}], opener=opener)
        rec = detail["records"]["GHSA-x"]
        # The fixed release makes the lead actionable: "you are pinned below 2.3.1".
        self.assertEqual(rec["fixed_versions"], ["2.3.1"])
        self.assertEqual(rec["affected_packages"], ["widget"])

    def test_source_import_is_usage_not_proven_reachability(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("from alpha import parse\nparse(data)\n")
            self.assertEqual(review.import_sites(root, ["app.py"], "alpha", "PyPI"),
                [{"path": "app.py", "line": 1}])
            self.assertEqual(review.import_sites(root, ["app.py"], "Alpha", "PyPI"),
                [{"path": "app.py", "line": 1}])
            self.assertEqual(review.import_sites(root, ["app.py"], "bravo", "PyPI"), [])

    def test_transitive_lock_edge_locates_application_caller(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "web"\nversion = "1.0.0"\n'
                'dependencies = ["parser 2.0.0"]\n[[package]]\nname = "parser"\nversion = "2.0.0"\n')
            (root / "main.rs").write_text("use web::Server;\n")
            parents = review.lock_parents(root, [{"manifest": "Cargo.lock"}])
            sites = review.transitive_source_sites(root, ["main.rs"],
                {"package": "parser", "ecosystem": "crates.io"}, parents)
            self.assertEqual(sites[0]["dependency_chain"], ["web", "parser"])
            self.assertEqual(sites[0]["path"], "main.rs")

    def test_unparsed_lockfiles_are_visible_as_gaps(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Gemfile.lock").write_text("GEM\n")
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: 9\n")  # now parsed, not a gap
            (root / "node_modules").mkdir()
            (root / "node_modules/composer.lock").write_text("ignored\n")  # skipped directory
            self.assertEqual(review.unparsed_lockfiles(root), (["Gemfile.lock"], False))

    def test_workspace_lock_entry_is_not_sent_as_registry_package(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "private-app"\nversion = "1.0.0"\n'
                '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
            rows = [{"ecosystem": "crates.io", "package": name, "version": "1.0.0",
                "manifests": ["Cargo.lock"]} for name in ("private-app", "serde")]
            eligible, excluded = review.registry_packages(root, rows)
            self.assertEqual([row["package"] for row in eligible], ["serde"])
            self.assertEqual([row["package"] for row in excluded], ["private-app"])

    def test_security_fix_diff_is_collected_from_real_git_history(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def git(*args):
                subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)
            git("init", "-q")
            (root / "parser.py").write_text("def parse(data):\n    return data\n")
            git("add", "parser.py")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "initial")
            (root / "parser.py").write_text("def parse(data):\n    if not data: raise ValueError()\n    return data\n")
            git("add", "parser.py")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "security: reject empty data")
            result = review.historical_fixes(root, ["parser.py"])
            self.assertEqual(result["state"], "complete")
            self.assertEqual(len(result["fixes"]), 1)
            self.assertIn("+    if not data", result["fixes"][0]["diff_excerpt"])

    def test_security_regex_catches_modern_terms(self):
        # Matches as a Python regex and, via a real commit, as the git extended-regexp --grep.
        for message in ("fix SSRF via user-controlled url", "patch unsafe deserialization",
                "prevent remote code execution in loader", "harden against prototype pollution"):
            self.assertTrue(review.SECURITY.search(message), message)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def git(*args):
                subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

            git("init", "-q")
            (root / "fetch.py").write_text("def get(u):\n    return u\n")
            git("add", "fetch.py")
            git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "initial")
            (root / "fetch.py").write_text("def get(u):\n    assert u.startswith('https://api/')\n    return u\n")
            git("add", "fetch.py")
            git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "fix SSRF in get()")
            result = review.historical_fixes(root, ["fetch.py"])
            self.assertEqual(len(result["fixes"]), 1)


    @unittest.skipUnless(os.environ.get("CYBERPLEXITY_LIVE_TESTS"), "live network test; set CYBERPLEXITY_LIVE_TESTS=1")
    def test_osv_matches_real_advisories_live(self):
        # Opt-in smoke test against the free public OSV API (no credentials, no private data): a known
        # pinned-old version must return its advisory, proving the OSV path works end to end on real data.
        rows = [{"ecosystem": "PyPI", "package": "pyyaml", "version": "5.3"},
                {"ecosystem": "npm", "package": "lodash", "version": "4.17.11"}]
        result = review.query_osv(rows)
        self.assertEqual(result["state"], "complete")
        matched = {row["package"]: row["advisory_ids"] for row in result["advisory_matches"]}
        self.assertTrue(matched.get("pyyaml"))  # CVE-2020-14343 and others affect PyYAML 5.3
        self.assertTrue(matched.get("lodash"))


if __name__ == "__main__":
    unittest.main()
