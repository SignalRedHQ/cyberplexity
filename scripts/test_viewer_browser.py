"""Optional offline browser checks. Run with Playwright and a locally installed Chromium."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit

import render_report_html
import view_reports

try:
    from playwright.sync_api import sync_playwright
except ModuleNotFoundError:
    sync_playwright = None


ROOT = Path(__file__).resolve().parents[1]


def example_report():
    items = [
        {"location": {"file": f"sample-{i}.txt", "line": i + 1}, "tool": "formatting",
         "message": f"Spacing note {i}", "rule": "spacing", "priority": "Review", "actions": []}
        for i in range(126)
    ]
    components = [{"name": f"item-{i}", "version": "1", "kind": "locked"} for i in range(130)]
    return {
        "schema_version": 8, "project": "Sample", "generated_at": "2025-01-01T00:00:00Z",
        "mode": "offline", "scope": "Synthetic records", "decision": "no_flags_in_checked_evidence",
        "summary": {"tests": {"passed": 0, "failed": 0, "skipped": 0}, "source_files_checked": 0},
        "inventory": {"manifests": [{"manifest": "example.json", "components": components}], "rust_files": 0},
        "quality": {"items": items, "duplicates": 0, "ignored": 0, "sources": ["Example"]},
        "matches": [], "unreadable": [], "trace": [], "imported_results": [], "research": {},
    }


@unittest.skipUnless(sync_playwright, "Optional Playwright browser checks")
class ViewerBrowserTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        engine = getattr(playwright, os.environ.get("VIEWER_TEST_BROWSER", "chromium"))
        if not Path(engine.executable_path).is_file():
            raise unittest.SkipTest("Playwright browser not installed")
        cls.browser = engine.launch()
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(5000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.report = example_report()

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def standalone(self, section):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "report.html"
        path.write_text(render_report_html.render(self.report, ROOT), encoding="utf-8")
        self.page.route("https://**/*", lambda route: route.abort())
        self.page.route("http://**/*", lambda route: route.abort())
        self.page.goto(path.as_uri() + "#" + section)

    def viewer(self, section, *, catalog=None, query="", wait_for="#counter", renderer=None, progress=None):
        """Serve only the viewer assets and simulated local records, without a live server."""
        self.asset_loads = 0
        self.report_requests = []
        self.progress_requests = 0
        if catalog is None:
            catalog = {"reports": [{"path": "example/report.json", "label": "Test",
                                    "watch": True, "project": "example"}]}
        self.progress = {"status": "running", "snapshot": "first", "updated": 1, "elapsed": 10,
                         "tools": [], "wave": 1, "total": 3, "done": 0, "events": 0, "passes": 0, "errors": 0}

        if progress is not None:
            self.progress.update(progress)

        def serve(route):
            path = urlsplit(route.request.url).path
            if path == "/api/reports":
                return route.fulfill(json=catalog)
            if path == "/api/runs":
                return route.fulfill(json={"runs": []})
            if path == "/api/progress":
                self.progress_requests += 1
                return route.fulfill(json=self.progress)
            if path.startswith("/reports/"):
                self.report_requests.append(path)
            if path == "/reports/example/report.json":
                return route.fulfill(json=self.report)
            if path == "/reports/example/pending.json":
                return route.fulfill(status=404, body="")
            if path == "/assets/app.js":
                self.asset_loads += 1
                script = view_reports.viewer_script() if renderer is None else renderer
                return route.fulfill(body=script, content_type="text/javascript")
            if path == "/":
                return route.fulfill(path=ROOT / "viewer/index.html")
            if path.startswith("/assets/"):
                name = Path(path).name
                asset = ROOT / "viewer" / name
                if not asset.is_file():
                    asset = ROOT / "ui" / ("aws_audit.css" if name == "aws.css" else name)
                if asset.is_file():
                    return route.fulfill(path=asset)
            self.errors.append(f"Unexpected request {path}")
            route.abort()

        self.page.route("**/*", serve)
        self.page.goto("https://viewer.example/" + query + "#" + section)
        self.page.locator(wait_for).wait_for()

    def test_running_server_with_older_immediate_wrapper(self):
        # Long-running servers read the updated assets from disk but keep
        # their original Python wrapper until restarted.
        script = b"(()=>{\n" + view_reports.standard_script() + b"\n})();\n"
        self.viewer("inventory", renderer=script)
        self.assertEqual(self.page.locator("#project").inner_text(), "Sample")
        self.report["project"] = "Updated"
        self.assertTrue(self.page.evaluate("refreshReport('example/report.json')"))
        self.assertEqual(self.page.locator("#project").inner_text(), "Updated")
        self.assertEqual(self.page.locator("dialog.report-reader").count(), 1)
        self.assertEqual(self.asset_loads, 1)

    def test_running_server_with_previous_function_wrapper(self):
        script = b"window.renderCyberplexityReport = function(){\n" + view_reports.standard_script() + b"\n};\n"
        self.viewer("inventory", renderer=script)
        self.assertEqual(self.page.locator("dialog.report-reader").count(), 1)
        self.assertTrue(self.page.evaluate("refreshReport('example/report.json')"))
        self.assertEqual(self.page.locator("dialog.report-reader").count(), 1)
        self.assertEqual(self.asset_loads, 1)

    def test_renderer_that_does_not_start_can_be_retried(self):
        self.viewer("inventory", renderer=b"'use strict';", wait_for='#content h1:text-is("Report unavailable")')
        page = self.page
        self.assertIn("restart the local viewer", page.locator("#content").inner_text())
        page.route("**/assets/app.js", lambda r: r.fulfill(
            body=view_reports.viewer_script(), content_type="text/javascript"))
        page.locator("#live-refresh").click()
        page.locator("#counter").wait_for()
        self.assertEqual(page.locator("#project").inner_text(), "Sample")

    def library_with_pending_report(self):
        return {"reports": [
            {"project": "example", "path": "example/pending.json", "label": "Pending", "watch": True},
            {"project": "example", "path": "example/report.json", "label": "Saved"},
        ]}

    def test_default_skips_unavailable_monitor_but_explicit_link_still_opens_it(self):
        # A stale progress record can retain a timestamp after the file goes away.
        self.viewer("inventory", catalog=self.library_with_pending_report(), progress={"status": "unknown"})
        page = self.page
        self.assertEqual(page.locator("#report-picker").input_value(), "example/report.json")
        self.assertEqual(page.locator("#project").inner_text(), "Sample")
        self.assertTrue(page.locator("#monitor").is_hidden())
        self.assertEqual(self.report_requests, ["/reports/example/pending.json", "/reports/example/report.json"])
        page.locator("#report-picker").select_option("example/pending.json")
        page.get_by_role("heading", name="No report yet").wait_for()
        self.assertTrue(page.locator("#monitor").is_visible())
        self.assertEqual(page.locator("#report-picker").input_value(), "example/pending.json")

    def test_active_monitor_stays_visible_before_first_checkpoint(self):
        self.viewer("inventory", catalog=self.library_with_pending_report(), progress={"snapshot": None},
                    wait_for='#content h1:text-is("No report yet")')
        self.assertEqual(self.report_requests, ["/reports/example/pending.json"])
        self.assertEqual(self.progress_requests, 1)
        self.assertEqual(self.page.locator("#monitor").get_attribute("data-status"), "running")

    def test_default_keeps_a_readable_monitor_even_if_status_is_unknown(self):
        catalog = self.library_with_pending_report()
        catalog["reports"][0]["path"] = "example/report.json"
        catalog["reports"][1]["path"] = "example/next.json"
        self.viewer("inventory", catalog=catalog, progress={"status": "unknown"})
        self.assertEqual(self.report_requests, ["/reports/example/report.json"])
        self.assertEqual(self.progress_requests, 1)
        self.assertTrue(self.page.locator("#monitor").is_visible())

    def test_stale_library_links_do_not_open_an_unrelated_report(self):
        self.viewer("inventory", query="?project=missing", wait_for='#content h1:text-is("Report unavailable")')
        page = self.page
        self.assertIn("project", page.locator("#content").inner_text())
        self.assertEqual(self.report_requests, [])
        self.assertTrue(page.locator("#save").is_hidden())
        picker = page.locator("#report-picker")
        self.assertEqual(picker.input_value(), "")
        picker.select_option("example/report.json")
        page.locator("#project").filter(has_text="Sample").wait_for()
        self.assertEqual(self.report_requests, ["/reports/example/report.json"])

    def test_link_to_only_oversized_report_explains_the_limit(self):
        catalog = {"reports": [], "oversized": ["example/report.json"], "size_limit_bytes": 8388608}
        self.viewer("overview", catalog=catalog, query="?report=example%2Freport.json",
                    wait_for='#content h1:text-is("Report unavailable")')
        self.assertIn("8 MiB", self.page.locator("#content").inner_text())
        self.assertTrue(self.page.locator("#report-picker").is_disabled())
        self.assertFalse(self.report_requests)

    def test_duplicate_labels_do_not_hide_which_file_is_selected(self):
        catalog = {"reports": [
            {"project": "example", "label": "Report", "path": "example/report.json"},
            {"project": "example", "label": "Report", "path": "example/report.json.gz"},
            {"project": "other", "label": "Report", "path": "other/report.json"},
        ]}
        self.viewer("inventory", catalog=catalog)
        options = self.page.locator("#report-picker option").all_text_contents()
        self.assertEqual(options, ["example · report.json", "example · report.json.gz", "other · Report"])
        self.assertEqual(self.page.locator("#report-picker").input_value(), "example/report.json")

    def test_project_library_opens_the_exact_file_and_rejects_conflicting_links(self):
        catalog = {"projects": [{"name": "example", "repository": "Demo"}], "reports": [
            {"project": "example", "label": "Report", "path": "example/report.json"},
            {"project": "example", "label": "Report", "path": "example/report.json.gz"},
        ]}
        self.viewer("overview", catalog=catalog, query="?project=example", wait_for=".project-home")
        page = self.page
        self.assertFalse(self.report_requests)
        self.assertEqual(page.locator("#report-picker").input_value(), "project:example")
        self.assertEqual(page.locator(".project-home a").all_text_contents(),
                         ["report.json ↗", "report.json.gz ↗"])
        page.locator(".project-home a").first.click()
        page.locator("#project").filter(has_text="Sample").wait_for()
        self.assertEqual(self.report_requests, ["/reports/example/report.json"])
        page.goto("https://viewer.example/?project=other&report=example%2Freport.json")
        page.get_by_role("heading", name="Report unavailable").wait_for()
        self.assertEqual(self.report_requests, ["/reports/example/report.json"])

    def test_unrenderable_initial_snapshot_can_recover(self):
        self.report["quality"]["items"] = [None]
        self.viewer("quality", wait_for='#content h1:text-is("Report unavailable")')
        page = self.page
        self.assertFalse(page.locator("dialog.report-reader").count())
        self.assertTrue(page.locator("#save").is_hidden())
        self.assertFalse(page.locator("nav a").count())
        self.report = example_report()
        page.locator("#live-refresh").click()
        page.locator("#counter").wait_for()
        self.assertTrue(page.locator("#save").is_visible())
        self.assertEqual(page.locator("dialog.report-reader").count(), 1)

    def test_compact_navigation_fits_and_tracks_browser_history(self):
        self.report["project"] = "Example " * 24
        self.report["special_sections"] = [{"id": "formats", "title": "Formats <A> & <B>"}]
        self.viewer("inventory")
        page = self.page
        picker = page.locator("#section-picker")
        for width in (1280, 1024, 921, 920, 768, 390, 320):
            with self.subTest(width=width):
                page.set_viewport_size({"width": width, "height": 760})
                self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), width)
                self.assertEqual(picker.is_visible(), width <= 920)
                self.assertEqual(page.locator("nav").is_visible(), width > 920)
                self.assertEqual(picker.input_value(), "inventory")
        self.assertLess(page.locator("#content").bounding_box()["y"], 600)
        picker.select_option("section:formats")
        page.locator(".hero h1").filter(has_text="Formats <A> & <B>").wait_for()
        self.assertEqual(page.locator("nav a[aria-current]").text_content(), "Formats <A> & <B>")
        self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 320)
        page.go_back()
        page.locator("#counter").wait_for()
        self.assertEqual(picker.input_value(), "inventory")
        page.go_forward()
        page.locator(".hero h1").filter(has_text="Formats <A> & <B>").wait_for()
        self.assertEqual(picker.input_value(), "section:formats")
        picker.select_option("inventory")
        page.locator("#counter").wait_for()
        self.assertTrue(page.evaluate("refreshReport('example/report.json',true)"))
        self.assertEqual(picker.count(), 1)
        self.assertEqual(picker.input_value(), "inventory")

    def test_standalone_navigation_keeps_keyboard_focus(self):
        self.standalone("inventory")
        page = self.page
        link = page.locator('nav a[href="#quality"]')
        link.focus()
        page.keyboard.press("Enter")
        page.locator("#activity").wait_for()
        self.assertTrue(link.evaluate("link => document.activeElement === link"))
        self.assertEqual(link.get_attribute("aria-current"), "page")
        page.set_viewport_size({"width": 320, "height": 740})
        picker = page.get_by_role("combobox", name="Review section")
        self.assertEqual(picker.input_value(), "quality")
        picker.select_option("inventory")
        page.locator(".hero h1").filter(has_text="Inventory").wait_for()
        self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 320)
        brand = page.locator(".brand").bounding_box()
        self.assertLessEqual(brand["x"] + brand["width"], page.locator("#theme").bounding_box()["x"])

    def test_incomplete_standalone_still_exports_the_original_record(self):
        self.report = {"schema_version": 8, "archive_id": 2 ** 64 - 1, "note": "<sample>"}
        self.standalone("overview")
        page = self.page
        self.assertEqual(page.locator("#content h1").inner_text(), "Report unavailable")
        self.assertTrue(page.locator("#theme").is_hidden())
        with page.expect_download() as download:
            page.locator("#save").click()
        self.assertEqual(json.loads(download.value.path().read_bytes()), self.report)

    def test_broken_saved_section_does_not_block_navigation_or_export(self):
        self.report["quality"]["items"] = [None]
        self.standalone("quality")
        page = self.page
        self.assertEqual(page.locator("#content h1").inner_text(), "Section unavailable")
        page.locator('nav a[href="#inventory"]').click()
        page.locator("#counter").wait_for()
        self.assertIn("item-0", page.locator("#list").inner_text())
        page.locator('nav a[href="#quality"]').click()
        page.get_by_role("heading", name="Section unavailable").wait_for()
        self.assertFalse(page.locator("#list").count())
        with page.expect_download() as download:
            page.locator("#save").click()
        self.assertEqual(json.loads(download.value.path().read_bytes()), self.report)

    def test_broken_optional_section_keeps_in_memory_edits(self):
        self.report["special_sections"] = [{"id": "extra", "title": "Extra notes", "checks": {}}]
        self.viewer("quality")
        page = self.page
        row = page.locator("#list select[data-item]").first
        row.select_option("Deferred")
        page.locator('nav a[href="#section:extra"]').click()
        page.get_by_role("heading", name="Section unavailable").wait_for()
        self.assertTrue(page.evaluate("window.cyberplexityApp.edited()"))
        page.locator('nav a[href="#quality"]').click()
        self.assertEqual(row.input_value(), "Deferred")
        self.assertIn("Unsaved changes", page.locator("#changes").inner_text())

    def test_optional_metadata_does_not_prevent_reading_saved_sections(self):
        self.report["research"] = {
            "selection": {"scores": {"sample": 0}},
            "index": {"indexed": 3},
            "context": {"accepted": 0, "pages": [{"url": "https://example.org/guide"}]},
            "references": [{"title": "Guide", "url": "https://example.org/guide"}],
        }
        self.report["quality"] = {
            "items": [{"message": "Saved note", "tool": "Formatting", "priority": "Review"}],
            "comparison": {"generated_at": "2025-01-01"},
            "coverage": {"questions": 0},
            "sbom": {"components": [{"name": "Example", "licenses": [{"license": {"id": "MIT"}}]}]},
        }
        self.standalone("inventory")
        page = self.page
        for section in ("overview", "plan", "sources", "quality"):
            with self.subTest(section=section):
                page.locator(f'nav a[href="#{section}"]').click()
                page.locator(f'nav a[href="#{section}"][aria-current]').wait_for()
                content = page.locator("#content").inner_text()
                self.assertNotRegex(content, r"Section unavailable|undefined|NaN|Invalid Date")
                if section == "plan":
                    self.assertIn("3 windows indexed", content)
                    self.assertIn("Match details were not recorded", content)
                    self.assertIn("0 included", content)
                    self.assertIn("Unrecorded", content)
                if section == "quality":
                    self.assertIn("earlier item list was not recorded", content)
                    self.assertIn("0 questions", content)
                    self.assertIn("Saved note", content)
                    self.assertIn("MIT", page.locator("#content").text_content())
        page.locator("#list select[data-item]").first.select_option("Reviewed")
        with page.expect_download() as download:
            page.locator("#save").click()
        data = json.loads(download.value.path().read_bytes())
        self.assertEqual(data["quality"]["items"][0]["actions"][-1]["status"], "Reviewed")
        self.assertEqual(data["research"], self.report["research"])
        self.assertEqual(data["quality"]["sbom"], self.report["quality"]["sbom"])

    def test_refresh_reuses_renderer_and_preserves_view(self):
        self.viewer("inventory")
        page = self.page
        page.locator(".filters input").fill("item-")
        page.locator("#more").click()
        page.locator("#theme").click()
        self.report["project"] = "New snapshot"
        self.assertTrue(page.evaluate("refreshReport('example/report.json')"))
        self.assertEqual(page.locator("#project").inner_text(), "New snapshot")
        self.assertEqual(page.locator(".filters input").input_value(), "item-")
        self.assertIn("100 of 130", page.locator("#counter").inner_text())
        self.assertEqual(page.locator("dialog.report-reader").count(), 1)
        self.assertEqual(self.asset_loads, 1)
        self.assertTrue(page.locator("html.dark").count())

    def test_monitor_relabels_the_last_snapshot_even_if_its_timestamp_is_unchanged(self):
        self.viewer("inventory")
        page = self.page
        badge = page.locator("#content .hero .badge").first
        self.assertEqual(badge.inner_text(), "Intermediate report")
        page.locator("#live-pause").click()
        self.progress.update(status="output ready", total=0, wave=0)
        page.locator("#live-pause").click()
        page.locator("#content .hero .badge").filter(has_text="Review complete").wait_for()
        self.assertEqual(page.locator("#live-wave").inner_text(), "Output saved")
        self.assertTrue(page.locator("#live-bar").is_hidden())
        self.assertNotIn("Waiting", page.locator("#live-count").inner_text())

    def test_refresh_cannot_discard_an_edit_made_during_download(self):
        self.viewer("quality")
        page = self.page
        requests = []
        page.route("**/reports/example/report.json", lambda route: requests.append(route))
        with page.expect_request("**/reports/example/report.json"):
            page.evaluate("() => { window.inFlight=refreshReport('example/report.json') }")
        row = page.locator("#list select[data-item]").first
        row.select_option("Deferred")
        row.blur()
        requests[0].fulfill(json=self.report)
        self.assertFalse(page.evaluate("window.inFlight"))
        self.assertEqual(row.input_value(), "Deferred")
        self.assertTrue(page.evaluate("window.cyberplexityApp.edited()"))

    def test_failed_manual_refresh_keeps_edit_history_and_export(self):
        self.report["archive_id"] = 2 ** 63 - 1
        self.viewer("quality")
        page = self.page
        page.locator("#more").click()
        row = page.locator('#list select[data-item="62"]')
        row.select_option("Deferred")
        # The file parses, but the incoming data cannot render this section.
        self.report["quality"]["items"] = [None]
        self.report["project"] = "Incomplete snapshot"
        page.once("dialog", lambda dialog: dialog.accept())
        page.locator("#live-refresh").click()
        page.locator("#live-note").wait_for()
        self.assertEqual(page.locator("#project").inner_text(), "Sample")
        self.assertEqual(row.input_value(), "Deferred")
        self.assertEqual(page.locator("dialog.report-reader").count(), 1)
        self.assertTrue(page.evaluate("window.cyberplexityApp.edited()"))
        self.assertIn("Unsaved changes", page.locator("#changes").inner_text())
        with page.expect_download() as download:
            page.locator("#save").click()
        data = json.loads(download.value.path().read_bytes())
        self.assertEqual(data["quality"]["items"][62]["actions"][-1]["status"], "Deferred")
        self.assertEqual(data["archive_id"], self.report["archive_id"])
        self.assertFalse(page.evaluate("window.cyberplexityApp.edited()"))
        # A later complete snapshot can still be shown.
        self.report = example_report()
        self.report["project"] = "Updated"
        page.locator("#live-refresh").click()
        page.locator("#project").filter(has_text="Updated").wait_for()
        self.assertEqual(row.input_value(), "Open")
        self.assertTrue(page.locator("#live-note").is_hidden())

    def test_large_numeric_ids_remain_distinct_across_refresh_and_export(self):
        first = 2 ** 53
        original = [first, first + 1, -(first + 1), str(first + 1)]
        self.report["archive"] = {"ids": original, "note": "Number in text " + str(first + 1)}
        self.report["inventory"]["manifests"][0]["components"][0]["version"] = first + 1
        self.viewer("inventory")
        page = self.page
        self.assertIn(str(first + 1), page.locator("#list").inner_text())
        self.report["archive"]["batch"] = 2 ** 64 - 1
        self.assertTrue(page.evaluate("refreshReport('example/report.json')"))
        page.locator('nav a[href="#quality"]').click()
        page.locator("#list select[data-item]").first.select_option("Deferred")
        with page.expect_download() as download:
            page.locator("#save").click()
        saved = json.loads(download.value.path().read_bytes())
        self.assertEqual(saved["archive"], self.report["archive"])
        self.assertEqual(saved["quality"]["items"][0]["actions"][-1]["status"], "Deferred")
        self.assertEqual(saved["inventory"], self.report["inventory"])

    def test_table_and_dialog_edits_reach_the_same_export(self):
        self.report["archive_id"] = -(2 ** 53 + 1)
        self.standalone("quality")
        page = self.page
        page.locator("#more").click()
        row = page.locator('#list select[data-item="62"]')
        row.select_option("Deferred")
        self.assertEqual(page.locator("#list select[data-item]").count(), 100)
        self.assertTrue(row.evaluate("(control) => control === document.activeElement"))
        row.locator("xpath=ancestor::tr").locator(".inspect").click()
        modal = page.locator("dialog.report-reader")
        modal.locator("select[data-item]").select_option("Reviewed")
        self.assertEqual(row.input_value(), "Reviewed")
        self.assertIn("Review history (2)", modal.inner_text())
        self.assertTrue(page.evaluate("window.cyberplexityApp.edited()"))
        page.keyboard.press("Escape")
        with page.expect_download() as download:
            page.locator("#save").click()
        data = json.loads(download.value.path().read_bytes())
        self.assertEqual(data["archive_id"], self.report["archive_id"])
        self.assertEqual([a["status"] for a in data["quality"]["items"][62]["actions"]],
                         ["Deferred", "Reviewed"])
        self.assertFalse(page.evaluate("window.cyberplexityApp.edited()"))

    def test_saved_record_opens_in_the_combined_dashboard(self):
        self.report["security_review"] = {
            "scope": {"source_files_checked": 0, "files_parsed": 0, "unreadable_files": 0},
            "findings": [], "risk_summary": {},
            "perplexity_audit": {"source_supported_candidates": [
                {"id": "R +/1", "severity": "low", "title": "Sample record", "description": "Saved description"}]},
        }
        self.standalone("overview")
        page = self.page
        link = page.locator(".risk-row")
        self.assertEqual(link.get_attribute("href"), "#bugs/finding/source/R%20%2B%2F1")
        link.click()
        modal = page.locator("dialog.report-reader[open]")
        self.assertIn("Saved description", modal.inner_text())
        self.assertEqual(modal.locator("h2").inner_text(), "Sample record")
        page.keyboard.press("Escape")
        page.locator('nav a[href="#quality"]').click()
        page.locator("#list select[data-item]").first.select_option("Reviewed")
        self.assertTrue(page.evaluate("window.cyberplexityApp.edited()"))

    def test_reused_ids_link_to_the_correct_saved_records(self):
        # Sorting by severity puts the second record first in the overview.
        def run(title, severity):
            return {"source_supported_candidates": [{"id": "A +/1", "title": title, "severity": severity}]}

        self.report["security_review"] = {
            "audit_addenda": [run("First record", "low"), run("Second record", "medium")],
            "breachloom_validation": {"findings": [
                {"id": "result", "title": "Separate record", "status": "confirmed", "case_ids": ["A +/1"]}]},
        }
        self.standalone("overview")
        page = self.page
        links = page.locator('.risk-row[href*="/source/"]')
        base = "#bugs/finding/source/A%20%2B%2F1"
        self.assertEqual(links.first.get_attribute("href"), base + "?record=2")
        self.assertEqual(links.last.get_attribute("href"), base + "?record=1")
        links.first.click()
        modal = page.locator("dialog.report-reader[open]")
        self.assertEqual(modal.locator("h2").inner_text(), "Second record")
        self.assertIn("cannot be assigned", modal.inner_text())
        page.keyboard.press("Escape")
        page.goto(page.url.split("#")[0] + base)
        page.get_by_text("Record selection", exact=True).wait_for()
        self.assertFalse(modal.count())
        page.locator('a[href$="?record=1"]').click()
        self.assertEqual(modal.locator("h2").inner_text(), "First record")

    def test_related_status_belongs_to_its_own_record(self):
        self.report["security_review"] = {"breachloom_validation": {
            "audit_id": "current", "related_project_findings": [
                {"id": "item", "title": "Earlier record", "status": "rejected"},
                {"id": "item", "title": "Later record", "status": "confirmed", "audit_id": "other"},
            ]}}
        self.standalone("overview")
        page = self.page
        self.assertEqual(page.locator('.metrics a').first.locator("strong").inner_text(), "1")
        page.locator('.risk-row').click()
        modal = page.locator("dialog.report-reader[open]")
        self.assertEqual(modal.locator("h2").inner_text(), "Later record")
        self.assertIn("other", modal.inner_text())
        page.keyboard.press("Escape")
        page.locator('nav a[href="#security"]').click()
        page.get_by_role("heading", name="Other same-host assessments", exact=True).wait_for()
        rows = page.locator('.report-item[data-group="related"]')
        for title, state in (("Earlier record", "rejected"), ("Later record", "confirmed")):
            badge = rows.filter(has_text=title).locator(".item-status")
            self.assertEqual(badge.get_attribute("data-state"), state)

    def test_filtered_edit_keeps_an_accessible_control(self):
        self.standalone("quality")
        self.page.locator('select[aria-label="Filter status"]').select_option("Open")
        self.page.locator('#list select[data-item="0"]').select_option("Reviewed")
        self.assertEqual(self.page.locator('#list select[data-item="0"]').count(), 0)
        self.assertEqual(self.page.evaluate("document.activeElement.dataset.item"), "1")
        self.assertIn("125", self.page.locator("#counter").inner_text())

    def test_cost_and_workflow_agree_on_mixed_receipts(self):
        self.report.update(
            trace=[{"component": "Search", "path": "search", "status": 503, "request": None, "response": None},
                   {"component": "Decisions", "cost_usd": 0, "request": {}, "response": {}},
                   {"component": "Embeddings", "usage": {"cost": .15}, "request": {}, "response": {}}],
            requests_attempted=3,
            billing={"reported_usd": .15, "estimated_usd": .25, "known_usd": .40, "unpriced_requests": 1},
            security_review={"perplexity_audit": {"api_events": [
                {"endpoint": "v1/agent", "usage": {"cost": {"total_cost": .25, "basis": "list_rate"}}},
                {"endpoint": "local"}, {"endpoint": "forge"}]}})
        page = self.page
        page.set_viewport_size({"width": 360, "height": 820})
        self.standalone("workflow")
        self.assertIn("4 API calls recorded", page.locator(".hero").inner_text())
        usage = page.locator(".flow-usage")
        self.assertIn("Unpriced", usage.inner_text())
        self.assertIn("$0.00", usage.inner_text())
        self.assertIn("$0.1500", usage.inner_text())
        self.assertIn("includes estimates", usage.inner_text())
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.get_by_role("combobox", name="Review section").select_option("cost")
        self.assertIn("1 unpriced call", page.locator(".costMetrics").inner_text())
        text = page.locator("#content").inner_text()
        self.assertNotIn("undefined", text)
        self.assertNotIn("Web search", text)
        page.locator('a[href="#run/0"]').click()
        self.assertIn("Request not recorded", page.locator("#exchange").inner_text())
        self.assertIn("No response", page.locator("#exchange").inner_text())
        page.locator("#next").click()
        self.assertIn("Decisions", page.locator("#exchange").inner_text())

    def test_list_count_separates_rendered_matching_and_total(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.standalone("inventory")
        page = self.page
        counter = page.locator("#counter")
        self.assertIn("50 of 130", counter.inner_text())
        page.locator("#more").click()
        self.assertIn("100 of 130", counter.inner_text())
        page.locator(".filters input").fill("item-12")
        self.assertIn("11 of 11", counter.inner_text())
        self.assertIn("130 total", counter.inner_text())
        self.assertTrue(page.locator("#more").is_hidden())
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))


if __name__ == "__main__":
    unittest.main()
