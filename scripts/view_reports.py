#!/usr/bin/env python3
"""Serve the single Cyberplexity report viewer on localhost."""
from __future__ import annotations

import argparse
import json
import re
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from report_files import MIB, limit_mib, read_json_file
import view_progress
import view_runs


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
APP_PARTS = {"/*MARKDOWN*/": "vendor/markdown-it.min.js", "/*TRACE*/": "trace.js", "/*BUGS*/": "bugs.js",
             "/*QUALITY*/": "quality.js", "/*ECONOMY*/": "economy.js",
             "/*CONTEXT*/": "context.js", "/*WORKFLOW*/": "workflow.js",
             "/*AWS*/": "aws_sections.js"}


def standard_script() -> bytes:
    script = (ROOT / "ui/app.js").read_text()
    for marker, filename in APP_PARTS.items():
        if script.count(marker) != 1:
            raise ValueError(f"Missing or repeated app marker: {marker}")
        script = script.replace(marker, (ROOT / "ui" / filename).read_text(), 1)
    return script.encode()


def viewer_script() -> bytes:
    """Install the shared renderer once. Each snapshot gets a fresh function scope."""
    return b"window.renderCyberplexityReport = function(){\n" + standard_script() + b"\n};\n"


def is_report_path(path: Path) -> bool:
    return (path.name.endswith((".json", ".json.gz"))
            and not path.parent.is_symlink() and not path.is_symlink() and path.is_file())


def report_file(raw: str) -> Path | None:
    parts = unquote(raw).split("/")
    if len(parts) != 2 or any(part in ("", ".", "..") or "\x00" in part for part in parts):
        return None
    path = REPORTS.joinpath(*parts)
    return path if is_report_path(path) else None



def read_report(path: Path, *, metadata_only=False) -> tuple[bytes, str, dict] | None:
    """Use the same acceptance rules for the catalog and direct downloads."""
    try:
        payload, report = read_json_file(path, view_progress.MAX_REPORT_BYTES)
        if not isinstance(report, dict) or report.get("schema_version") != 8:
            return None
        review = report.get("security_review")
        review = review if isinstance(review, dict) else {}
        audits = review.get("audit_addenda")
        latest = next((item for item in reversed(audits) if isinstance(item, dict)), None) if isinstance(audits, list) else None
        latest = latest or review.get("perplexity_audit")
        state = (latest.get("state") or latest.get("status")) if isinstance(latest, dict) else None
        validation = review.get("breachloom_validation")
        status = validation.get("audit_status") if isinstance(validation, dict) else None
        meta = {"source_campaign_state": state if isinstance(state, str) else None,
                "breachloom_attached": isinstance(validation, dict),
                "breachloom_status": status if isinstance(status, str) else None}
        return (b"" if metadata_only else payload), "AWS audit" if report.get("report_kind") == "aws" else "Source review", meta
    except (OSError, EOFError, ValueError, RecursionError, zlib.error):
        return None


# One metadata entry per current file. Never retain report bodies or serve a
# cached download. Serialize concurrent library refreshes to avoid duplicate reads.
_catalog_lock = threading.Lock()
_catalog_entries = {}
_oversized = object()


def catalog() -> dict:
    with _catalog_lock:
        return _list_reports()


def _list_reports() -> dict:
    rows, oversized, current = [], [], {}
    for path in REPORTS.glob("*/*"):
        relative = path.relative_to(REPORTS)
        try:
            if not is_report_path(path):
                continue
            info = path.stat()
        except OSError:
            continue
        key = (path, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
               view_progress.MAX_REPORT_BYTES)
        result = _catalog_entries.get(key)
        if result is None:
            try:
                result = read_report(path, metadata_only=True)
            except view_progress.ReportTooLarge:
                result = _oversized
        if result is None:
            continue  # Invalid or partial files are retried on the next refresh.
        current[key] = result
        if result is _oversized:
            oversized.append(relative.as_posix())
            continue
        label = path.name.removesuffix(".gz").removesuffix(".json")
        rows.append((relative.parts[0].lower(), -info.st_mtime, path.name, {
            "project": relative.parts[0], "path": relative.as_posix(),
            "label": label.replace("-", " ").replace("_", " "), "kind": result[1], **result[2]}))
    _catalog_entries.clear()
    _catalog_entries.update(current)
    return {"reports": [row[-1] for row in sorted(rows, key=lambda row: row[:3])],
            "oversized": sorted(oversized), "size_limit_bytes": view_progress.MAX_REPORT_BYTES}


PROJECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")


def project_record(data):
    if not isinstance(data, dict) or set(data) - {"name", "repository", "order"}:
        raise ValueError("Expected project name, repository and report order.")
    name = data.get("name")
    source = data.get("repository")
    order = data.get("order", "newest")
    if not isinstance(name, str) or not PROJECT_NAME.fullmatch(name) or name.endswith("."):
        raise ValueError("Use a project name of up to 80 letters, numbers, dots, underscores or hyphens.")
    if not isinstance(source, str) or not source or len(source) > 2048 or not source.isprintable():
        raise ValueError("Enter a repository URL or local folder.")
    if order not in ("newest", "alphabetical"):
        raise ValueError("Choose a report order.")
    if source.startswith(("/", "~/")):
        local = Path(source).expanduser()
        if not local.is_dir():
            raise ValueError("Local folder does not exist.")
        if local.resolve().is_relative_to(REPORTS.resolve()):
            raise ValueError("Choose a source folder outside the reports directory.")
    else:
        url = urlsplit(source)
        if (url.scheme not in ("https", "ssh") or not url.hostname or not url.path.strip("/")
                or url.query or url.fragment or url.password is not None
                or (url.username is not None and (url.scheme != "ssh" or url.username != "git"))
                or any(c.isspace() for c in source)):
            raise ValueError("Use a credential-free HTTPS or SSH URL, or an absolute local folder.")
    return {"name": name, "repository": source, "order": order}


def create_project(data):
    project = project_record(data)
    REPORTS.mkdir(mode=0o700, exist_ok=True)
    directory = REPORTS / project["name"]
    directory.mkdir(mode=0o700)
    metadata = directory / ".project"
    try:
        with metadata.open("x", encoding="utf-8") as stream:
            json.dump(project, stream)
    except OSError:
        metadata.unlink(missing_ok=True)
        directory.rmdir()
        raise
    return project


def projects():
    result = []
    for path in sorted(REPORTS.glob("*/.project")):
        if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open("rb") as stream:
                record = json.loads(stream.read(16384))
            if (isinstance(record, dict) and record.get("name") == path.parent.name
                    and PROJECT_NAME.fullmatch(path.parent.name) and isinstance(record.get("repository"), str)):
                result.append({key: record.get(key) for key in ("name", "repository", "order")})
        except (ValueError, RecursionError, OSError):
            continue
    return result


POSTS = {"/api/projects": 16384, "/api/runs": 65536, "/api/runs/stop": 1024}


class Handler(BaseHTTPRequestHandler):
    def watches(self) -> dict:
        watch = getattr(self.server, "watch", None)
        found = {run.watch.key: run.watch for run in view_runs.RUNS.values()
                 if run.watch.output.is_relative_to(REPORTS.resolve())}
        return {**found, watch.key: watch} if watch else found

    def do_POST(self) -> None:
        host = self.headers.get("Host")
        if (host not in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")
                or self.headers.get("Origin") != f"http://{host}"):
            self.send_error(403)
            return
        if self.path not in POSTS:
            self.send_error(404)
            return
        if self.headers.get_content_type() != "application/json":
            self.send_error(415)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= POSTS[self.path]:
                self.send_error(413)
                return
            data = json.loads(self.rfile.read(length))
            if self.path == "/api/projects":
                code, result = 201, create_project(data)
            elif self.path == "/api/runs":
                code, result = 201, view_runs.launch(data, REPORTS, projects(), report_file)
            else:
                code, result = 200, view_runs.stop(data)
        except FileExistsError:
            code, result = 409, {"error": "That name already exists. Choose another name."}
        except (ValueError, RecursionError) as error:
            code, result = 400, {"error": str(error)}
        except OSError:
            code, result = 500, {"error": "Could not write to the project folder."}
        self.send_bytes(json.dumps(result).encode(), "application/json; charset=utf-8", code)

    def do_GET(self) -> None:
        allowed_hosts = {f"127.0.0.1:{self.server.server_port}",
                         f"localhost:{self.server.server_port}"}
        if self.headers.get("Host") not in allowed_hosts:
            self.send_error(403)
            return
        route = urlsplit(self.path).path
        watches = self.watches()
        if route == "/api/progress":
            key = parse_qs(urlsplit(self.path).query).get("report", [None])[0]
            watch = watches.get(key) if key else next(iter(watches.values()), None)
            if watch is None:
                self.send_error(404)
                return
            try:
                progress = view_runs.progress(watch)
            except (ValueError, OSError):
                self.send_error(503)
                return
            self.send_bytes(json.dumps(progress).encode(), "application/json; charset=utf-8")
        elif route in ("/", "/index.html"):
            self.send_bytes((ROOT / "viewer/index.html").read_bytes(), "text/html; charset=utf-8")
        elif route == "/api/reports":
            # Reviews started from the command line appear without restarting the viewer.
            view_runs.refresh(REPORTS)
            watches = self.watches()
            data = catalog()
            data["projects"] = projects()
            # A finished viewer run is listed as its plain saved report again.
            live = [{"project": key.split("/")[0], "path": key, "label": watch.output.stem + " · monitor",
                     "watch": True, "run": key in view_runs.RUNS}
                    for key, watch in reversed(watches.items()) if not view_runs.settled(key)]
            shown = {row["path"] for row in live}
            data["reports"] = live + [row for row in data["reports"] if row["path"] not in shown]
            self.send_bytes(json.dumps(data).encode(), "application/json; charset=utf-8")
        elif route == "/api/run-options":
            self.send_bytes(json.dumps(view_runs.schema()).encode(), "application/json; charset=utf-8")
        elif route == "/api/run-source":
            name = parse_qs(urlsplit(self.path).query).get("project", [None])[0]
            project = next((item for item in projects() if item["name"] == name), None)
            if project is None:
                self.send_error(404)
                return
            self.send_bytes(json.dumps(view_runs.source_state(project)).encode(), "application/json; charset=utf-8")
        elif route == "/api/runs":
            self.send_bytes(json.dumps({"runs": view_runs.list_runs(REPORTS)}).encode(),
                            "application/json; charset=utf-8")
        elif route.startswith("/reports/"):
            raw = route.removeprefix("/reports/")
            watch = watches.get(unquote(raw))
            path = watch.snapshot() if watch else report_file(raw)
            try:
                result = read_report(path) if path else None
            except view_progress.ReportTooLarge:
                self.send_error(413, "File exceeds the viewer size limit")
                return
            if result is None:
                self.send_error(404)
            else:
                self.send_bytes(result[0], "application/json; charset=utf-8")
        elif route == "/assets/app.js":
            self.send_bytes(viewer_script(), "text/javascript; charset=utf-8")
        else:
            assets = {"/assets/projects.js": ("viewer/projects.js", "text/javascript"),
                      "/assets/run.js": ("viewer/run.js", "text/javascript"),
                      "/assets/boot.js": ("viewer/boot.js", "text/javascript"),
                      "/assets/style.css": ("ui/style.css", "text/css"),
                      "/assets/aws.css": ("ui/aws_audit.css", "text/css"),
                      "/assets/viewer.css": ("viewer/viewer.css", "text/css")}
            asset = assets.get(route)
            if asset is None:
                self.send_error(404)
            else:
                filename, content_type = asset
                self.send_bytes((ROOT / filename).read_bytes(), content_type + "; charset=utf-8")

    def send_bytes(self, payload: bytes, content_type: str, code=200) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--watch-pid", type=int, help="Follow a running local report writer")
    parser.add_argument("--max-report-mib", type=limit_mib, default=view_progress.MAX_REPORT_BYTES // MIB,
                        help="Maximum size of each decompressed report or checkpoint in MiB (default: %(default)s)")
    args = parser.parse_args()
    view_progress.MAX_REPORT_BYTES = args.max_report_mib * MIB
    watch = None
    if args.watch_pid:
        from view_progress import Watch
        try:
            watch = Watch(args.watch_pid, REPORTS)
        except (OSError, KeyError, ValueError) as error:
            parser.error(f"Cannot attach viewer: {error}")
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.watch = watch
    view_runs.restore(REPORTS)
    print(f"Open http://127.0.0.1:{server.server_port}/ in Chrome", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
