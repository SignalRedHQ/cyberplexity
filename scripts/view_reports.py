#!/usr/bin/env python3
"""Serve the single Cyberplexity report viewer on localhost."""
from __future__ import annotations

import argparse
import gzip
import json
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
MAX_REPORT_BYTES = 64 * 1024 * 1024
APP_PARTS = {"/*TRACE*/": "trace.js", "/*BUGS*/": "bugs.js",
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


def is_report_path(path: Path) -> bool:
    return (path.name.endswith((".json", ".json.gz"))
            and not path.parent.is_symlink() and not path.is_symlink() and path.is_file())


def report_file(raw: str) -> Path | None:
    parts = unquote(raw).split("/")
    if len(parts) != 2 or any(part in ("", ".", "..") or "\x00" in part for part in parts):
        return None
    path = REPORTS.joinpath(*parts)
    return path if is_report_path(path) else None



def reject_nonfinite(value: str):
    raise ValueError("Non-finite number in JSON")


def read_report(path: Path, *, metadata_only=False) -> tuple[bytes, str] | None:
    """Use the same acceptance rules for the catalog and direct downloads."""
    try:
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rb") as stream:
            payload = stream.read(MAX_REPORT_BYTES + 1)
        if len(payload) > MAX_REPORT_BYTES:
            return None
        report = json.loads(payload.decode("utf-8-sig"), parse_constant=reject_nonfinite)
        if not isinstance(report, dict) or report.get("schema_version") != 8:
            return None
        return (b"" if metadata_only else payload), "AWS audit" if report.get("report_kind") == "aws" else "Source review"
    except (OSError, EOFError, ValueError, RecursionError, zlib.error):
        return None


def catalog() -> dict:
    rows = []
    for path in REPORTS.glob("*/*"):
        relative = path.relative_to(REPORTS)
        try:
            if not is_report_path(path):
                continue
            modified = path.stat().st_mtime
        except OSError:
            continue
        result = read_report(path, metadata_only=True)
        if result is None:
            continue
        label = path.name.removesuffix(".gz").removesuffix(".json")
        rows.append((relative.parts[0].lower(), -modified, path.name, {
            "project": relative.parts[0], "path": relative.as_posix(),
            "label": label.replace("-", " ").replace("_", " "), "kind": result[1]}))
    return {"reports": [row[-1] for row in sorted(rows, key=lambda row: row[:3])]}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        allowed_hosts = {f"127.0.0.1:{self.server.server_port}",
                         f"localhost:{self.server.server_port}"}
        if self.headers.get("Host") not in allowed_hosts:
            self.send_error(403)
            return
        route = urlsplit(self.path).path
        if route in ("/", "/index.html"):
            self.send_bytes((ROOT / "viewer/index.html").read_bytes(), "text/html; charset=utf-8")
        elif route == "/api/reports":
            self.send_bytes(json.dumps(catalog()).encode(), "application/json; charset=utf-8")
        elif route.startswith("/reports/"):
            path = report_file(route.removeprefix("/reports/"))
            result = read_report(path) if path else None
            if result is None:
                self.send_error(404)
            else:
                self.send_bytes(result[0], "application/json; charset=utf-8")
        elif route == "/assets/app.js":
            self.send_bytes(standard_script(), "text/javascript; charset=utf-8")
        else:
            assets = {"/assets/boot.js": ("viewer/boot.js", "text/javascript"),
                      "/assets/style.css": ("ui/style.css", "text/css"),
                      "/assets/aws.css": ("ui/aws_audit.css", "text/css"),
                      "/assets/viewer.css": ("viewer/viewer.css", "text/css")}
            asset = assets.get(route)
            if asset is None:
                self.send_error(404)
            else:
                filename, content_type = asset
                self.send_bytes((ROOT / filename).read_bytes(), content_type + "; charset=utf-8")

    def send_bytes(self, payload: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Open http://127.0.0.1:{server.server_port}/ in Chrome", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
