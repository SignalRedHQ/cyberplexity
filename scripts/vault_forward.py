#!/usr/bin/env python3
"""Forward loopback HTTP requests to one HTTPS API through a credential vault.

In a Perplexity Computer cloud session a saved API credential is never given
to the sandbox. `pplx credentials run HANDLE -- PROGRAM` starts PROGRAM behind
a proxy that adds the credential to requests for that credential's host, and
refuses every other host. A review needs the Perplexity API with a key and also
ordinary network access, so only this small forwarder runs behind that proxy:

    pplx credentials run custom-cred:api.perplexity.ai -- \
        python3 scripts/vault_forward.py --upstream https://api.perplexity.ai --port-file PORT

The review then runs normally with PERPLEXITY_API_BASE=http://127.0.0.1:<port>
and makes exactly the calls it makes on a laptop. The forwarder never sees the
secret either: it sends no Authorization header and the proxy adds one.

Requests go out through curl, which accepts the vault's HTTPS proxy; Python's
urllib does not.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

FORWARDED = ("content-type", "accept", "accept-encoding")
MAX_BODY = 64 * 1024 * 1024


def curl_command(method, url, headers, body_file, header_file, seconds):
    command = ["curl", "--silent", "--show-error", "--request", method, "--max-time", str(seconds),
               "--output", str(body_file), "--dump-header", str(header_file), "--http1.1"]
    for name, value in headers:
        command += ["--header", f"{name}: {value}"]
    if method in ("POST", "PUT", "PATCH"):
        command += ["--data-binary", "@-"]
    return [*command, "--", url]


def parse_status(header_text):
    """Status and content type of the final response in a curl header dump."""
    status, content_type = 502, "application/json"
    for block in header_text.replace("\r\n", "\n").split("\n\n"):
        lines = [line for line in block.split("\n") if line]
        if not lines or not lines[0].startswith("HTTP/"):
            continue
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
            for line in lines[1:]:
                name, _, value = line.partition(":")
                if name.strip().lower() == "content-type":
                    content_type = value.strip()
    return status, content_type


def make_handler(upstream, seconds):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # request lines can hold query strings; keep the log quiet
            return

        def reply(self, status, body, content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def forward(self):
            if not self.path.startswith("/") or "://" in self.path.split("?")[0]:
                return self.reply(400, b'{"error":"path only"}')
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self.reply(400, b'{"error":"bad length"}')
            if not 0 <= length <= MAX_BODY:
                return self.reply(413, b'{"error":"body too large"}')
            body = self.rfile.read(length) if length else b""
            headers = [(name, self.headers[name]) for name in self.headers if name.lower() in FORWARDED]
            with tempfile.TemporaryDirectory() as folder:
                body_file, header_file = Path(folder) / "body", Path(folder) / "headers"
                command = curl_command(self.command, upstream + self.path, headers, body_file, header_file, seconds)
                try:
                    done = subprocess.run(command, input=body, capture_output=True, timeout=seconds + 30)
                except (OSError, subprocess.TimeoutExpired) as error:
                    return self.reply(504, ('{"error":"forwarder: %s"}' % type(error).__name__).encode())
                if done.returncode or not header_file.is_file():
                    detail = done.stderr.decode(errors="replace").strip()[-300:].replace('"', "'")
                    return self.reply(502, ('{"error":"forwarder: curl exit %d: %s"}' % (done.returncode, detail)).encode())
                status, content_type = parse_status(header_file.read_text(errors="replace"))
                self.reply(status, body_file.read_bytes() if body_file.is_file() else b"", content_type)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = forward

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--upstream", required=True, help="HTTPS origin to forward to, such as https://api.perplexity.ai")
    parser.add_argument("--port", type=int, default=0, help="Loopback port; 0 picks a free one")
    parser.add_argument("--port-file", type=Path, help="Write the chosen port here once listening")
    parser.add_argument("--seconds", type=int, default=900, help="Longest upstream request")
    args = parser.parse_args(argv)
    origin = urlsplit(args.upstream)
    if origin.scheme != "https" or not origin.hostname or origin.path.strip("/") or origin.query:
        parser.error("--upstream must be an HTTPS origin without a path")
    if not shutil.which("curl"):
        parser.error("curl is required")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.upstream.rstrip("/"), args.seconds))
    server.daemon_threads = True
    if args.port_file:
        pending = args.port_file.with_name(args.port_file.name + ".tmp")
        pending.write_text(str(server.server_address[1]))
        pending.replace(args.port_file)
    print(f"forwarding 127.0.0.1:{server.server_address[1]} to {origin.hostname}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
