#!/usr/bin/env python3
"""Upload review evidence and launch an existing authorized Breachloom project audit."""
import argparse
import io
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_SOURCE_FILES = 5000
EXCLUDED_DIRS = {".git", "target", "node_modules", "vendor", "dist", "build", ".venv", "venv", "coverage", "__pycache__"}
EXCLUDED_NAMES = {".env", ".env.local", ".env.production", ".env.development"}
EXCLUDED_SUFFIXES = {".pem", ".key", ".p12", ".pfx"}


def load_config(path):
    """Read only Breachloom settings from a local env file, preserving process overrides."""
    if not path or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"\s*(?:export\s+)?(BREACHLOOM_API_KEY|BREACHLOOM_TOKEN|BREACHLOOM_API_URL)\s*=\s*(.*?)\s*", line)
        if match and not os.environ.get(match[1]):
            os.environ[match[1]] = match[2].strip("\"'")


def token():
    return os.environ.get("BREACHLOOM_TOKEN") or os.environ.get("BREACHLOOM_API_KEY")


def request(url, token, content_type, body):
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": f"Bearer {token}", "Content-Type": content_type,
        "Accept": "application/json", "User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read(1000).decode("utf-8", "replace")
        raise RuntimeError(f"Breachloom returned HTTP {exc.code}: {detail}") from exc


def discover_project(base_url, project_id, token):
    """Read only the documented project scope and target routes."""
    base = base_url.rstrip("/") + f"/api/v1/projects/{project_id}"
    def get(endpoint):
        req = urllib.request.Request(base + endpoint, method="GET", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json",
            "User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read(1000).decode("utf-8", "replace")
            raise RuntimeError(f"Breachloom returned HTTP {exc.code}: {detail}") from exc
    scopes = get("/scope-versions")
    targets = get("/targets")
    credentials = get("/credentials")
    return {"project_id": project_id,
            "scope_versions": [{"id": row["id"], "version": row["version"]} for row in scopes],
            "approved_targets": [{"id": row["id"], "url": row["canonical_value"]}
                                 for row in targets if row.get("enabled") and row.get("approval_status") == "approved"],
            "enabled_test_identities": [{key: row.get(key) for key in
                ("id", "name", "kind", "actor_label", "actor_role")}
                for row in credentials if row.get("enabled")]}


def source_bytes(source_dir, source_archive):
    if source_archive:
        if source_archive.stat().st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("source archive exceeds 100 MB")
        data = source_archive.read_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if len(archive.infolist()) > MAX_SOURCE_FILES or sum(m.file_size for m in archive.infolist()) > MAX_ARCHIVE_BYTES:
                raise ValueError("source archive exceeds 100 MB unpacked or 5000 entries")
            for member in archive.infolist():
                parts = pathlib.PurePosixPath(member.filename).parts
                if member.filename.startswith("/") or "\\" in member.filename or ".." in parts:
                    raise ValueError("source archive contains an unsafe path")
                if (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError("source archive contains a symlink")
        return data
    if not source_dir:
        return None
    if not source_dir.is_dir():
        raise ValueError("--source-dir must be a directory")
    output = io.BytesIO()
    total = count = 0
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for root, dirs, files in os.walk(source_dir, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS and not (pathlib.Path(root) / d).is_symlink())
            for name in sorted(files):
                path = pathlib.Path(root) / name
                if path.is_symlink() or name in EXCLUDED_NAMES or name.startswith(".env.") or path.suffix.lower() in EXCLUDED_SUFFIXES:
                    continue
                size = path.stat().st_size
                total += size
                count += 1
                if total > MAX_ARCHIVE_BYTES or count > MAX_SOURCE_FILES:
                    raise ValueError("source directory exceeds 100 MB or 5000 included files")
                archive.write(path, path.relative_to(source_dir).as_posix())
    if output.tell() > MAX_ARCHIVE_BYTES:
        raise ValueError("compressed source archive exceeds 100 MB")
    return output.getvalue()


def source_campaign_leads(review):
    """Collect leads from both legacy addenda and the durable wave campaign."""
    leads = []
    for addendum in review.get("audit_addenda") or []:
        if not isinstance(addendum, dict):
            continue
        for lead in addendum.get("source_supported_candidates") or []:
            if isinstance(lead, dict):
                leads.append(lead)
    campaign = review.get("perplexity_audit") or {}
    for lead in campaign.get("source_supported_candidates") or []:
        if isinstance(lead, dict):
            leads.append(lead)
    return list({lead.get("id"): lead for lead in leads if lead.get("id")}.values())


def artifacts(report, report_bytes, source_data):
    review = report.get("security_review") or {}
    threat = review.get("threat_model") or {}
    campaign_leads = [{key: lead.get(key) for key in
        ("id", "title", "severity", "state", "area", "impact", "next_test", "references")}
        for lead in source_campaign_leads(review)]
    registry = {"schema_version": "cyberplexity-engagement-registry-v1",
                "findings": review.get("findings", []),
                "audit_cases": threat.get("audit_cases", []),
                "source_campaign_candidates": campaign_leads,
                "source_campaign_unresolved": (review.get("perplexity_audit") or {}).get("unresolved_hypotheses", []),
                "hypothesis_registry": review.get("hypothesis_registry", []),
                "operational_risks": review.get("operational_risks", []),
                "scanner_triage": review.get("scanner_triage"),
                "base_game_ev": review.get("base_game_ev"),
                "source_observations": {key: threat.get(key, []) for key in
                    ("entry_points", "role_model", "data_assets", "sinks", "data_flows", "query_observations")},
                "agent_analysis": threat.get("agent_analysis"),
                "source_trace": threat.get("source_trace")}
    items = [
        ("review", "general_documentation", "cyberplexity-report.json", "application/json", report_bytes),
        ("registry", "general_documentation", "cyberplexity-registry.json", "application/json", json.dumps(registry, ensure_ascii=False).encode()),
    ]
    specs = review.get("api_specs") or {}
    if specs.get("files"):
        items.append(("api_specs", "api_documentation", "cyberplexity-api-specs.json", "application/json",
                      json.dumps(specs, ensure_ascii=False).encode()))
    if source_data is not None:
        items.append(("source", "source_archive", "cyberplexity-source.zip", "application/zip", source_data))
    return items


def campaign_focus(report):
    """Keep later source-wave leads in the engagement prompt as unconfirmed tests."""
    leads = source_campaign_leads(report.get("security_review") or {})
    if not leads:
        return ""
    def one_line(value, limit):
        return " ".join(str(value or "").split())[:limit]
    lines = ["Later source-wave leads (unconfirmed; validate in the authorized scope and record exact Cyberplexity IDs):"]
    for lead in leads[:20]:
        lines.append(f"- {one_line(lead.get('id'), 80)}: {one_line(lead.get('title'), 220)}. "
            f"Suggested check: {one_line(lead.get('next_test'), 500)}")
    if len(leads) > 20:
        lines.append(f"- {len(leads)-20} further leads are in the attached registry and full report.")
    return "\n".join(lines)[:6000]


def multipart(filename, content_type, data):
    boundary = "cyberplexity-" + uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            f"Content-Type: {content_type}\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return f"multipart/form-data; boundary={boundary}", body


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", help="Breachloom origin; defaults to BREACHLOOM_API_URL")
    parser.add_argument("--env-file", type=pathlib.Path, default=pathlib.Path(".env"))
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--payload", type=pathlib.Path, help="Generated --breachloom-context JSON")
    parser.add_argument("--report", type=pathlib.Path, help="Cyberplexity JSON report")
    parser.add_argument("--workflow-type", choices=("pentest", "project_validation", "project_retest", "finding_triage", "project_refinement"),
                        help="Breachloom workflow; overrides workflow_type in --payload")
    parser.add_argument("--discover", action="store_true", help="Read documented scope versions and approved targets")
    parser.add_argument("--credential-set-id", action="append", default=[], help="Existing Breachloom testing identity UUID (repeatable)")
    parser.add_argument("--focus-file", type=pathlib.Path, help="Reviewed engagement focus and triage notes, UTF-8 text up to 8 KiB")
    parser.add_argument("--reuse-artifact-id", action="append", default=[], metavar="NAME=UUID",
                        help="Reuse an artifact uploaded by an earlier attempt (review, registry, api_specs, source)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--source-dir", type=pathlib.Path, help="Optionally package this checkout as a source archive")
    source.add_argument("--source-archive", type=pathlib.Path, help="Optionally upload a prepared source ZIP")
    parser.add_argument("--submit", action="store_true", help="Upload artifacts and launch the audit")
    args = parser.parse_args(argv)
    load_config(args.env_file)
    base_url = args.base_url or os.environ.get("BREACHLOOM_API_URL")
    if not base_url:
        parser.error("--base-url or BREACHLOOM_API_URL is required")
    uuid.UUID(args.project_id)
    if args.discover:
        key = token()
        if not key:
            parser.error("BREACHLOOM_TOKEN or BREACHLOOM_API_KEY is required with --discover")
        print(json.dumps(discover_project(base_url, args.project_id, key), indent=2))
        return
    if not args.payload or not args.report:
        parser.error("--payload and --report are required unless --discover is used")
    payload = json.loads(args.payload.read_text())
    if args.workflow_type:
        payload["workflow_type"] = args.workflow_type
    workflow_type = payload.get("workflow_type", "pentest")
    if workflow_type not in ("pentest", "project_validation", "project_retest", "finding_triage", "project_refinement"):
        parser.error("unsupported workflow_type in --payload")
    if (workflow_type == "finding_triage") != bool(payload.get("finding_import_id")):
        parser.error("finding_triage requires finding_import_id; other workflows must omit it")
    payload["workflow_type"] = workflow_type
    report_bytes = args.report.read_bytes()
    report = json.loads(report_bytes)
    if report.get("schema_version") is None or "security_scanners" not in report or "security_review" not in report:
        parser.error("--report must be a Cyberplexity review with scanner and security data")
    later_focus = campaign_focus(report)
    if later_focus:
        original = str(payload.get("testing_requirements") or "")
        payload["testing_requirements"] = original[:24000-len(later_focus)-2] + "\n\n" + later_focus
    scope_id = uuid.UUID(payload["scope_version_id"])
    primary = urllib.parse.urlsplit(str(payload["primary_url"]))
    if primary.scheme != "https" or not primary.hostname:
        parser.error("primary_url must be HTTPS")
    identities = list(dict.fromkeys([*payload.get("credential_set_ids", []), *args.credential_set_id]))
    for identity in identities:
        uuid.UUID(identity)
    payload["credential_set_ids"] = identities
    if args.focus_file:
        if args.focus_file.stat().st_size > 8192:
            parser.error("--focus-file exceeds 8 KiB")
        focus = args.focus_file.read_text(encoding="utf-8").strip()
        payload["testing_requirements"] = (str(payload.get("testing_requirements") or "") + "\n\nReviewed focus notes:\n" + focus)[:24000]
    source_data = source_bytes(args.source_dir, args.source_archive)
    items = artifacts(report, report_bytes, source_data)
    reused = {}
    available = {name for name, _, _, _, _ in items}
    for entry in args.reuse_artifact_id:
        if "=" not in entry:
            parser.error("--reuse-artifact-id must be NAME=UUID")
        name, artifact_id = entry.split("=", 1)
        if name not in available or name in reused:
            parser.error("--reuse-artifact-id has an unknown or repeated name")
        uuid.UUID(artifact_id)
        reused[name] = artifact_id
    if not args.submit:
        scanner_runs = ((report.get("security_review") or {}).get("scanner_triage") or {}).get("runs") or []
        print(json.dumps({"ready": scope_id.int != 0, "project_id": args.project_id,
                          "workflow_type": workflow_type,
                          "scope_version_id": payload["scope_version_id"],
                          "primary_url": payload["primary_url"],
                          "credential_set_ids": identities, "reused_artifacts": reused,
                          "artifacts": [{"name": name, "kind": kind, "bytes": len(data)} for name, kind, _, _, data in items],
                          "scanner_findings": report["security_scanners"]["count"],
                          "external_scanner_runs": len(scanner_runs),
                          "raw_external_scanner_alerts": sum(row.get("raw_alerts", 0) or 0
                              for row in scanner_runs if isinstance(row, dict))}, indent=2))
        return
    if scope_id.int == 0:
        parser.error("the placeholder scope version ID cannot be submitted")
    key = token()
    if not key:
        parser.error("BREACHLOOM_TOKEN or BREACHLOOM_API_KEY is required with --submit")
    base = base_url.rstrip("/") + f"/api/v1/projects/{args.project_id}"
    uploaded = dict(reused)
    for name, kind, filename, content_type, data in items:
        if name in reused:
            continue
        media, body = multipart(filename, content_type, data)
        artifact = request(base + f"/artifacts?kind={kind}", key, media, body)
        uploaded[name] = artifact["id"]
    payload["upload_artifact_ids"] = list(dict.fromkeys([*payload.get("upload_artifact_ids", []), *uploaded.values()]))
    audit = request(base + "/audits", key, "application/json", json.dumps(payload).encode())
    print(json.dumps({"artifacts": uploaded, "audit_id": audit["id"],
                      "status": audit.get("status")}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile) as exc:
        print(f"breachloom: {exc}", file=sys.stderr)
        sys.exit(2)
