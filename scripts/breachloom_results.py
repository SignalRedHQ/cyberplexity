#!/usr/bin/env python3
"""Export a Breachloom audit's finding states with explicit Cyberplexity ID links."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_FINDINGS = 100


def get_json(url, token):
    req = urllib.request.Request(url, method="GET", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json",
        "User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = exc.read(1000).decode("utf-8", "replace")
        raise RuntimeError(f"Breachloom returned HTTP {exc.code}: {detail}") from exc
    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("Breachloom response exceeds 10 MB")
    return json.loads(data)


def known_ids(report):
    review = report.get("security_review") or {}
    cases = (review.get("threat_model") or {}).get("audit_cases") or []
    return ({case["id"] for case in cases if isinstance(case.get("id"), str)},
            {finding["id"] for finding in review.get("findings", []) if isinstance(finding.get("id"), str)})


def explicit_ids(attributes, plural, singular, known):
    raw = attributes.get(plural, attributes.get(singular, []))
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return [], []
    values = list(dict.fromkeys(value for value in raw if isinstance(value, str)))
    return [value for value in values if value in known], [value for value in values if value not in known]


def import_rows(source):
    """Parse the uploaded import source: a JSON array, one JSON object, or JSONL."""
    try:
        parsed = json.loads(source)
    except ValueError:
        parsed = [json.loads(line) for line in source.splitlines() if line.strip()]
    rows = parsed if isinstance(parsed, list) else [parsed]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("finding import source rows must be JSON objects")
    return rows


def imported_finding_links(base, import_id, source_file, audit_id, token, fetch):
    """Resolve links through the applied import receipt, never by title similarity."""
    source = source_file.read_bytes()
    receipt = fetch(base + f"/finding-imports/{uuid.UUID(import_id)}", token)
    if receipt.get("audit_run_id") != audit_id or receipt.get("status") != "applied":
        raise ValueError("finding import is not applied to the selected audit")
    if receipt.get("source_sha256") != hashlib.sha256(source).hexdigest():
        raise ValueError("finding import source hash does not match the local file")
    rows = import_rows(source)
    by_id = {}
    for row in rows:
        if isinstance(row.get("id"), str):
            by_id.setdefault(row["id"], []).append(row)
    links = {}
    for candidate in receipt.get("candidates") or []:
        finding_id = candidate.get("finding_id")
        source_key = candidate.get("source_key")
        if not finding_id or not isinstance(source_key, str):
            continue
        if source_key.startswith("row-"):
            try:
                row_number = int(source_key[4:])
            except ValueError:
                raise ValueError("finding import contains an invalid row reference")
            if not 1 <= row_number <= len(rows):
                raise ValueError("finding import contains an invalid row reference")
            source_row = rows[row_number - 1]
        else:
            # The receipt may key a candidate by the row's own exact ID.
            matches = by_id.get(source_key, [])
            if len(matches) != 1:
                raise ValueError("finding import contains an invalid row reference")
            source_row = matches[0]
        attributes = source_row.get("attributes") or {}
        if not attributes and isinstance(source_row.get("id"), str):
            # Rows without attributes carry the Cyberplexity finding ID as their ID.
            attributes = {"cyberplexity_signal_ids": [source_row["id"]]}
        links[str(uuid.UUID(finding_id))] = attributes
    return links


def verdict_reason(detail):
    if detail.get("status") in ("proposed", "validating"):
        for event in detail.get("history") or []:
            if event.get("action") == "validation_inconclusive":
                return (event.get("rationale") or "Independent validation was inconclusive.")[:2000]
    for event in detail.get("history") or []:
        if event.get("action") == "validated":
            reason = event.get("rationale") or ""
            if reason and len(reason) <= 2000 and not reason.startswith("Uploaded unvalidated finding"):
                return reason
    return None


def collect(base_url, project_id, audit_id, report, token, fetch=get_json,
            import_id=None, source_jsonl=None, related_hosts=None):
    base = base_url.rstrip("/") + f"/api/v1/projects/{project_id}"
    audits = fetch(base + "/audits", token)
    if not isinstance(audits, list):
        raise ValueError("Breachloom audits response is not a list")
    audit = next((row for row in audits if row.get("id") == audit_id), None)
    if audit is None:
        raise ValueError("audit was not found in this project's visible audits")
    url = base + "/findings?" + urllib.parse.urlencode({"audit_run_id": audit_id})
    project_summaries = fetch(url, token)
    if not isinstance(project_summaries, list):
        raise ValueError("Breachloom findings response is not a list")
    # The deployed API may return project-wide rows despite audit_run_id.
    # Filter locally before applying the export cap and fetching details.
    summaries = [row for row in project_summaries if row.get("audit_run_id") in (None, audit_id)]
    case_ids, signal_ids = known_ids(report)
    import_links = imported_finding_links(base, import_id, source_jsonl, audit_id, token, fetch) if import_id else {}
    # The findings list can omit states such as duplicate. The applied receipt
    # names every materialized finding, so add the ones the list left out.
    listed = {row.get("id") for row in summaries}
    summaries += [{"id": finding_id} for finding_id in import_links if finding_id not in listed]
    rows = []
    unknown = []
    for summary in summaries[:MAX_FINDINGS]:
        finding_id = str(uuid.UUID(summary["id"]))
        detail = fetch(base + f"/findings/{finding_id}", token)
        if detail.get("audit_run_id") != audit_id or detail.get("id") != finding_id:
            raise ValueError("finding detail does not belong to the selected audit")
        attributes = detail.get("attributes") or {}
        linked_cases, rejected_cases = explicit_ids(attributes, "cyberplexity_case_ids", "cyberplexity_case_id", case_ids)
        linked_signals, rejected_signals = explicit_ids(attributes, "cyberplexity_signal_ids", "cyberplexity_signal_id", signal_ids)
        link_basis = "explicit_finding_attributes" if linked_cases or linked_signals else "unlinked"
        if finding_id in import_links:
            imported = import_links[finding_id]
            import_cases, bad_cases = explicit_ids(imported, "cyberplexity_case_ids", "cyberplexity_case_id", case_ids)
            import_signals, bad_signals = explicit_ids(imported, "cyberplexity_signal_ids", "cyberplexity_signal_id", signal_ids)
            # Earlier imports used case_ids for source-audit findings. Their IDs
            # are exact report finding IDs, so classify them as signals here.
            import_signals = list(dict.fromkeys(import_signals + [value for value in bad_cases if value in signal_ids]))
            bad_cases = [value for value in bad_cases if value not in signal_ids]
            if (linked_cases and set(linked_cases) != set(import_cases)) or (linked_signals and set(linked_signals) != set(import_signals)):
                raise ValueError("finding attributes conflict with the exact import receipt")
            linked_cases, linked_signals = import_cases, import_signals
            rejected_cases += bad_cases
            rejected_signals += bad_signals
            link_basis = "exact_applied_import_receipt"
        unknown.extend(rejected_cases + rejected_signals)
        rows.append({"id": finding_id, "title": detail.get("title"),
                     "status": detail.get("status"), "severity": detail.get("severity"),
                     "confidence": detail.get("confidence"),
                     "description": detail.get("description"),
                     "verdict_reason": verdict_reason(detail),
                     "impact": detail.get("impact"),
                     "remediation": detail.get("remediation"),
                     "locations": detail.get("locations") or [],
                     "case_ids": linked_cases, "signal_ids": linked_signals,
                     "proof_present": bool(detail.get("proof_of_concept") or detail.get("evidence")),
                     "evidence_count": len(detail.get("evidence") or []),
                     "retest_count": len(detail.get("retests") or []),
                     "link_basis": link_basis})
    related = []
    hosts = set(related_hosts or [])
    if hosts:
        audit_by_id = {row.get("id"): row for row in audits}
        for summary in project_summaries:
            foreign_audit_id = summary.get("audit_run_id")
            if foreign_audit_id in (None, audit_id) or summary.get("status") != "confirmed":
                continue
            if len(related) >= MAX_FINDINGS:
                break
            finding_id = str(uuid.UUID(summary["id"]))
            detail = fetch(base + f"/findings/{finding_id}", token)
            if detail.get("id") != finding_id or detail.get("audit_run_id") != foreign_audit_id:
                raise ValueError("related finding detail does not match its audit")
            if detail.get("status") != "confirmed":
                continue
            affected = detail.get("affected_hosts") or []
            if not hosts.intersection(affected):
                continue
            related.append({"id": finding_id, "audit_id": foreign_audit_id,
                "audit_status": (audit_by_id.get(foreign_audit_id) or {}).get("status"),
                "title": detail.get("title"), "status": detail.get("status"),
                "severity": detail.get("severity"), "description": detail.get("description"),
                "impact": detail.get("impact"), "remediation": detail.get("remediation"),
                "affected_hosts": affected, "locations": detail.get("locations") or [],
                "evidence_reference_count": len(detail.get("evidence_references") or []),
                "link_basis": "same_project_and_exact_affected_host"})
    return {"schema_version": "breachloom-validation-v1",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "project_id": project_id, "audit_id": audit_id,
            "audit_status": audit.get("status"),
            "terminal_reason": audit.get("terminal_reason"),
            "audit_outcome": (audit.get("execution_verdict") or {}).get("outcome"),
            "audit_limitations": (audit.get("execution_verdict") or {}).get("limitations") or [],
            "source": "breachloom_normal_api", "state": "source_reported",
            "partial": audit.get("status") != "completed" or len(summaries) > MAX_FINDINGS,
            "truncated": len(summaries) > MAX_FINDINGS,
            "finding_count_reported": len(summaries), "findings": rows,
            "related_project_findings": related,
            "unlinked_findings": sum(not row["case_ids"] and not row["signal_ids"] for row in rows),
            "unknown_source_ids": sorted(set(unknown)),
            "limitations": ["Finding status is reported by Breachloom; Cyberplexity did not independently reproduce it.",
                            "Only exact Cyberplexity IDs in finding attributes or a hash-verified applied import receipt are linked. Similar titles or URLs are not matched."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", help="Breachloom origin; defaults to BREACHLOOM_API_URL")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--audit-id", required=True)
    parser.add_argument("--report", required=True, type=Path, help="Original Cyberplexity report whose IDs were sent to Breachloom")
    parser.add_argument("--finding-import-id", help="Applied Breachloom finding-import UUID")
    parser.add_argument("--finding-import-source", type=Path, help="Exact local JSONL/JSON uploaded for the finding import")
    parser.add_argument("--related-host", action="append", help="Include confirmed findings from other project audits that name this exact host")
    parser.add_argument("--output", required=True, type=Path, help="New local JSON output file")
    args = parser.parse_args(argv)
    if bool(args.finding_import_id) != bool(args.finding_import_source):
        parser.error("--finding-import-id and --finding-import-source must be provided together")
    import breachloom
    breachloom.load_config(args.env_file)
    base_url = args.base_url or os.environ.get("BREACHLOOM_API_URL")
    if not base_url:
        parser.error("--base-url or BREACHLOOM_API_URL is required")
    project_id = str(uuid.UUID(args.project_id))
    audit_id = str(uuid.UUID(args.audit_id))
    token = breachloom.token()
    if not token:
        parser.error("BREACHLOOM_TOKEN or BREACHLOOM_API_KEY is required")
    report = json.loads(args.report.read_text())
    if report.get("schema_version") is None or "security_review" not in report:
        parser.error("--report must be a Cyberplexity review")
    result = collect(base_url, project_id, audit_id, report, token,
                     import_id=args.finding_import_id, source_jsonl=args.finding_import_source,
                     related_hosts=args.related_host)
    with args.output.open("x") as output:
        json.dump(result, output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(json.dumps({"output": str(args.output), "audit_status": result["audit_status"],
                      "findings": len(result["findings"]), "unlinked": result["unlinked_findings"]}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"breachloom-results: {exc}", file=sys.stderr)
        sys.exit(2)
