#!/usr/bin/env python3
"""Run durable, repeatable Perplexity source-audit waves over a Cyberplexity baseline.

One process may run for a bounded time or indefinitely. State is saved after each
area. The source snapshot is pinned; changed code requires a fresh campaign.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from types import SimpleNamespace
import sys
import time

import audit_context
import deep_audit
import spend
import supply_chain_review

UNANSWERED = ("failed", "stopped_by_budget")
MIN_AREA_REQUESTS = 4  # fewer cannot finish one tool loop and its challenge
SKIP_AREA_BELOW = 1.0
# Verdicts that stand: a rediscovery of one of these is a duplicate.
FINAL_VERDICTS = {"source_supported_candidate", "rejected_as_documented_design", "rejected_on_final_review",
    "unresolved_on_final_review", "documented_by_design"}
# Verdicts from a single challenge. One reviewer can be wrong, so a rediscovery gets one more
# challenge before the verdict stands; a candidate that was never judged is always challenged.
SINGLE_VERDICTS = {"rejected_by_source_challenge", "unresolved_after_challenge", "design_intent_conflict"}


def stands(case, state):
    """True when a recorded candidate should make a rediscovery a duplicate."""
    if case.get("state") in FINAL_VERDICTS:
        return True
    if case.get("state") not in SINGLE_VERDICTS:
        return False
    judged = sum(row.get("id") == case.get("id") and (row.get("case") or {}).get("state") in SINGLE_VERDICTS | FINAL_VERDICTS
        for row in state.get("candidate_history", []))
    # A rediscovery may be worded differently and so carry a new id. The second look is therefore
    # offered for exactly one wave after the verdict, whatever id the rediscovery arrives under.
    offered = state.get("rejudge_offered", {}).get(case.get("id"))
    return judged >= 2 or (offered is not None and state.get("wave", 0) > offered + 1)


def offer_rejudgement(state, toolkit):
    """Let the next wave re-challenge what a single reviewer rejected or left open, once."""
    offered = state.setdefault("rejudge_offered", {})
    for family in ("unresolved_hypotheses", "rejected_candidates"):
        for case in state[family]:
            if case.get("state") in SINGLE_VERDICTS and case.get("id") not in offered:
                offered[case["id"]] = state.get("wave", 0)
                toolkit.forget(case)
LANGUAGES = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".go": "go", ".java": "java", ".rs": "rust", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".sol": "solidity",
    ".cairo": "cairo"}

LENSES = (
    "authentication, authorization, tenant and object ownership boundaries",
    "untrusted inputs through parsers, URLs, files, commands and network sinks",
    "state transitions, idempotency, rollback, transaction boundaries and races",
    "secrets, credentials, signing, session lifecycle and trust delegation",
    "business invariants: money, balances, rewards, quotas, payouts and precision where applicable",
    "cross-service flows, asynchronous jobs, webhooks, callbacks and deployment assumptions",
)
LENS_KEYS = ("auth", "input", "state", "secrets", "business", "cross_service")


def review_lens(lens):
    """The focus given to one area review. CYBERPLEXITY_LENS_MODE=all asks every review to
    cover all six lenses (the wave's lens is only its starting point), instead of one lens
    per wave. It is an experiment until the cost/recall tradeoff is measured."""
    mode = str(os.environ.get("CYBERPLEXITY_LENS_MODE") or "").strip().lower()
    if mode in ("all", "1", "true", "yes"):
        return ("cover all of these security lenses in this review, starting where this wave's lens points: "
            + "; ".join(LENSES))
    return lens


LENS_TERMS = (
    ("auth", "authorization", "permission", "rbac", "tenant", "ownership", "role"),
    ("input", "ssrf", "injection", "parser", "upload", "file", "url", "command", "deserialization"),
    ("race", "transaction", "idempotency", "rollback", "state transition", "concurrency"),
    ("secret", "credential", "signing", "session", "token", "key management"),
    ("payout", "balance", "reward", "economic", "wallet", "billing", "money", "precision"),
    ("webhook", "callback", "async", "queue", "job", "cross-service", "deployment"),
)
LENS_AREA_TERMS = (
    ("auth", "identity", "user", "role", "permission", "tenant", "access"),
    ("route", "api", "handler", "parser", "upload", "proxy", "http", "file"),
    ("state", "transaction", "store", "db", "database", "queue", "job", "ledger"),
    ("secret", "auth", "session", "token", "key", "credential"),
    ("payment", "wallet", "billing", "quota", "reward", "settlement", "payout", "balance"),
    ("webhook", "callback", "queue", "job", "integration", "client", "http", "service"),
)
GENERIC_PATH_TERMS = {"src", "lib", "app", "apps", "backend", "frontend", "internal", "platform",
    "service", "services", "module", "modules", "pkg", "packages", "code", "source", "project"}


def lens_order(brief, initial_lens=None):
    if initial_lens:
        selected = LENS_KEYS.index(initial_lens)
    else:
        scores = [sum(bool(re.search(r"(?<![a-z])" + re.escape(term) + r"(?![a-z])", brief.lower()))
            for term in terms) for terms in LENS_TERMS]
        selected = max(range(len(scores)), key=lambda index: scores[index]) if max(scores) else 0
    return [selected] + [index for index in range(len(LENSES)) if index != selected]


def recover_interrupted_wave(state):
    if state.get("status") == "in_progress":
        state["wave"] = max(0, state["wave"] - 1)
        state["status"] = "interrupted_wave_recovered"


def atomic_json(path, value, indent=2):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + f".{os.getpid()}.tmp")
    with temp.open("w", encoding="utf-8") as stream:
        os.chmod(temp, 0o600)
        json.dump(value, stream, ensure_ascii=False, indent=indent,
            separators=(",", ":") if indent is None else None)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def source_digest(root, paths):
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.encode() + b"\0")
        try:
            digest.update((root / path).read_bytes())
        except OSError:
            digest.update(b"[unreadable]")
    return digest.hexdigest()


def area_relevance(area, brief, lens_index=None):
    path_terms = set(re.findall(r"[a-z0-9]+", area["prefix"].lower())) - GENERIC_PATH_TERMS
    path_terms |= {term[:-1] for term in path_terms if term.endswith("s") and len(term) > 4}
    brief_terms = set(re.findall(r"[a-z0-9]+", brief.lower())) - GENERIC_PATH_TERMS
    brief_terms |= {term[:-1] for term in brief_terms if term.endswith("s") and len(term) > 4}
    lens_terms = set(LENS_AREA_TERMS[lens_index]) if lens_index is not None else set()
    if "semantic_score" in area or "decision_score" in area:
        # Ranked from evidence (Embeddings, Semgrep, scanners, Decisions): path words only nudge it.
        return (0, 0, area["priority_score"] + 40 * len(path_terms & brief_terms) + 20 * len(path_terms & lens_terms))
    return (len(path_terms & brief_terms), len(path_terms & lens_terms), area["priority_score"])


def low_value_revisits(ranked, visited_prefixes, wanted):
    """Area prefixes the Decider scored very unlikely to hold a flaw, to drop from this wave — but
    only once they have already had an audit pass. Skipping a whole area's first pass is
    under-sampling (the Decider can be wrong, and an unseen area is the cheapest coverage left); a
    low score only justifies not revisiting it. A focused (wanted) area is never dropped."""
    return [area["prefix"] for area in ranked
        if area.get("decision_score", 9) < SKIP_AREA_BELOW
        and not wanted(area["prefix"]) and area["prefix"] in visited_prefixes]


def schedule(areas, history, count, wave, brief="", lens_index=None, focus_prefix=()):
    def focused(area):
        prefix = area["prefix"]
        return int(any(prefix == focus or prefix.startswith(focus.rstrip("/") + "/")
            for focus in focus_prefix))
    if focus_prefix:
        areas = [area for area in areas if focused(area)]
    attempts = Counter(row["prefix"] for row in history)
    history = [row for row in history if row.get("state") not in UNANSWERED]  # an area that never answered is still unseen
    visits = Counter(row["prefix"] for row in history)
    unseen = [area for area in areas if not visits[area["prefix"]]]
    unseen.sort(key=lambda area: (-focused(area), attempts[area["prefix"]],
        *(-value for value in area_relevance(area, brief, lens_index))))
    recent = {area["prefix"]: [row for row in history if row["prefix"] == area["prefix"]][-1]
              for area in areas if visits[area["prefix"]]}
    revisits = sorted((area for area in areas if visits[area["prefix"]]),
        key=lambda area: (-focused(area), visits[area["prefix"]],
            *(-value for value in area_relevance(area, brief, lens_index)),
            -len(recent.get(area["prefix"], {}).get("gaps", [])), area["prefix"]))
    if focus_prefix and count == 1:
        # A focused one-area wave is an explicit revisit request, regardless of
        # the ordinary odd/even unseen-versus-revisit cadence.
        # An exact area request wins over previously visited descendants.
        # Otherwise a focus on `src/services` may silently audit
        # `src/services/auth` instead of the requested parent area.
        for focus in focus_prefix:
            exact = next((area for area in areas if area["prefix"] == focus), None)
            if exact is not None:
                return [exact]
        selected = [area for area in revisits if focused(area)] + [area for area in unseen if focused(area)]
        if selected:
            return selected[:1]
    if not revisits or wave == 1:
        return unseen[:count]
    if any("decision_score" in area or "semantic_score" in area for area in areas):
        # Areas ranked from evidence: an unseen area is worth more than a second look at a seen one.
        # Measured on two large campaigns, revisits took 28% of area passes and gave none of the
        # final findings. Revisit only when the unseen areas cannot fill the wave.
        return (unseen + revisits)[:count]
    if wave == 2 and brief:
        relevant_unseen = [area for area in unseen if focused(area) or "decision_score" in area
            or "semantic_score" in area or any(area_relevance(area, brief, lens_index)[:2])]
        chosen = [area for area in revisits if focused(area)][:count]
        chosen.extend(area for area in relevant_unseen if len(chosen) < max(1, count // 2)
            or not chosen)
        present = {area["prefix"] for area in chosen}
        chosen.extend(area for area in revisits if area["prefix"] not in present and len(chosen) < count)
        if len(chosen) < count:
            present = {area["prefix"] for area in chosen}
            chosen.extend(area for area in unseen if area["prefix"] not in present)
        return chosen[:count]
    revisit_slots = 1 if count > 1 else int(wave % 2 == 0)
    if count >= 4:
        revisit_slots = max(1, count // (2 if wave == 2 else 4))
    chosen = unseen[:count-revisit_slots]
    chosen.extend(revisits[:count-len(chosen)])
    if len(chosen) < count:
        present = {area["prefix"] for area in chosen}
        chosen.extend(area for area in unseen if area["prefix"] not in present)
        chosen = chosen[:count]
    return chosen


def recorded_line_count(areas):
    """Count the union of recorded reads without expanding ranges into line sets."""
    by_path = {}
    for area in areas:
        for path, spans in (area.get("tool_summary", {}).get("read_spans") or {}).items():
            for span in spans:
                if (isinstance(span, (list, tuple)) and len(span) == 2
                        and all(type(n) is int for n in span) and 1 <= span[0] <= span[1]):
                    by_path.setdefault(path, []).append(span)
    total = 0
    for spans in by_path.values():
        end = 0
        # JSON gives the spans back as lists while a live pass records tuples; sort the
        # pairs as tuples so a resumed campaign does not compare the two types.
        for first, last in sorted((span[0], span[1]) for span in spans):
            total += max(0, last - max(end, first - 1))
            end = max(end, last)
    return total


def record_wave_progress(state, before_areas, before_cases, eligible):
    """Track first passes separately from files read through another area's review.

    A failed pass is an attempt, not coverage. Once every eligible area has
    been attempted, repeated failures may still trigger the no-progress pause.
    Time, spend, request and wave limits remain independent stop conditions.
    """
    before = state["areas"][:before_areas]
    previous_reads = {p for row in before for p in row.get("tool_summary", {}).get("read_paths", [])}
    reads = {p for row in state["areas"] for p in row.get("tool_summary", {}).get("read_paths", [])}
    previous_passes = {row["prefix"] for row in before if row.get("state") not in UNANSWERED}
    passes = {row["prefix"] for row in state["areas"] if row.get("state") not in UNANSWERED}
    attempted = {row["prefix"] for row in state["areas"]}
    remaining = [area["prefix"] for area in eligible if area["prefix"] not in attempted]
    progress = {"new_source_files": len(reads - previous_reads),
        "new_source_lines": recorded_line_count(state["areas"]) - recorded_line_count(before),
        "new_source_candidates": max(0, len(state["source_supported_candidates"]) - before_cases),
        "new_area_passes": len(passes - previous_passes)}
    state["last_wave_progress"] = progress
    state["stagnant_waves"] = 0 if any(progress.values()) or remaining else state.get("stagnant_waves", 0) + 1


def merge_unique(existing, incoming):
    seen = {row.get("id") for row in existing}
    for row in incoming:
        if row.get("id") not in seen:
            existing.append(row)
            seen.add(row.get("id"))


def record_candidate_review(state, case, disposition):
    """Keep one current disposition per candidate while retaining every review."""
    families = ("source_supported_candidates", "unresolved_hypotheses", "rejected_candidates")
    if disposition not in families or not case.get("id"):
        raise ValueError("Invalid candidate review disposition or ID")
    identifier = case["id"]
    state.setdefault("candidate_history", []).append({
        "id": identifier, "disposition": disposition, "case": deepcopy(case)})
    decisive = ("source_supported_candidates", "rejected_candidates")
    if disposition == "unresolved_hypotheses":
        prior = next((row for family in decisive for row in state.get(family, [])
            if row.get("id") == identifier), None)
        if prior is not None:
            prior["latest_inconclusive_review"] = {
                "state": case.get("state"), "verification": deepcopy(case.get("verification"))}
            return
    for family in families:
        state.setdefault(family, [])[:] = [row for row in state[family]
            if row.get("id") != identifier]
    state[disposition].append(case)


def merge_area(state, finished, lens):
    """Fold one finished area into the campaign. False means a budget stopped it."""
    future, area = finished
    try:
        result = future.result()
    except deep_audit.BudgetStop as exc:
        state["status"] = "paused_" + str(exc).lower().replace(" ", "_")
        return False
    except Exception as exc:  # one area's failure, whatever it is, must not take the wave down
        state["errors"].append(f"{area['prefix']}: {type(exc).__name__}: {exc}")
        state["areas"].append({"prefix": area["prefix"], "state": "failed", "gaps": [str(exc)],
            "tool_summary": {"read_paths": []}, "wave": state["wave"], "lens": lens})
        return True
    for record in result["areas"]:
        record["wave"] = state["wave"]
        record["lens"] = lens
        # Why this area was chosen, so the ranking can be checked against what it found.
        record.update({key: area[key] for key in ("priority_score", "decision_score", "semantic_score",
            "pattern_leads", "scanner_leads", "dependency_leads", "historical_fix_leads") if key in area})
        state["areas"].append(record)
    for key in ("source_supported_candidates", "unresolved_hypotheses", "rejected_candidates"):
        for case in result[key]:
            # A later verdict replaces an earlier inconclusive one; an ID never sits in two families.
            record_candidate_review(state, case, key)
    state["api_events"].extend(result["api_events"])
    state["errors"].extend(result["errors"])
    if not state["status"].startswith("paused_"):
        state["status"] = "in_progress"
    return True


FINAL_GROUP = 3


def final_review(args, state, toolkit, root, paths, deadline, requests_left=None):
    """Give every supported candidate a last significance review before it is reported.

    Candidates go three to a request. One whose review could not run, or was missing from the
    answer, is left waiting for the next invocation.
    """
    waiting = [case for case in state["source_supported_candidates"] if "final_review" not in case]
    if not waiting or time.monotonic() >= deadline or requests_left == 0:
        return
    agent = deep_audit.Agent(os.environ.get("PERPLEXITY_API_KEY", ""),
        getattr(args, "final_model", None) or args.model, deadline, requests_left or 0,
        getattr(toolkit, "spend_limit", None))
    agent.trim_history = getattr(args, "trim_history", False)
    lookup = getattr(toolkit, "publicity", None)
    if lookup:
        # Only candidates that survived the challenge are looked up on the public web and in the tracker.
        for case in waiting:
            try:
                lookup(case)
            except Exception as exc:  # a lookup that fails must not block the review
                state.setdefault("errors", []).append(f"Public lookup for {case.get('id')} failed: {type(exc).__name__}: {exc}")
    groups = [waiting[start:start + FINAL_GROUP] for start in range(0, len(waiting), FINAL_GROUP)]
    def review(group):
        try:
            return group, deep_audit.final_review(group, agent, toolkit, root, paths), None
        except Exception as exc:  # a budget stop or a malformed answer: try again next time
            return group, {}, f"{type(exc).__name__}: {exc}"
    with ThreadPoolExecutor(max_workers=max(1, min(getattr(args, "parallel_areas", 1), len(groups)))) as pool:
        for group, answers, problem in pool.map(review, groups):
            for case in group:
                if case.get("id") not in answers:
                    state.setdefault("errors", []).append(
                        f"Final review of {case.get('id')} did not complete: {problem or 'no verdict returned'}")
                    continue
                verdict, refs, reads = answers[case["id"]]
                shown = getattr(toolkit, "reference_was_shown", None)
                check = (lambda reference, case=case: shown(reference, case)) if shown and "docs" in getattr(toolkit, "features", ()) else None
                family, outcome = deep_audit.disposition(verdict, refs, check)
                if verdict.get("verdict") == "supported" and refs and outcome == "unresolved_after_challenge":
                    family = "source_supported_candidates"  # one grounded quote is enough to uphold an earlier verdict
                case["final_review"] = {"verdict": verdict.get("verdict", "unresolved"),
                    "reason": deep_audit.trimmed(verdict.get("reason"), 900), "design_intent": verdict.get("design_intent"),
                    "design_reference": deep_audit.trimmed(verdict.get("design_reference"), 200),
                    "references": refs, "tool_summary": reads}
                if family == "source_supported_candidates":
                    continue
                # Moved by hand: record_candidate_review deliberately never demotes a decided candidate.
                case["state"] = "rejected_on_final_review" if family == "rejected_candidates" else "unresolved_on_final_review"
                state["source_supported_candidates"][:] = [row for row in state["source_supported_candidates"] if row is not case]
                state[family].append(case)
                state.setdefault("candidate_history", []).append({"id": case.get("id"), "disposition": family,
                    "case": {"state": case["state"], "final_review": case["final_review"]}})
    state["api_events"].extend(agent.events)


def impact_sentence(impact):
    """One plain sentence on what the Perplexity context tools did in this campaign."""
    if not impact["features"]:
        return ""
    parts = []
    if impact["supported_using_semantic_search"]:
        parts.append(f"{impact['supported_using_semantic_search']} supported candidates used Embeddings code search")
    if impact["supported_using_public_research"]:
        parts.append(f"{impact['supported_using_public_research']} used Search and Context research")
    if impact["supported_using_agent_semgrep"]:
        parts.append(f"{impact['supported_using_agent_semgrep']} used an Agent-written Semgrep pattern")
    if impact["candidates_screened_by_decisions"]:
        parts.append(f"Decisions screened out {impact['candidates_screened_by_decisions']} weak candidates before a challenge "
            f"(about ${impact['estimated_challenge_usd_avoided']:.2f} avoided)")
    if impact["duplicates_dropped_by_embeddings"]:
        parts.append(f"{impact['duplicates_dropped_by_embeddings']} duplicates were dropped")
    if impact["cache_read_share"]:
        parts.append(f"{impact['cache_read_share']:.0%} of input tokens were cache reads")
    cost = (f"Source-audit spend ${impact['spend_usd']:.2f}"
        + (f", ${impact['usd_per_supported_candidate']:.2f} per supported candidate" if impact["usd_per_supported_candidate"] else ""))
    return cost + ("; " + "; ".join(parts) if parts else "") + ". "


def completeness_ledger(review):
    """One at-a-glance verdict over every coverage dimension that ran, so a reader sees what remains
    without reconstructing it from scattered blocks. A dimension appears only when its review ran."""
    coverage = review.get("coverage", {})
    dims = {}
    src = coverage.get("perplexity_source_audit") or {}
    if src:
        dims["source_audit"] = ("complete" if src.get("areas_discovered")
            and not src.get("untouched_areas") else "partial")
    scan = coverage.get("scanner_findings")
    if scan is not None:
        dims["scanner_findings"] = "complete" if scan.get("complete") else "partial"
    equiv = coverage.get("cross_project_equivalence")
    if equiv is not None:
        dims["cross_project_equivalence"] = "complete" if equiv.get("assessments") else "partial"
    issues = coverage.get("tracker_issue_leads")
    if issues is not None:
        dims["tracker_issue_leads"] = ("complete"
            if issues.get("reviewed", 0) >= issues.get("surfaced", 0) else "partial")
    advisories = coverage.get("security_advisory_leads")
    if advisories is not None:
        dims["security_advisory_leads"] = ("complete"
            if advisories.get("reviewed", 0) >= advisories.get("surfaced", 0) else "partial")
    novelty = coverage.get("candidate_novelty")
    if novelty is not None:
        dims["candidate_novelty"] = ("complete"
            if novelty.get("novelty_checked", 0) >= novelty.get("supported", 0) else "partial")
    hist = coverage.get("historical_fix_review")
    if hist is not None:
        total = hist.get("fixes_in_current_source") or 0
        dims["historical_fix_review"] = ("complete" if hist.get("state") == "complete"
            and hist.get("fixes_source_reviewed", 0) >= total
            and hist.get("fixes_both_checks_complete", 0) >= total else "partial")
    dep = coverage.get("dependency_review")
    if dep is not None:
        dims["dependency_review"] = ("complete" if dep.get("state") in ("complete", "no_supported_manifests")
            and not dep.get("unparsed_lockfiles") and not dep.get("unparsed_lockfiles_truncated")
            and not dep.get("advisory_details_omitted") and not dep.get("advisory_details_failed") else "partial")
    open_actions = len(review.get("next_actions") or [])
    overall = ("complete" if dims and open_actions == 0
        and all(status == "complete" for status in dims.values()) else "incomplete")
    return {"dimensions": dims, "open_actions": open_actions, "overall": overall}


def add_supply_coverage(review, state):
    """Project recorded evidence without inferring line reads from file names."""
    # Every imported scanner finding is classified by the decider; record that each was processed.
    triage = state.get("scanner_triage") or {}
    priority = triage.get("priority_by_id") or {}

    def disposition(score):
        return ("likely_false_positive" if score < 1 else "low" if score < 2
            else "needs_source_review" if score < 3 else "high_priority")

    if triage:
        for finding in review.get("findings") or []:
            if isinstance(finding, dict) and finding.get("id") in priority:
                finding["scanner_triage_priority"] = priority[finding["id"]]
                finding["scanner_triage_disposition"] = disposition(priority[finding["id"]])
        dispositions = Counter(disposition(score) for score in priority.values())
        review["coverage"]["scanner_findings"] = {"total": triage.get("total", 0),
            "triaged": triage.get("triaged", 0), "complete": triage.get("complete", False),
            "by_disposition": dict(dispositions),
            "high_priority": dispositions["high_priority"]}
        if not triage.get("complete") and triage.get("total"):
            review.setdefault("next_actions", []).append(
                f"{triage.get('total', 0) - triage.get('triaged', 0)} imported scanner finding(s) were not triaged by the decider; complete the scanner triage.")
    # Comparison records belong to source areas even when there is no dependency inventory.
    areas = state.get("areas") or []
    if any("equivalence_reviews" in area for area in areas):
        assessments = Counter()
        prefixes = set()
        for area in areas:
            for item in area.get("equivalence_reviews") or []:
                result = item.get("applies")
                assessments[result if result in ("equivalent_found", "not_applicable") else "unknown"] += 1
                if area.get("prefix"):
                    prefixes.add(area["prefix"])
        review["coverage"]["cross_project_equivalence"] = {
            "assessments": sum(assessments.values()),
            "equivalent_found": assessments["equivalent_found"],
            "not_applicable": assessments["not_applicable"],
            "unknown": assessments["unknown"],
            "areas_with_assessment": len(prefixes)}
        if not assessments:
            review.setdefault("next_actions", []).append(
                "No cross-project assessments were recorded. Comparison coverage is unknown.")

    # Reported tracker-issue leads are surfaced from the forge, independent of any dependency inventory.
    issue_leads = state.get("tracker_issue_leads") or []
    if issue_leads:
        reviewed = {lead["lead_id"] for area in areas for lead in area.get("lead_reviews") or []
            if lead.get("lead_id") and lead.get("state") == "source_reviewed"}
        surfaced = {lead["lead_id"] for lead in issue_leads if lead.get("lead_id")}
        checked = surfaced & reviewed
        review["coverage"]["tracker_issue_leads"] = {"surfaced": len(surfaced), "reviewed": len(checked)}
        if surfaced - checked:
            review.setdefault("next_actions", []).append(
                f"{len(surfaced - checked)} reported tracker issue(s) were not reviewed against the current source.")

    # Whether each supported candidate was checked against public sources and the tracker for novelty,
    # so an already-known issue is not reported as new. public_checked is True vacuously for a private
    # project (nothing public to check), so this only flags genuinely-unchecked candidates.
    supported = state.get("source_supported_candidates") or []
    if supported:
        checked = sum(1 for case in supported if (case.get("triage") or {}).get("public_checked"))
        review["coverage"]["candidate_novelty"] = {"supported": len(supported), "novelty_checked": checked}
        if checked < len(supported):
            review.setdefault("next_actions", []).append(
                f"{len(supported) - checked} supported candidate(s) were not novelty-checked against public "
                "sources and the tracker; some may already be publicly known.")

    advisory_leads = state.get("security_advisory_leads") or []
    if advisory_leads:
        reviewed = {lead["lead_id"] for area in areas for lead in area.get("lead_reviews") or []
            if lead.get("lead_id") and lead.get("state") == "source_reviewed"}
        surfaced = {lead["lead_id"] for lead in advisory_leads if lead.get("lead_id")}
        checked = surfaced & reviewed
        review["coverage"]["security_advisory_leads"] = {"surfaced": len(surfaced), "reviewed": len(checked)}
        if surfaced - checked:
            review.setdefault("next_actions", []).append(
                f"{len(surfaced - checked)} published security advisory(ies) were not re-checked for a complete fix in the current source.")

    supply = state.get("supply_chain_review") or {}
    if not supply:
        return
    dependency = supply.get("dependency_review") or {}
    history = supply.get("historical_fix_review") or {}
    # A commit can recur across areas and waves. Count each check once per commit,
    # including when the two checks were recorded in different passes.
    checks_by_id = {}
    for area in areas:
        for lead in area.get("lead_reviews") or []:
            if lead.get("lead_id") and lead.get("state") == "source_reviewed":
                checks = checks_by_id.setdefault(lead["lead_id"], set())
                if isinstance(lead.get("checks_completed"), list):
                    checks.update(item for item in lead["checks_completed"] if isinstance(item, str))
    reviewed_lead_ids = checks_by_id.keys()
    if history:
        historical_ids = {fix["commit"] for fix in history.get("fixes") or [] if fix.get("commit")}
        reviewed = historical_ids & reviewed_lead_ids
        patched = {key for key in reviewed if "patched_path_bypass" in checks_by_id[key]}
        similar = {key for key in reviewed if "similar_paths" in checks_by_id[key]}
        both = patched & similar
        review["coverage"]["historical_fix_review"] = {"state": history.get("state"),
            "matching_commits": history.get("matching_commits"), "truncated": history.get("truncated"),
            "fixes_in_current_source": len(historical_ids),
            "fixes_source_reviewed": len(reviewed),
            "fixes_bypass_checked": len(patched),
            "fixes_similar_paths_checked": len(similar),
            "fixes_both_checks_complete": len(both)}
        unreviewed = len(historical_ids - reviewed)
        if unreviewed > 0:
            review.setdefault("next_actions", []).append(
                f"{unreviewed} prior security fix(es) in current source were not reviewed against the current code.")
        incomplete = len(reviewed - both)
        if incomplete > 0:
            review.setdefault("next_actions", []).append(
                f"{incomplete} prior security fix(es) were reviewed without completing both the patched-path bypass check and the similar-path sweep.")
        if history.get("shallow_history"):
            review.setdefault("next_actions", []).append("The checkout has shallow Git history. Supply a full checkout.")
        if history.get("truncated"):
            review.setdefault("next_actions", []).append("The commit list reached its configured limit. Review the history budget.")
        if history.get("state") != "complete" and not (history.get("shallow_history") or history.get("truncated")):
            review.setdefault("next_actions", []).append("Check Git history availability. The history review is incomplete.")
    if not dependency:
        return
    dependency_ids = {lead["lead_id"] for lead in dependency.get("advisory_matches") or [] if lead.get("lead_id")}
    spans = {}
    for area in state["areas"]:
        for path, ranges in ((area.get("tool_summary") or {}).get("read_spans") or {}).items():
            spans.setdefault(path, []).extend(ranges)

    def site_read(site):
        line = site.get("first_line")
        return type(line) is int and line > 0 and any(
            first <= line <= last for first, last in spans.get(site.get("path"), ()))

    all_recorded_use_sites_read = sum(1 for lead in dependency.get("advisory_matches") or []
        if lead.get("use_sites_complete") is True and lead.get("possibly_used_at")
        and all(site_read(site) for site in lead["possibly_used_at"]))
    review["coverage"]["dependency_review"] = {key: dependency.get(key) for key in
        ("state", "manifest_count", "exact_versions", "checked_versions", "unresolved_count",
            "excluded_nonregistry_count")}
    review["coverage"]["dependency_review"].update(advisory_matched_versions=len(dependency_ids),
        advisory_leads_with_source_check=len(dependency_ids & reviewed_lead_ids),
        advisory_leads_without_source_check=len(dependency_ids - reviewed_lead_ids),
        advisory_leads_with_all_recorded_use_sites_read=all_recorded_use_sites_read,
        use_site_read_basis="recorded_line_spans",
        reachability_note="A source check or import read does not establish that an advisory's vulnerable operation is reachable")
    review["coverage"]["dependency_review"].update(unparsed_lockfiles=len(dependency.get("unparsed_lockfiles") or []),
        unparsed_lockfiles_truncated=dependency.get("unparsed_lockfiles_truncated", False))
    details = dependency.get("advisory_detail_coverage") or {}
    review["coverage"]["dependency_review"].update(advisory_ids=details.get("total_ids"),
        advisory_details_fetched=details.get("fetched_ids"),
        advisory_details_omitted=len(details.get("omitted_ids") or []),
        advisory_details_failed=len(details.get("failed_ids") or []))
    if dependency.get("state") not in ("complete", "no_supported_manifests"):
        review.setdefault("next_actions", []).append(
            "Complete the dependency inventory and OSV review; current dependency coverage is partial or unresolved.")
    if (details.get("omitted_ids") or details.get("failed_ids")):
        review.setdefault("next_actions", []).append(
            "Read the omitted or unavailable advisory details before closing the affected dependency leads.")
    if dependency.get("unparsed_lockfiles"):
        review.setdefault("next_actions", []).append(
            "Use a lockfile-aware scanner for the listed lockfiles not parsed by the OSV inventory; compare its results with the source-use queue.")


def render_report(base, state):
    # Rebuild from the unchanged baseline to avoid accumulating repeated summary text.
    report = json.loads(json.dumps(base))
    review = report["security_review"]
    all_read = {path for area in state["areas"] for path in area.get("tool_summary", {}).get("read_paths", [])}
    reached = {area["prefix"] for area in state["areas"] if area.get("read_target_met") is True}
    no_gaps = {area["prefix"] for area in state["areas"] if area.get("state") == "read_target_met_no_recorded_gaps"}
    attempted = {area["prefix"] for area in state["areas"]}
    touched = {area["prefix"] for area in state["areas"]
        if area.get("state") not in ("failed", "not_started", "stopped_by_budget")}
    coverage = {"areas_discovered": len(state["area_catalog"]), "areas_attempted": len(attempted),
        "areas_touched": len(touched),
        "areas_reaching_read_target": len(reached), "areas_without_recorded_gaps": len(no_gaps),
        "source_paths_read": len(all_read),
        "source_files_in_scope": state["source_files"],
        "untouched_areas": [area["prefix"] for area in state["area_catalog"] if area["prefix"] not in touched],
        "deprioritized_by_decisions": state.get("areas_deprioritized_by_decisions", []),
        "runtime_validation": state.get("validation", {}).get("state", "not_run")}
    review["perplexity_audit"] = {"schema_version": "perplexity-audit-campaign-v1",
        "state": state["status"], "wave": state["wave"], "source_digest": state["source_digest"],
        "coverage": coverage, "areas": state["areas"],
        "source_supported_candidates": state["source_supported_candidates"],
        "unresolved_hypotheses": state["unresolved_hypotheses"],
        "rejected_candidates": state["rejected_candidates"],
        "validation": state.get("validation", {}), "api_events": state["api_events"], "errors": state["errors"],
        "attack_chains": state.get("attack_chains", []), "documented_security_model": state.get("documented_security_model"),
        "tool_impact": audit_context.impact(state, state.get("perplexity_tools", [])),
        "supply_chain_review": state.get("supply_chain_review", {}),
        "semgrep_pattern_plans": state.get("semgrep_pattern_plans", {})}
    review.setdefault("coverage", {})["perplexity_source_audit"] = coverage
    add_supply_coverage(review, state)
    # Roll every dimension that ran into a single completeness verdict for the reader.
    review["coverage"]["completeness"] = completeness_ledger(review)
    review.setdefault("risk_summary", {})["source_supported_candidates"] = len(state["source_supported_candidates"])
    existing = {finding.get("id") for finding in review.get("findings", [])}
    for case in state["source_supported_candidates"]:
        if case["id"] not in existing:
            review.setdefault("findings", []).append(deep_audit.format_finding(case))
            existing.add(case["id"])
    review["executive_summary"] = (f"Perplexity audit wave {state['wave']} read {len(all_read)}/{state['source_files']} supported source files "
        f"across {len(touched)}/{len(state['area_catalog'])} areas. It has {len(state['source_supported_candidates'])} "
        f"source-supported candidates, {len(state['unresolved_hypotheses'])} unresolved leads and "
        f"{len(state['rejected_candidates'])} rejected leads. Runtime validation: {coverage['runtime_validation']}. "
        + impact_sentence(review["perplexity_audit"]["tool_impact"]) + review.get("executive_summary", ""))
    billing = report.setdefault("billing", {})
    billing.update(spend.billing_summary(base, state))
    if "limit_usd" in state:
        billing["limit_usd"] = state["limit_usd"]
        billing["spend_limit_reached"] = billing["known_usd"] >= state["limit_usd"]
        if billing["spend_limit_reached"]:
            report["decision"] = "incomplete"
            review["perplexity_audit"]["state"] = "paused_spend_budget"
    billing["tokens"] = (billing.get("tokens") or 0) + sum(
        (event.get("usage") or {}).get("total_tokens", 0) or 0 for event in state["api_events"])
    billing["network_ms"] = (billing.get("network_ms") or 0) + sum(
        event.get("elapsed_ms", 0) or 0 for event in state["api_events"])
    report["generated_at"] = deep_audit.now()
    return report


def run(args):
    root = args.project.resolve()
    if not root.is_dir():
        raise ValueError("Project directory does not exist")
    if not args.report.is_file():
        raise ValueError("Baseline Cyberplexity report does not exist")
    if args.report.resolve() in (args.state.resolve(), args.output.resolve()):
        raise ValueError("Baseline, campaign state and output must use different files")
    base_bytes = args.report.read_bytes()
    base = json.loads(base_bytes)
    if base.get("schema_version") != 8 or not isinstance(base.get("security_review"), dict):
        raise ValueError("Expected Cyberplexity schema 8 baseline")
    paths = deep_audit.source_paths(root, getattr(args, "exclude_prefix", None) or ())
    if not paths:
        raise ValueError("No supported source files")
    digest = source_digest(root, paths)
    baseline_hash = hashlib.sha256(base_bytes).hexdigest()
    brief = args.audit_brief.read_text(encoding="utf-8")[:8192] if args.audit_brief else ""
    initial_lens = getattr(args, "initial_lens", None)
    deep_audit.load_env(args.env_file)
    catalog, _ = deep_audit.choose_areas(paths, brief, base, 100000, args.focus_prefix)
    if args.state.exists():
        state = json.loads(args.state.read_text(encoding="utf-8"))
        if state.get("schema_version") != "audit-campaign-v1" or state.get("project") != str(root):
            raise ValueError("Campaign state belongs to a different project")
        if state.get("source_digest") != digest or state.get("baseline_sha256") != baseline_hash:
            raise ValueError("Source or baseline changed; use a new campaign state and report")
        recover_interrupted_wave(state)
        if "lens_order" not in state:
            state["lens_order"] = lens_order(brief, initial_lens)
            state["lens_origin_wave"] = state["wave"] + 1
        elif initial_lens:
            state["lens_order"] = lens_order(brief, initial_lens)
            state["lens_origin_wave"] = state["wave"] + 1
    else:
        state = {"schema_version": "audit-campaign-v1", "project": str(root),
            "started_at": deep_audit.now(), "source_digest": digest, "baseline_sha256": baseline_hash,
            "source_files": len(paths), "area_catalog": catalog, "wave": 0, "status": "initialized",
            "areas": [], "source_supported_candidates": [], "unresolved_hypotheses": [],
            "rejected_candidates": [], "api_events": [], "errors": [],
            "validation": {"state": "not_run"}, "validation_runs": [],
            "lens_order": lens_order(brief, initial_lens), "lens_origin_wave": 1}
        atomic_json(args.state, state)
    budget = spend.SpendLimit(getattr(args, "max_usd", 20), base, state)
    def checkpoint():
        budget.snapshot(state)
        atomic_json(args.state, state)
        atomic_json(args.output, render_report(base, state))
    if budget.reached:
        checkpoint()
        print("Perplexity spend limit already reached.", file=sys.stderr)
        return state
    deadline = time.monotonic()+args.max_minutes*60 if args.max_minutes else float("inf")
    calls_at_start = len(state["api_events"])
    def requests_used():
        """Perplexity requests made by this invocation; local tool runs are not requests."""
        return sum(event.get("endpoint") != "local" for event in state["api_events"][calls_at_start:])
    features = audit_context.parse_features(getattr(args, "perplexity_tools", "all"))
    toolkit = None
    if features:
        # Built once: the embedding index and research cache are shared by every area and wave.
        toolkit = audit_context.Toolkit(os.environ.get("PERPLEXITY_API_KEY", ""), root, paths, base, brief,
            features, getattr(args, "tool_cache", None) or audit_context.default_cache(root),
            args.model, getattr(args, "scout_model", None) or audit_context.SCOUT_MODEL,
            None if deadline == float("inf") else deadline, getattr(args, "exclude_prefix", None) or (),
            args.max_requests, spend_limit=budget)
    prepared = ((state.get("supply_chain_review") or {}).get("dependency_review") or {}).get("state") == "complete"
    if toolkit and prepared:
        toolkit.supply_chain_state = state["supply_chain_review"]
    if not budget.reached and not prepared:
        if toolkit:
            state["supply_chain_review"] = toolkit.supply_chain_review()
            state["scanner_triage"] = toolkit.triage_scanner_findings()
        else:
            rows, unresolved = supply_chain_review.dependencies(base, root)
            rows, excluded = supply_chain_review.registry_packages(root, rows)
            checked = supply_chain_review.query_osv(rows,
                deadline=time.time() + max(0, deadline - time.monotonic()) if deadline != float("inf") else None)
            checked["manifest_count"] = len((base.get("inventory") or {}).get("manifests") or [])
            checked["excluded_nonregistry"] = excluded[:100]
            checked["excluded_nonregistry_count"] = len(excluded)
            unparsed, truncated = supply_chain_review.unparsed_lockfiles(root)
            checked["unparsed_lockfiles"] = unparsed
            checked["unparsed_lockfiles_truncated"] = truncated
            if not rows:
                checked["state"] = "no_exact_versions" if checked["manifest_count"] else "no_supported_manifests"
            checked["unresolved_declarations"] = unresolved[:200]
            checked["unresolved_count"] = len(unresolved)
            parents = supply_chain_review.lock_parents(root, (base.get("inventory") or {}).get("manifests") or [])
            for lead in checked["advisory_matches"]:
                lead["lead_id"] = f"{lead['ecosystem']}:{lead['package']}@{lead['version']}"
                hits = supply_chain_review.import_sites(root, paths, lead["package"], lead["ecosystem"], limit=101)
                direct_complete = len(hits) <= 100
                hits = hits[:100]
                indirect = [] if hits else supply_chain_review.transitive_source_sites(root, paths, lead, parents)
                lead["possibly_used_at"] = [{"path": hit["path"], "first_line": hit["line"]} for hit in hits] + indirect
                lead["reachability"] = ("direct_source_import_runtime_path_unchecked" if hits else
                    "transitive_source_import_runtime_path_unchecked" if indirect else "not_established")
                lead["use_sites_complete"] = bool(hits and direct_complete)
            details = supply_chain_review.advisory_details(checked["advisory_matches"])
            checked["advisory_detail_coverage"] = {key: details[key] for key in
                ("total_ids", "fetched_ids", "omitted_ids", "failed_ids")}
            checked["advisory_records"] = details["records"]
            for lead in checked["advisory_matches"]:
                lead["advisory_details"] = [details["records"][identifier]
                    for identifier in lead["advisory_ids"] if identifier in details["records"]][:4]
                lead["advisory_details_omitted"] = len(lead["advisory_ids"]) - len(lead["advisory_details"])
            try:
                fix_limit = max(1, min(500, int(os.environ.get("CYBERPLEXITY_HISTORICAL_FIX_LIMIT", "30"))))
            except ValueError:
                fix_limit = 30
            state["supply_chain_review"] = {"dependency_review": checked,
                "historical_fix_review": supply_chain_review.historical_fixes(root, paths, limit=fix_limit)}
    languages = sorted({LANGUAGES[Path(path).suffix.lower()] for path in paths if Path(path).suffix.lower() in LANGUAGES})
    def absorb_tool_events():
        if toolkit:
            state["api_events"].extend(toolkit.drain())
            if toolkit.pattern_plans:
                state["semgrep_pattern_plans"] = toolkit.pattern_plans
            if toolkit.bug_leads:
                state["tracker_issue_leads"] = toolkit.bug_leads
            if toolkit.security_advisories:
                state["security_advisory_leads"] = toolkit.security_advisories
            for message in toolkit.errors:
                if message not in state["errors"]:
                    state["errors"].append(message)
            state["perplexity_tools"] = sorted(toolkit.features)
            state["embedding_index"] = getattr(toolkit, "index_stats", None)
            state["documented_security_model"] = toolkit.security_model or None
    absorb_tool_events()
    budget.snapshot(state)
    atomic_json(args.state, state)
    waves_this_run = 0
    while not budget.reached and not getattr(args, "review_only", False) and (not args.max_waves or waves_this_run < args.max_waves):
        if time.monotonic() >= deadline:
            state["status"] = "paused_time_budget"
            break
        if args.max_requests and requests_used() >= args.max_requests:
            state["status"] = "paused_request_budget"
            break
        state["wave"] += 1
        waves_this_run += 1
        state["status"] = "in_progress"
        lens_index = state["lens_order"][(state["wave"]-state["lens_origin_wave"]) % len(LENSES)]
        lens = LENSES[lens_index]
        ranked = toolkit.rerank(catalog, lens, languages) if toolkit else catalog
        absorb_tool_events()
        if budget.reached:
            state["wave"] -= 1
            break
        # Decisions judged these very unlikely to hold a flaw: stop revisiting them and say so. An
        # area that has not returned an answer is kept for its first successful pass.
        wanted = lambda prefix: any(prefix == focus or prefix.startswith(focus.rstrip("/") + "/") for focus in args.focus_prefix)
        visited_prefixes = {row["prefix"] for row in state["areas"] if row.get("state") not in UNANSWERED}
        unlikely = low_value_revisits(ranked, visited_prefixes, wanted)
        if unlikely and len(unlikely) < len(ranked):
            ranked = [area for area in ranked if area["prefix"] not in unlikely]
            state["areas_deprioritized_by_decisions"] = sorted(set(state.get("areas_deprioritized_by_decisions", [])) | set(unlikely))
        chosen = schedule(ranked, state["areas"], args.areas_per_wave, state["wave"], brief,
            lens_index, args.focus_prefix)
        if not chosen:
            state["wave"] -= 1
            state["status"] = "paused_no_eligible_areas"
            break
        before_areas = len(state["areas"])
        before_cases = len(state["source_supported_candidates"])
        workers = max(1, min(getattr(args, "parallel_areas", 1), len(chosen) or 1))
        # Split what is left of the request budget across this wave's areas before any of them starts.
        share = 0
        if args.max_requests:
            left = args.max_requests - requests_used()
            if left < MIN_AREA_REQUESTS:
                # Preparation (index, ranking, leads) counts toward the budget and has used it up.
                state["wave"] -= 1
                state["status"] = "paused_request_budget"
                break
            chosen = chosen[:max(1, left // MIN_AREA_REQUESTS)]
            share = left // len(chosen)
        # Report the scheduled size after budget adjustments. A restart can reuse a wave number.
        print(f"Wave {state['wave']}: {len(chosen)} areas; lens: {lens}; pass offset: {len(state['areas'])}",
              file=sys.stderr, flush=True)

        def review(position, area):
            """Audit one area. Runs in a worker thread and touches no shared campaign state."""
            if budget.reached:
                raise deep_audit.BudgetStop("Spend limit reached")
            remaining_requests = share
            remaining_minutes = max(1, int((deadline-time.monotonic())/60)) if args.max_minutes else args.area_minutes
            scratch = args.state.with_name(args.state.name + f".area-{os.getpid()}-{position}.json")
            partial = scratch.with_suffix(scratch.suffix + ".partial")
            if scratch.exists() or partial.exists():
                raise ValueError(f"Scratch file already exists: {scratch}")
            options = SimpleNamespace(project=root, report=args.report, output=scratch,
                audit_brief=args.audit_brief, env_file=args.env_file, model=args.model,
                max_areas=1, max_minutes=min(args.area_minutes, remaining_minutes), max_tool_calls=args.max_tool_calls,
                min_files_per_area=args.min_files_per_area, passes_per_area=args.passes_per_area,
                focus_prefix=[area["prefix"]], resume=False, prior_state=args.state,
                exclude_prefix=getattr(args, "exclude_prefix", None),
                audit_lens=review_lens(lens), max_requests=remaining_requests,
                toolkit=toolkit, perplexity_tools="none", spend_limit=budget,
                trim_history=getattr(args, "trim_history", False),
                challenge_model=getattr(args, "challenge_model", None),
                known_candidates=[case for family in ("source_supported_candidates", "unresolved_hypotheses",
                    "rejected_candidates") for case in state[family] if stands(case, state)])
            print(f"  [{position}/{len(chosen)}] {area['prefix']}", file=sys.stderr, flush=True)
            try:
                return deep_audit.audit(options)
            finally:
                scratch.unlink(missing_ok=True)
                partial.unlink(missing_ok=True)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            pending = {}
            for position, area in enumerate(chosen, 1):
                if budget.reached:
                    break
                if time.monotonic() >= deadline:
                    state["status"] = "paused_time_budget"
                    break
                if args.max_requests and requests_used() >= args.max_requests:
                    state["status"] = "paused_request_budget"
                    break
                pending[pool.submit(review, position, area)] = area
                if workers == 1:  # serial runs keep the original stop-between-areas behavior
                    for future in as_completed(list(pending)):
                        pass
                    if not merge_area(state, pending.popitem(), lens):
                        break
                    if toolkit and not budget.reached:
                        offer_rejudgement(state, toolkit)
                    absorb_tool_events()
                    checkpoint()
            for future in as_completed(list(pending)):
                merge_area(state, (future, pending[future]), lens)
                if toolkit and not budget.reached:
                    offer_rejudgement(state, toolkit)
                absorb_tool_events()
                checkpoint()
        if budget.reached:
            break
        if not state["status"].startswith("paused_"):
            # An area stopping on its own slice does not pause the campaign; running out of the campaign's budget does.
            if time.monotonic() >= deadline:
                state["status"] = "paused_time_budget"
            elif args.max_requests and requests_used() >= args.max_requests:
                state["status"] = "paused_request_budget"
        if state["status"].startswith("paused_"):
            break
        eligible = [area for area in catalog if not args.focus_prefix or wanted(area["prefix"])]
        record_wave_progress(state, before_areas, before_cases, eligible)
        if args.max_stagnant_waves and state["stagnant_waves"] >= args.max_stagnant_waves:
            state["status"] = "paused_no_progress"
            break
        if toolkit and not getattr(args, "skip_final_review", False):
            # Before any runtime validation, so only candidates that survived the final review are validated.
            left = max(0, args.max_requests - requests_used()) if args.max_requests else None
            final_review(args, state, toolkit, root, paths, deadline, left)
            absorb_tool_events()
        if budget.reached:
            break
        if args.validation != "none" and time.monotonic() < deadline:
            import audit_validation
            audit_validation.load_validation_env(args.env_file)
            validation_seconds = min(args.validation_seconds,
                max(1, int(deadline-time.monotonic()))) if args.max_minutes else args.validation_seconds
            selected_engine = args.validation
            if selected_engine == "auto":
                selected_engine = ("breachloom" if args.breachloom_payload and args.breachloom_project_id
                    else "sandbox" if args.github_repo and args.github_ref else "local")
            if selected_engine == "breachloom":
                submitted = any(run.get("engine") == "breachloom" and run.get("state") == "submitted"
                    for run in state.get("validation_runs", []))
                if submitted:
                    validation = {"engine": "breachloom", "state": "already_submitted"}
                elif not (args.breachloom_payload and args.breachloom_project_id and args.breachloom_base_url):
                    validation = {"engine": "breachloom", "state": "missing_project_or_payload"}
                else:
                    validation = audit_validation.breachloom_validation(args.breachloom_base_url,
                        args.breachloom_project_id, args.breachloom_payload, args.output,
                        args.breachloom_source_dir)
            elif selected_engine == "sandbox":
                if not (args.github_repo and args.github_ref):
                    validation = {"engine": "perplexity_sandbox", "state": "missing_repo_or_pinned_ref"}
                elif not audit_validation.pinned_checkout(root, args.github_ref):
                    validation = {"engine": "perplexity_sandbox", "state": "skipped_source_revision_mismatch",
                        "reason": "The local checkout must be clean and match the exact GitHub commit"}
                else:
                    validation = audit_validation.sandbox_validation(args.github_repo, args.github_ref,
                        state["source_supported_candidates"], os.environ.get("PERPLEXITY_API_KEY", ""),
                        args.model, args.github_connector, validation_seconds)
            else:
                previous_commands = [run for validation_run in state.get("validation_runs", [])
                    for run in validation_run.get("runs", []) if isinstance(run.get("command"), list)]
                validation = audit_validation.local_validation(root, state["source_supported_candidates"],
                    validation_seconds, args.validation_max_commands, previous_commands)
            validation["wave"] = state["wave"]
            if validation.get("engine") == "perplexity_sandbox":
                for event in validation.get("api_events", []):
                    budget.record(event)
            state.setdefault("validation_runs", []).append(validation)
            state["validation"] = validation
        state["status"] = "wave_complete_continue_available"
        checkpoint()
    if toolkit and not budget.reached and not getattr(args, "skip_final_review", False):
        left = max(0, args.max_requests - requests_used()) if args.max_requests else None
        final_review(args, state, toolkit, root, paths, deadline, left)
        absorb_tool_events()
        budget.snapshot(state)
        atomic_json(args.state, state)
    if toolkit and not budget.reached and len(state["source_supported_candidates"]) != state.get("chained_candidates"):
        state["attack_chains"] = audit_context.attack_chains(toolkit, state["source_supported_candidates"])
        state["chained_candidates"] = len(state["source_supported_candidates"])
        absorb_tool_events()
    state["updated_at"] = deep_audit.now()
    checkpoint()
    print(f"Campaign {state['status']}: wave {state['wave']}, {len(state['areas'])} area passes, "
        f"{len(state['source_supported_candidates'])} source candidates, {len(state['api_events'])} API events", file=sys.stderr)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("--report", required=True, type=Path, help="Cyberplexity baseline JSON")
    parser.add_argument("--state", required=True, type=Path, help="Durable campaign ledger JSON")
    parser.add_argument("--output", required=True, type=Path, help="Enriched Cyberplexity JSON")
    parser.add_argument("--audit-brief", type=Path)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--model", default="openai/gpt-6-luna")
    parser.add_argument("--areas-per-wave", type=int, default=12)
    parser.add_argument("--max-waves", type=int, default=1, help="0 keeps scheduling waves")
    parser.add_argument("--max-minutes", type=int, default=60, help="0 has no wall-clock limit")
    parser.add_argument("--max-usd", type=float, default=20, help="Known Perplexity cost limit, including prior spend")
    parser.add_argument("--max-requests", type=int, default=0,
        help="0 has no API request limit. Counts every Perplexity request, including indexing and ranking")
    parser.add_argument("--area-minutes", type=int, default=20)
    parser.add_argument("--max-tool-calls", type=int, default=32)
    parser.add_argument("--min-files-per-area", type=int, default=8)
    parser.add_argument("--passes-per-area", type=int, default=3)
    parser.add_argument("--max-stagnant-waves", type=int, default=int(os.environ.get("CYBERPLEXITY_MAX_STAGNANT_WAVES", "2")), help="0 disables no-progress pause")
    parser.add_argument("--focus-prefix", action="append", default=[])
    parser.add_argument("--exclude-prefix", action="append", default=[], help="Path prefix to leave out (repeatable)")
    parser.add_argument("--initial-lens", choices=LENS_KEYS, help="Start or resume the next wave with this security lens")
    parser.add_argument("--validation", choices=("auto", "none", "local", "sandbox", "breachloom"), default="auto")
    parser.add_argument("--validation-seconds", type=int, default=180)
    parser.add_argument("--validation-max-commands", type=int, default=5)
    parser.add_argument("--github-repo", help="owner/name for Perplexity Sandbox validation")
    parser.add_argument("--github-ref", help="Exact 40-character commit matching the local checkout")
    parser.add_argument("--github-connector", action="store_true", help="Use this API Project's GitHub connector")
    parser.add_argument("--breachloom-payload", type=Path, help="Reviewed launch payload for authorized web scope")
    parser.add_argument("--breachloom-project-id")
    parser.add_argument("--breachloom-base-url")
    parser.add_argument("--breachloom-source-dir", type=Path)
    parser.add_argument("--perplexity-tools", default="all",
        help="Context tools for each wave: all, none, or a comma list (" + ", ".join(audit_context.FEATURES) + "); prefix '-' to remove one")
    parser.add_argument("--scout-model", help="Cheaper model for discovery passes; the main model challenges and reviews")
    parser.add_argument("--final-model", help="Model for the last significance review; defaults to --model")
    parser.add_argument("--challenge-model", help="Model for the challenge/verification pass; defaults to --model")
    parser.add_argument("--trim-history", action="store_true", help="Drop re-billed assistant reasoning/text from each tool-loop round, keeping tool calls and outputs (on a fixed budget the cheaper rounds buy more coverage; measured: higher recall, not lower total cost)")
    parser.add_argument("--parallel-areas", type=int, default=4, help="Areas audited at once within a wave")
    parser.add_argument("--tool-cache", type=Path,
        help="Folder for the reusable embedding index (default: a per-checkout folder under ~/.cache/cyberplexity)")
    parser.add_argument("--review-only", action="store_true",
        help="Run no new wave: give the supported candidates of an existing campaign their final review")
    parser.add_argument("--skip-final-review", action="store_true",
        help="Skip the last independent attempt to disprove each supported candidate")
    args = parser.parse_args()
    if (spend.amount(args.max_usd) is None or args.areas_per_wave < 1 or args.max_waves < 0 or args.max_minutes < 0 or args.max_requests < 0
            or not 1 <= args.area_minutes <= 240 or not 4 <= args.max_tool_calls <= 48
            or not 1 <= args.min_files_per_area <= 48 or not 1 <= args.passes_per_area <= 8
            or not 1 <= args.validation_seconds <= 3600 or not 1 <= args.validation_max_commands <= 30):
        parser.error("Invalid budget")
    try:
        run(args)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"audit_campaign: {exc}\n")


if __name__ == "__main__":
    main()
