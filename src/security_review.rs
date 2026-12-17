//! A reviewable security case file. Scanner output is a lead, not exploit proof.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn severity(v: &Value) -> &str {
    match s(v).to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" | "warning" => "medium",
        "low" => "low",
        "info" | "note" => "info",
        _ => "unknown",
    }
}
fn finding_id(row: &Value) -> String {
    // Stable within the same source layout. This is an identifier, not a security hash.
    let line = if row["kind"] == "sca" {
        "0".to_string()
    } else {
        row["line"].to_string()
    };
    let key = format!(
        "{}\0{}\0{}\0{}",
        s(&row["tool"]),
        s(&row["rule"]),
        row["file"]
            .as_str()
            .or_else(|| row["package"].as_str())
            .unwrap_or(""),
        line
    );
    let hash = key.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    format!("S-{hash:016x}")
}
pub fn build(
    scanners: &Value,
    plan: &Value,
    summary: &Value,
    unreadable: &[Value],
    project: &str,
    generated_at: &str,
) -> Value {
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut reported_counts = BTreeMap::<String, usize>::new();
    let mut findings = vec![];
    for row in scanners["findings"].as_array().into_iter().flatten() {
        let level = severity(&row["severity"]);
        let id = finding_id(row);
        let location = if row["kind"] == "sca" {
            json!({"file":null,"line":null,"package":row["dependency"]["package"]
                .as_str().or_else(|| row["package"].as_str())})
        } else {
            json!({"file":row["file"],"line":row["line"]})
        };
        *counts.entry(level).or_default() += 1;
        *reported_counts
            .entry(s(&row["severity"]).to_ascii_lowercase())
            .or_default() += 1;
        let validation = if row["kind"] == "sca" {
            "Confirm the affected package and version are used, then check the advisory's affected range and whether a vulnerable path is reachable."
        } else {
            "Trace attacker-controlled input to the reported location, inspect guards and callers, and reproduce only in an authorized environment."
        };
        findings.push(json!({
            "id":id,"title":if s(&row["message"]).is_empty(){s(&row["rule"])}else{s(&row["message"])},
            "category":row["kind"],"severity":level,"reported_severity":row["severity"],
            "reported_security_score":row["security_score"],
            "status":"unverified","confidence":null,"reachability":"not_assessed","impact":"not_established",
            "validation":{"state":"not_tested","method":null,"proof_refs":[],"reason":"Static scanner signal only"},
            "lifecycle":{"state":"needs_triage","first_seen":generated_at,"last_seen":generated_at,"owner":null,"history":[]},
            "location":location,
            "evidence":[{"id":format!("{id}-E1"),"source":"scanner","tool":row["tool"],"rule":row["rule"],"message":row["message"],"report_file":row["report_file"],"location":location,"flow_steps":row["flow_steps"],"dependency":row["dependency"],"security_score":row["security_score"]}],
            "validation_step":validation,"remediation":"Determine the root cause and confirm a fix after validation."
        }));
    }
    json!({
        "schema_version":"security-review-v2",
        "snapshot":{"project":project,"generated_at":generated_at,"kind":"static_review","integrity":"unsigned"},
        "executive_summary":format!("{} unverified scanner signals across {} imported reports. No runtime exploitability was established by this review.",findings.len(),scanners["reports"].as_array().map_or(0,Vec::len)),
        "scope":{"source_files_checked":summary["source_files_checked"],"files_parsed":summary["files_parsed"],
            "unreadable_files":unreadable.len(),"imported_reports":scanners["reports"]},
        "risk_summary":{"unverified_by_severity":counts,
            "unverified_by_reported_severity":reported_counts},
        "coverage":{"source":{"checked":summary["source_files_checked"],"parsed":summary["files_parsed"],"unreadable":unreadable.len()},
            "scanner":{"reports":scanners["reports"].as_array().map_or(0,Vec::len),"findings":findings.len(),"per_tool":scanners["reports"]},
            "runtime":{"state":"not_performed","tested_targets":0}},
        "findings":findings,
        "research":{"analysis":plan["stack_analysis"],"recommendations":plan["recommendations"],
            "suggested_plan":plan["suggested_plan"],"sources":plan["references"]},
        "next_actions":["Validate reachability and impact of prioritized signals in the authorized environment.",
            "Record proof, false-positive reasoning or accepted risk for each signal.",
            "Re-run scanners and regression tests after remediation."],
        "limitations":["Scanner signals and model suggestions are hypotheses.",
            "This harness does not perform live penetration testing or confirm exploitability.",
            "Imported reports may cover different revisions or scopes; compare them before triage."]
    })
}
/// Rebuild the short narrative from evidence states after optional audit stages run.
pub fn refresh_priorities(review: &mut Value) {
    let findings = review["findings"].as_array().map_or(0, Vec::len);
    let validation = &review["breachloom_validation"]["findings"];
    let confirmed = validation.as_array().map_or(0, |rows| {
        rows.iter()
            .filter(|row| row["status"] == "confirmed")
            .count()
    });
    let rejected = validation.as_array().map_or(0, |rows| {
        rows.iter()
            .filter(|row| row["status"] == "rejected")
            .count()
    });
    let awaiting = validation.as_array().map_or(0, |rows| {
        rows.iter()
            .filter(|row| row["status"] == "proposed" || row["status"] == "validating")
            .count()
    });
    let related_confirmed = review["breachloom_validation"]["related_project_findings"]
        .as_array()
        .map_or(0, Vec::len);
    let campaign = &review["perplexity_audit"];
    let candidates = campaign["source_supported_candidates"]
        .as_array()
        .map_or(0, Vec::len);
    let checked = review["scope"]["source_files_checked"]
        .as_u64()
        .unwrap_or(0);
    let incomplete = review["scope"]["unreadable_files"].as_u64().unwrap_or(0);
    let errors = review["threat_model"]["engine"]["error_count"]
        .as_u64()
        .unwrap_or(0);
    let scanner_errors: u64 = review["scope"]["imported_reports"]
        .as_array()
        .map_or(0, |reports| {
            reports
                .iter()
                .map(|report| report["reported_errors"].as_u64().unwrap_or(0))
                .sum()
        });
    let mut actions = Vec::<String>::new();
    let summary = if confirmed + related_confirmed > 0 {
        actions.push(
            "Review confirmed runtime findings from this and other same-host project assessments; preserve their proof and verify each remediation."
                .into(),
        );
        format!("Breachloom reports {confirmed} confirmed in this triage and {related_confirmed} confirmed in other same-host project assessments; {rejected} imported leads were rejected on the tested deployment and {awaiting} await validation. Other assessment states and evidence are recorded separately.")
    } else if validation.is_array() {
        actions.push(format!("Resolve {awaiting} imported leads awaiting independent validation; review the recorded reasons for {rejected} deployment rejections."));
        format!("Breachloom reports {confirmed} confirmed, {rejected} rejected on the tested deployment, and {awaiting} awaiting validation. Source conditions in rejected leads may remain latent; the audit and source coverage are separate.")
    } else if campaign.is_object() {
        let touched = campaign["coverage"]["areas_touched"].as_u64().unwrap_or(0);
        let discovered = campaign["coverage"]["areas_discovered"]
            .as_u64()
            .unwrap_or(0);
        let paths = campaign["coverage"]["source_paths_read"]
            .as_u64()
            .unwrap_or(0);
        let total = campaign["coverage"]["source_files_in_scope"]
            .as_u64()
            .unwrap_or(0);
        format!("Source audit sampled {touched}/{discovered} areas and read {paths}/{total} source paths. {candidates} source-supported candidates need validation; runtime behavior remains unverified.")
    } else if review["threat_model"].is_object() {
        let entries = review["threat_model"]["entry_points"]
            .as_array()
            .map_or(0, Vec::len);
        let sinks = review["threat_model"]["sinks"]
            .as_array()
            .map_or(0, Vec::len);
        format!("Static baseline checked {checked} source {} and mapped {entries} entry and {sinks} sink indicators. Iterative source paths and runtime behavior have not been audited.", if checked == 1 {"file"} else {"files"})
    } else {
        format!("Static baseline checked {checked} source {}. Threat mapping, iterative source review and runtime behavior have not been audited.", if checked == 1 {"file"} else {"files"})
    };
    if candidates > 0 && !validation.is_array() {
        actions.push("Validate source-supported candidates with their recorded next checks in the authorized environment.".into());
    }
    if campaign.is_object() {
        let gap_count: usize = campaign["areas"].as_array().map_or(0, |areas| {
            areas
                .iter()
                .map(|area| area["gaps"].as_array().map_or(0, Vec::len))
                .sum()
        });
        if gap_count > 0 {
            actions.push(format!("Revisit {gap_count} recorded source gaps, including opposing guards and uninspected branches."));
        }
        let untouched = campaign["coverage"]["untouched_areas"]
            .as_array()
            .map_or(0, Vec::len);
        if untouched > 0 {
            actions.push(format!(
                "Continue source-audit waves across {untouched} untouched areas."
            ));
        }
    } else if review["threat_model"].is_object() {
        actions.push("Run iterative source-audit waves from the static entry, input, role and sink inventory; record paths and open gaps.".into());
    } else {
        actions.push("Run threat mapping and iterative source-audit waves; record routes, roles, source paths and open gaps.".into());
    }
    if findings > candidates {
        actions.push(
            "Triage imported scanner signals by reachability and impact; record counterevidence."
                .into(),
        );
    }
    if errors > 0 {
        actions.push(format!(
            "Investigate {errors} threat-query engine errors and rerun affected queries."
        ));
    }
    if scanner_errors > 0 {
        actions.push(format!("Investigate {scanner_errors} imported scanner execution errors and rerun affected scopes."));
    }
    if incomplete > 0 {
        actions.push(format!("Inspect {incomplete} incomplete source analyses and their recorded parser or read errors."));
    }
    if actions.is_empty() {
        actions.push(
            "Select a source path or authorized runtime check and record its evidence and limits."
                .into(),
        );
    }
    review["executive_summary"] = json!(summary);
    review["next_actions"] = json!(actions);
}
pub fn local_research(path: &Path) -> Result<Value, String> {
    if std::fs::metadata(path).map_err(|e| e.to_string())?.len() > 1_000_000 {
        return Err("Local research JSON exceeds 1 MB".into());
    }
    let data: Value = serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if data["schema_version"] != "local-research-v1"
        || !data["query"].is_string()
        || !data["model"].is_string()
        || !data["hits"].as_array().is_some_and(|hits| {
            hits.len() <= 20
                && hits.iter().all(|hit| {
                    hit["score"]
                        .as_f64()
                        .is_some_and(|v| (-1.0..=1.0).contains(&v))
                        && hit["source"].is_string()
                        && hit["sha256"].is_string()
                        && hit["text"].as_str().is_some_and(|s| s.len() <= 4000)
                })
        })
    {
        return Err("Invalid local-research-v1 JSON".into());
    }
    Ok(data)
}
pub fn breachloom_validation(path: &Path, review: &Value) -> Result<Value, String> {
    if std::fs::metadata(path).map_err(|e| e.to_string())?.len() > 10 * 1024 * 1024 {
        return Err("Breachloom validation JSON exceeds 10 MB".into());
    }
    let data: Value = serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| format!("Breachloom validation JSON: {e}"))?;
    validate_breachloom_validation(&data, review)?;
    Ok(data)
}
fn validate_breachloom_validation(data: &Value, review: &Value) -> Result<(), String> {
    let cases = review["threat_model"]["audit_cases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|case| case["id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let signals = review["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|finding| finding["id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let Some(findings) = data["findings"].as_array().filter(|rows| rows.len() <= 100) else {
        return Err("Invalid Breachloom validation findings".into());
    };
    if data["schema_version"] != "breachloom-validation-v1"
        || data["source"] != "breachloom_normal_api"
        || data["state"] != "source_reported"
        || !data["audit_id"].is_string()
        || !data["project_id"].is_string()
        || !data["partial"].is_boolean()
        || data["finding_count_reported"]
            .as_u64()
            .is_none_or(|count| count < findings.len() as u64)
    {
        return Err("Invalid breachloom-validation-v1 header".into());
    }
    for finding in findings {
        let linked_cases = finding["case_ids"].as_array();
        let linked_signals = finding["signal_ids"].as_array();
        if !finding["id"].is_string()
            || !finding["title"].is_string()
            || !finding["status"].as_str().is_some_and(|status| {
                matches!(
                    status,
                    "proposed"
                        | "validating"
                        | "confirmed"
                        | "rejected"
                        | "fixed"
                        | "accepted_risk"
                        | "duplicate"
                )
            })
            || !finding["proof_present"].is_boolean()
            || linked_cases.is_none_or(|ids| {
                ids.iter()
                    .any(|id| !id.as_str().is_some_and(|s| cases.contains(s)))
            })
            || linked_signals.is_none_or(|ids| {
                ids.iter()
                    .any(|id| !id.as_str().is_some_and(|s| signals.contains(s)))
            })
        {
            return Err("Breachloom validation has malformed or unknown source IDs".into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn evidence_is_not_promoted_to_validation() {
        let report = json!({"reports":[{"tool":"semgrep"}],"findings":[{"kind":"sast","tool":"semgrep","severity":"ERROR","rule":"x","file":"a.py","line":3,"message":"possible issue"}]});
        let result = build(
            &report,
            &json!({}),
            &json!({}),
            &[],
            "demo",
            "2026-01-01T00:00:00Z",
        );
        assert_eq!(result["findings"][0]["status"], "unverified");
        assert_eq!(result["findings"][0]["severity"], "unknown");
        assert_eq!(result["findings"][0]["impact"], "not_established");
    }
    #[test]
    fn breachloom_links_must_reference_current_snapshot() {
        let review =
            json!({"findings":[{"id":"S-1"}],"threat_model":{"audit_cases":[{"id":"C-1"}]}});
        let mut data = json!({"schema_version":"breachloom-validation-v1","source":"breachloom_normal_api",
            "state":"source_reported","audit_id":"audit","project_id":"project","partial":false,
            "finding_count_reported":1,"findings":[{"id":"finding","title":"X","status":"confirmed",
                "proof_present":true,"case_ids":["C-1"],"signal_ids":["S-1"]}]});
        assert!(validate_breachloom_validation(&data, &review).is_ok());
        data["findings"][0]["case_ids"] = json!(["C-invented"]);
        assert!(validate_breachloom_validation(&data, &review).is_err());
    }
    #[test]
    fn baseline_priorities_do_not_suggest_remediating_absent_signals() {
        let mut review = json!({"findings":[],"scope":{"source_files_checked":90,"unreadable_files":2},
            "threat_model":{"entry_points":[{}],"sinks":[{}],"engine":{"error_count":1}}});
        refresh_priorities(&mut review);
        assert!(s(&review["executive_summary"]).contains("have not been audited"));
        let actions = review["next_actions"].as_array().unwrap();
        assert!(s(&actions[0]).contains("source-audit waves"));
        assert!(actions.iter().any(|a| s(a).contains("engine errors")));
        assert!(actions
            .iter()
            .any(|a| s(a).contains("incomplete source analyses")));
        assert!(!actions.iter().any(|a| s(a).contains("remediation")));
    }
    #[test]
    fn dependency_location_and_info_severity_keep_their_meaning() {
        let scanners = json!({"reports":[],"findings":[
            {"tool":"npm-audit","kind":"sca","rule":"GHSA-test","severity":"moderate",
                "file":"lodash","line":0,"message":"affected package",
                "dependency":{"package":"lodash"}},
            {"tool":"semgrep","kind":"sast","rule":"route","severity":"info",
                "file":"app.py","line":9,"message":"route indicator"}]});
        let review = build(
            &scanners,
            &json!({}),
            &json!({"source_files_checked":1,
            "files_parsed":1}),
            &[],
            "fixture",
            "2026-01-01T00:00:00Z",
        );
        assert!(review["findings"][0]["location"]["file"].is_null());
        assert_eq!(review["findings"][0]["location"]["package"], "lodash");
        assert_eq!(review["findings"][1]["severity"], "info");
        assert_eq!(review["findings"][1]["reported_severity"], "info");
        assert_eq!(
            review["risk_summary"]["unverified_by_reported_severity"]["moderate"],
            1
        );
    }
    #[test]
    fn dependency_location_cleanup_keeps_existing_finding_id() {
        let old = json!({"tool":"npm-audit","rule":"GHSA-example","file":"lodash","line":0});
        let new = json!({"tool":"npm-audit","kind":"sca","rule":"GHSA-example",
            "package":"lodash","file":null,"line":null});
        assert_eq!(finding_id(&old), finding_id(&new));
    }
    #[test]
    fn missing_threat_mapping_is_not_reported_as_zero_mapped_indicators() {
        let mut review = json!({"findings":[],"scope":{"source_files_checked":1,
            "unreadable_files":0}});
        refresh_priorities(&mut review);
        assert!(s(&review["executive_summary"]).contains("Threat mapping"));
        assert!(!s(&review["executive_summary"]).contains("mapped 0"));
    }
    #[test]
    fn campaign_priorities_keep_gaps_and_confirmed_findings_first() {
        let mut review = json!({"findings":[{"id":"S-1"}],"scope":{"source_files_checked":90},
            "breachloom_validation":{"findings":[{"status":"confirmed"}]},
            "perplexity_audit":{"coverage":{"areas_touched":1,"areas_discovered":3,
                "source_paths_read":2,"source_files_in_scope":90,"untouched_areas":["b","c"]},
                "areas":[{"gaps":["Trace guard"]}],"source_supported_candidates":[]}});
        refresh_priorities(&mut review);
        let actions = review["next_actions"].as_array().unwrap();
        assert!(s(&actions[0]).contains("confirmed runtime findings"));
        assert!(actions
            .iter()
            .any(|a| s(a).contains("recorded source gaps")));
        assert!(actions.iter().any(|a| s(a).contains("untouched areas")));
    }
}
