#![forbid(unsafe_code)]
use clap::Parser;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::{Command, ExitCode},
};
mod api_specs;
mod bom;
mod cli;
mod code_context;
mod context;
mod dashboard;
mod economy;
mod inventory;
mod mitigation;
mod policy;
mod priorities;
mod quality;
mod repo_tools;
mod scanners;
mod search;
mod security_review;
mod selection;
use inventory::inventory;
mod index;
mod sections;
mod skills;
mod source;
mod source_trace;
#[cfg(test)]
use policy::review;
mod components;
mod online;
mod threat;
mod trace;
#[cfg(test)]
use search::references;
fn evidence(data: &Value) -> Result<Value, String> {
    let rows = data.as_array().ok_or("Expected JSON array")?;
    let mut names = BTreeSet::new();
    let mut counts = json!({"passed":0,"failed":0,"skipped":0});
    for row in rows {
        let name = row["name"].as_str().ok_or("Missing test name")?.trim();
        if name.is_empty() || !names.insert(name) {
            return Err("Empty or duplicate test name".into());
        }
        let status = row["status"].as_str().ok_or("Missing status")?;
        let n = counts
            .get(status)
            .and_then(Value::as_u64)
            .ok_or("Invalid test status")?;
        counts[status] = json!(n + 1);
    }
    Ok(counts)
}

fn attach_public_economy(economy: &mut Value, path: Option<&Path>) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    if fs::metadata(path).map_err(|e| e.to_string())?.len() > 2 * 1024 * 1024 {
        return Err("Public game evidence exceeds 2 MB".into());
    }
    let document: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| format!("Public game evidence JSON: {e}"))?;
    if document["games"].as_array().is_none_or(Vec::is_empty) || !document["scope"].is_string() {
        return Err("Public game evidence needs a nonempty games array and scope".into());
    }
    if economy.is_null() {
        *economy = json!({"games":[],"errors":[],"incomplete":false,
            "coverage":{"status":"public_evidence_only","listed":0,"calculated":0,
                "source_analyzed":0,"missing":0,"requested":0,
                "requested_calculated":0,"invalid_inputs":0},
            "scope":"Public product evidence only; no local game payout model was requested."});
    }
    economy["public_evidence"] = document;
    Ok(())
}

fn project_env_path(cli: &cli::Cli) -> std::path::PathBuf {
    cli.perplexity_env_file
        .clone()
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".env"))
}

fn project_file_key(content: &str) -> Option<&str> {
    content.lines().rev().find_map(|line| {
        let line = line.trim();
        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .unwrap_or(line);
        let (name, value) = line.split_once('=')?;
        let key = value.trim().trim_matches(['"', '\'']);
        (name.trim() == "PERPLEXITY_API_KEY"
            && !key.is_empty()
            && key.bytes().all(|b| b.is_ascii_graphic()))
        .then_some(key)
    })
}

fn configure_project_key(cli: &cli::Cli) -> Result<(), String> {
    let path = project_env_path(cli);
    if !path.is_file() {
        if cli.perplexity_env_file.is_some() {
            return Err("Perplexity env file does not exist".into());
        }
        return Ok(());
    }
    if fs::metadata(&path).map_err(|e| e.to_string())?.len() > 64 * 1024 {
        return Err("Perplexity env file exceeds 64 KB".into());
    }
    let content = fs::read_to_string(&path).map_err(|e| format!("Perplexity env file: {e}"))?;
    match project_file_key(&content) {
        Some(key) => {
            std::env::set_var("PERPLEXITY_API_KEY", key);
            Ok(())
        }
        _ if cli.perplexity_env_file.is_some() => {
            Err("Perplexity env file has no valid API key".into())
        }
        _ => Ok(()),
    }
}

fn include_campaign_billing(report: &mut Value) {
    let events = report["security_review"]["perplexity_audit"]["api_events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if events.is_empty() {
        return;
    }
    let cost = events
        .iter()
        .filter_map(|event| event["usage"]["cost"]["total_cost"].as_f64())
        .sum::<f64>();
    let unpriced = events
        .iter()
        .filter(|event| event["usage"]["cost"]["total_cost"].as_f64().is_none())
        .count();
    let tokens = events
        .iter()
        .map(|event| event["usage"]["total_tokens"].as_u64().unwrap_or(0))
        .sum::<u64>();
    let network = events
        .iter()
        .map(|event| event["elapsed_ms"].as_u64().unwrap_or(0))
        .sum::<u64>();
    let billing = &mut report["billing"];
    billing["campaign_reported_usd"] = json!(cost);
    for key in ["reported_usd", "known_usd"] {
        billing[key] = json!(billing[key].as_f64().unwrap_or(0.0) + cost);
    }
    for (key, amount) in [
        ("unpriced_requests", unpriced as u64),
        ("tokens", tokens),
        ("network_ms", network),
    ] {
        billing[key] = json!(billing[key].as_u64().unwrap_or(0) + amount);
    }
}

/// Folder and file prefix of an interrupted campaign, from its `<prefix>-state.json` ledger.
fn resume_paths(state: &Path) -> Result<(std::path::PathBuf, String), String> {
    let name = state
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("--audit-resume needs a state file path")?;
    let prefix = name
        .strip_suffix("-state.json")
        .filter(|prefix| !prefix.is_empty())
        .ok_or("--audit-resume expects a <prefix>-state.json campaign ledger")?;
    if state.is_symlink() || !state.is_file() {
        return Err("--audit-resume needs a regular state file, not a directory or link".into());
    }
    let dir = state
        .canonicalize()
        .map_err(|e| format!("Campaign state {}: {e}", state.display()))?
        .parent()
        .ok_or("Campaign state has no folder")?
        .to_path_buf();
    let baseline = dir.join(format!("{prefix}-baseline.json"));
    if baseline.is_symlink() || !baseline.is_file() {
        return Err(format!(
            "Expected a regular {prefix}-baseline.json beside the campaign state"
        ));
    }
    let report = dir.join(format!("{prefix}-report.json"));
    if report.is_symlink() || (report.exists() && !report.is_file()) {
        return Err("Invalid saved report path beside the campaign state".into());
    }
    Ok((dir, prefix.to_string()))
}

/// Continue an interrupted campaign with its saved baseline and ledger, then finish the report.
fn resume_campaign(cli: &cli::Cli) -> Result<u8, String> {
    let state = cli
        .audit_resume
        .as_deref()
        .ok_or("--audit-resume missing")?;
    let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
    // A rejected ledger may belong to another project. Never publish its baseline as a fallback.
    let mut output = run_source_campaign(cli, &root, CampaignInput::Resume(state))?;
    security_review::refresh_priorities(&mut output["security_review"]);
    if let Some(path) = cli.dashboard.as_deref() {
        dashboard::write(path, &output)?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?
    );
    Ok(match output["decision"].as_str().unwrap_or("incomplete") {
        "review_required" => 1,
        "incomplete" => 2,
        _ => 0,
    })
}

enum CampaignInput<'a> {
    Fresh(&'a Value),
    Resume(&'a Path),
}

fn run_source_campaign(
    cli: &cli::Cli,
    root: &Path,
    input: CampaignInput<'_>,
) -> Result<Value, String> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/audit_campaign.py");
    if !script.is_file() {
        return Err("Source audit script is unavailable".into());
    }
    let resumed = match input {
        CampaignInput::Fresh(_) => None,
        CampaignInput::Resume(state) => Some(resume_paths(state)?),
    };
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%f");
    let project = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    let fresh_prefix = format!("{project}-source-audit-{stamp}");
    let prefix = resumed
        .as_ref()
        .map_or(fresh_prefix, |(_, prefix)| prefix.clone());
    let out_dir = if let Some((dir, _)) = resumed.as_ref() {
        dir.clone()
    } else if let Some(parent) = cli
        .dashboard
        .as_deref()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        parent.to_path_buf()
    } else {
        let private =
            std::env::temp_dir().join(format!("cyberplexity-{}-{prefix}", std::process::id()));
        fs::create_dir(&private).map_err(|e| format!("Source audit private directory: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Source audit private directory permissions: {e}"))?;
        }
        private
    };
    let baseline_path = out_dir.join(format!("{prefix}-baseline.json"));
    let state_path = out_dir.join(format!("{prefix}-state.json"));
    let output_path = out_dir.join(format!("{prefix}-report.json"));
    if let CampaignInput::Fresh(baseline) = input {
        fs::write(
            &baseline_path,
            serde_json::to_vec(baseline).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("Source audit baseline: {e}"))?;
    } else {
        let baseline: Value =
            serde_json::from_slice(&fs::read(&baseline_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Campaign baseline: {e}"))?;
        if baseline["schema_version"] != 8 || !baseline["security_review"].is_object() {
            return Err("--audit-resume requires a Cyberplexity schema 8 baseline".into());
        }
    }
    let mut cmd = Command::new("python3");
    cmd.arg(script)
        .arg(root)
        .arg("--env-file")
        .arg(project_env_path(cli))
        .arg("--report")
        .arg(&baseline_path)
        .arg("--state")
        .arg(&state_path)
        .arg("--output")
        .arg(&output_path)
        .arg("--max-minutes")
        .arg(cli.audit_max_minutes.to_string())
        .arg("--max-usd")
        .arg(cli.audit_max_usd.to_string())
        .arg("--max-waves")
        .arg(cli.audit_max_waves.to_string())
        .arg("--areas-per-wave")
        .arg(cli.audit_areas_per_wave.to_string())
        .arg("--max-requests")
        .arg(cli.audit_max_requests.to_string())
        .arg("--validation")
        .arg(&cli.audit_validation)
        .arg("--validation-seconds")
        .arg(cli.audit_validation_seconds.to_string())
        .arg("--perplexity-tools")
        .arg(&cli.audit_perplexity_tools)
        .arg("--parallel-areas")
        .arg(cli.audit_parallel_areas.to_string());
    if let Some(model) = cli.audit_scout_model.as_deref() {
        cmd.arg("--scout-model").arg(model);
    }
    if let Some(brief) = cli.audit_brief.as_deref() {
        cmd.arg("--audit-brief").arg(brief);
    }
    for prefix in &cli.audit_focus_prefix {
        cmd.arg("--focus-prefix").arg(prefix);
    }
    for prefix in &cli.audit_exclude_prefix {
        cmd.arg("--exclude-prefix").arg(prefix);
    }
    if let Some(lens) = cli.audit_initial_lens.as_deref() {
        cmd.arg("--initial-lens").arg(lens);
    }
    if let Some(repo) = cli
        .audit_github_repo
        .as_deref()
        .or(cli.github_repo.as_deref())
    {
        cmd.arg("--github-repo").arg(repo);
    }
    if let Some(git_ref) = cli.audit_github_ref.as_deref() {
        cmd.arg("--github-ref").arg(git_ref);
    }
    if cli.github_connector {
        cmd.arg("--github-connector");
    }
    if let Some(project_id) = cli.audit_breachloom_project_id.as_deref() {
        cmd.arg("--breachloom-project-id").arg(project_id);
    }
    if let Some(payload) = cli.audit_breachloom_payload.as_deref() {
        cmd.arg("--breachloom-payload").arg(payload);
    }
    if let Some(base_url) = cli.audit_breachloom_base_url.as_deref() {
        cmd.arg("--breachloom-base-url").arg(base_url);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("Source audit could not start: {e}"))?;
    // A previous report can still exist when the worker rejects the saved state.
    if resumed.is_some() && !status.success() {
        return Err(format!(
            "Resume failed ({status}). No new report was published."
        ));
    }
    if !output_path.is_file() {
        return Err(format!(
            "Source audit exited {status} before writing a report; state: {}",
            state_path.display()
        ));
    }
    let mut report: Value =
        serde_json::from_slice(&fs::read(&output_path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Source audit report: {e}"))?;
    report["security_review"]["perplexity_audit"]["state_path"] = json!(state_path);
    report["security_review"]["perplexity_audit"]["baseline_path"] = json!(baseline_path);
    if !status.success() {
        if let Some(v) = report["api_errors"].as_array_mut() {
            v.push(json!(format!("Source audit exited {status}")));
        }
        report["decision"] = json!("incomplete");
    }
    Ok(report)
}

fn run() -> Result<u8, String> {
    let started = std::time::Instant::now();
    let mut cli = cli::Cli::parse();
    configure_project_key(&cli)?;
    if cli.audit_resume.is_some() {
        return resume_campaign(&cli);
    }
    if let Some(report_path) = cli.breachloom_results_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let mut report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        if report["schema_version"] != 8 || !report["security_review"].is_object() {
            return Err(
                "--breachloom-results-from-report requires a Cyberplexity schema 8 review".into(),
            );
        }
        let review = &mut report["security_review"];
        let validation = security_review::breachloom_validation(
            cli.breachloom_results
                .as_deref()
                .ok_or("--breachloom-results required")?,
            review,
        )?;
        let confirmed = validation["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding["status"] == "confirmed")
            .count();
        let proposed = validation["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding["status"] == "proposed")
            .count();
        let related_confirmed = validation["related_project_findings"]
            .as_array()
            .map_or(0, Vec::len);
        review["coverage"]["external_validation"] = json!({"source":"breachloom",
            "audit_status":validation["audit_status"],"findings":validation["findings"].as_array().map_or(0,Vec::len),
            "partial":validation["partial"]});
        review["coverage"]["runtime"] = json!({"source":"breachloom",
            "state":if validation["partial"] == true {"external_in_progress"} else {"external_completed"},
            "tested_targets":1,"audit_status":validation["audit_status"]});
        review["risk_summary"]["external_confirmed"] = json!(confirmed);
        review["risk_summary"]["external_proposed"] = json!(proposed);
        review["risk_summary"]["external_related_confirmed"] = json!(related_confirmed);
        if review.get("breachloom_validation").is_none()
            && review.get("manual_runtime_review").is_none()
        {
            review["executive_summary"] = json!(format!("{} Breachloom reports {} confirmed and {} proposed runtime findings in this audit; inspect its separate evidence and status.",
                review["executive_summary"].as_str().unwrap_or_default(), confirmed, proposed));
        }
        review["breachloom_validation"] = validation;
        security_review::refresh_priorities(review);
        let generated_at = chrono::Utc::now().to_rfc3339();
        report["generated_at"] = json!(generated_at);
        report["security_review"]["snapshot"]["generated_at"] = json!(generated_at);
        if let Some(path) = cli.dashboard.as_deref() {
            dashboard::write(path, &report)?;
        }
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.dashboard_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        if report["schema_version"] != 8 || !report["security_review"].is_object() {
            return Err("--dashboard-from-report requires a Cyberplexity schema 8 review".into());
        }
        let output = cli.dashboard.as_deref().ok_or("--dashboard required")?;
        dashboard::write(output, &report)?;
        println!(
            "{}",
            json!({"dashboard_file":output,"source_report":report_path})
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.economy_refresh_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let mut report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        if report["schema_version"] != 8 || !report["security_review"].is_object() {
            return Err(
                "--economy-refresh-from-report requires a Cyberplexity schema 8 review".into(),
            );
        }
        let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
        if report["project"].as_str() != root.file_name().and_then(|name| name.to_str()) {
            return Err("Existing review project does not match the selected source root".into());
        }
        let requested = if cli.game.is_empty() {
            report["game_economy"]["games"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|row| row["requested"] == true)
                .filter_map(|row| row["name"].as_str())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        } else {
            cli.game.clone()
        };
        let mut tables = cli.game_economy.clone();
        let (_, files) =
            inventory::inventory_with_tables(&root, &cli.include_extension, &mut tables)?;
        tables.sort();
        report["game_economy"] = economy::review(&root, &files, &tables, &requested);
        attach_public_economy(
            &mut report["game_economy"],
            cli.public_economy_evidence.as_deref(),
        )?;
        let generated_at = chrono::Utc::now().to_rfc3339();
        report["generated_at"] = json!(generated_at);
        report["security_review"]["snapshot"]["generated_at"] = json!(generated_at);
        if let Some(path) = cli.dashboard.as_deref() {
            dashboard::write(path, &report)?;
        }
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.research_refresh_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let mut report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        if report["schema_version"] != 8
            || !report["research"].is_object()
            || !report["security_review"]["research"].is_object()
            || !report["inventory"]["stack_hints"].is_array()
        {
            return Err(
                "--research-refresh-from-report requires a Cyberplexity schema 8 security review"
                    .into(),
            );
        }
        let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
        if report["project"].as_str() != root.file_name().and_then(|name| name.to_str()) {
            return Err("Existing review project does not match the selected source root".into());
        }
        if cli.research_query.is_empty()
            || cli.research_query.len() > 8
            || cli
                .research_query
                .iter()
                .any(|q| q.trim().is_empty() || q.len() > 160 || q.chars().any(char::is_control))
        {
            return Err(
                "Provide 1 to 8 focused --research-query values of at most 160 characters".into(),
            );
        }
        let mut api = online::Session::new("full", cli.search_batches, cli.audit_max_usd);
        if !api.active() {
            return Err("--research-refresh-from-report requires PERPLEXITY_API_KEY".into());
        }
        let mut refresh = api.refresh_research(
            &report["inventory"],
            cli.research_query.clone(),
            cli.search_batches,
        );
        let batch_offset = report["research"]["batches"].as_array().map_or(0, Vec::len);
        let reference_offset = report["research"]["agent_references"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["id"].as_u64())
            .max()
            .unwrap_or(0);
        for field in ["references", "agent_references"] {
            for row in refresh[field].as_array_mut().into_iter().flatten() {
                if let Some(batch) = row["batch"].as_u64() {
                    row["batch"] = json!(batch + batch_offset as u64);
                }
                if field == "agent_references" {
                    if let Some(id) = row["id"].as_u64() {
                        row["id"] = json!(id + reference_offset);
                    }
                }
            }
        }
        for page in refresh["context"]["pages"]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            if let Some(batch) = page["batch"].as_u64() {
                page["batch"] = json!(batch + batch_offset as u64);
            }
            if let Some(id) = page["reference"].as_u64() {
                page["reference"] = json!(id + reference_offset);
            }
        }
        let mut seen = report["research"]["references"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["url"].as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        let new_refs = refresh["references"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                row["url"]
                    .as_str()
                    .is_some_and(|url| seen.insert(url.to_owned()))
            })
            .cloned()
            .collect::<Vec<_>>();
        if let Some(rows) = report["research"]["references"].as_array_mut() {
            rows.extend(new_refs);
        }
        if let Some(rows) = report["research"]["queries"].as_array_mut() {
            rows.extend(refresh["queries"].as_array().into_iter().flatten().cloned());
        }
        if let Some(rows) = report["research"]["batches"].as_array_mut() {
            rows.extend(refresh["batches"].as_array().into_iter().flatten().cloned());
        }
        let old_agents = report["research"]["agent_references"]
            .as_array()
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        let mut agent_seen = old_agents
            .iter()
            .filter_map(|row| row["url"].as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        let mut agents = old_agents;
        for row in refresh["agent_references"].as_array().into_iter().flatten() {
            if row["url"]
                .as_str()
                .is_some_and(|url| agent_seen.insert(url.to_owned()))
            {
                agents.push(row.clone());
            }
        }
        report["research"]["agent_references"] = json!(agents);
        report["security_review"]["research"]["sources"] = report["research"]["references"].clone();
        let generated_at = chrono::Utc::now().to_rfc3339();
        refresh["generated_at"] = json!(generated_at);
        refresh["source_report"] = json!(report_path.display().to_string());
        refresh["api_errors"] = json!(api.errors);
        if let Some(rows) = report["research"].as_object_mut() {
            let history = rows
                .entry("targeted_refreshes")
                .or_insert_with(|| json!([]));
            if let Some(history) = history.as_array_mut() {
                history.push(refresh);
            }
        }
        report["security_review"]["research"]["targeted_refreshes"] =
            report["research"]["targeted_refreshes"].clone();
        report["generated_at"] = json!(generated_at);
        report["security_review"]["snapshot"]["generated_at"] = json!(generated_at);
        if let Some(trace) = report["trace"].as_array_mut() {
            trace.extend(api.events);
            report["billing"] = trace::summarize(trace);
        }
        report["requests_attempted"] =
            json!(report["requests_attempted"].as_u64().unwrap_or(0) + u64::from(api.calls));
        if let Some(path) = cli.dashboard.as_deref() {
            dashboard::write(path, &report)?;
        }
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.breachloom_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        if report["schema_version"] != 8
            || !report["security_review"].is_object()
            || !report["research"].is_object()
        {
            return Err("--breachloom-from-report requires a Cyberplexity schema 8 review".into());
        }
        let output = cli
            .breachloom_context
            .as_deref()
            .ok_or("--breachloom-context required")?;
        scanners::handoff(
            output,
            cli.breachloom_scope
                .as_deref()
                .ok_or("--breachloom-scope required")?,
            cli.breachloom_url
                .as_deref()
                .ok_or("--breachloom-url required")?,
            &cli.breachloom_credential_set_id,
            &report["security_review"],
            &report["research"],
        )?;
        println!(
            "{}",
            json!({"handoff_file":output,"source_report":report_path})
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.threat_context_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        let model = &report["security_review"]["threat_model"];
        if report["schema_version"] != 8 || !model.is_object() {
            return Err(
                "--threat-context-from-report requires a Cyberplexity schema 8 threat model".into(),
            );
        }
        let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
        if report["project"].as_str() != root.file_name().and_then(|name| name.to_str()) {
            return Err("Existing review project does not match the selected source root".into());
        }
        let output = cli
            .threat_context_preview
            .as_deref()
            .ok_or("--threat-context-preview required")?;
        let context = code_context::collect(&root, model);
        code_context::write_preview(output, &context)?;
        println!(
            "{}",
            json!({"context_file":output,"source_report":report_path,"source_root":root})
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.source_trace_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let mut report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        let model = report["security_review"]["threat_model"].clone();
        let specs = report["security_review"]["api_specs"]
            .as_object()
            .map(|_| report["security_review"]["api_specs"].clone())
            .unwrap_or_else(|| json!({"operations":[],"files":[]}));
        if report["schema_version"] != 8 || !model["agent_analysis"]["attack_ideas"].is_array() {
            return Err("--source-trace-from-report requires a Cyberplexity schema 8 threat analysis and API specs".into());
        }
        let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
        if report["project"].as_str() != root.file_name().and_then(|name| name.to_str()) {
            return Err("Existing review project does not match the selected source root".into());
        }
        let (_, files) = inventory(&root, &cli.include_extension)?;
        let mut inspector = repo_tools::Inspector::new(&root, &files, &specs)?;
        let context = code_context::collect(&root, &model);
        let mut api = online::Session::new("agent", cli.search_batches, cli.audit_max_usd);
        if !api.active() {
            return Err("--source-trace-from-report requires PERPLEXITY_API_KEY".into());
        }
        let traced = api
            .trace_hypotheses(
                &mut inspector,
                &model,
                &specs,
                &context,
                cli.source_trace_idea_index.map(usize::from),
            )
            .ok_or_else(|| format!("Agent source trace failed: {}", api.errors.join("; ")))?;
        let generated_at = chrono::Utc::now().to_rfc3339();
        let traced = if cli.source_trace_idea_index.is_some() {
            source_trace::merge(
                &model["source_trace"],
                traced,
                model["agent_analysis"]["attack_ideas"]
                    .as_array()
                    .map_or(0, Vec::len),
            )
        } else {
            traced
        };
        report["security_review"]["threat_model"]["source_trace"] = traced;
        report["security_review"]["threat_model"]["source_trace_context"] =
            code_context::summary(&context);
        report["generated_at"] = json!(generated_at);
        report["security_review"]["snapshot"]["generated_at"] = json!(generated_at);
        if let Some(trace) = report["trace"].as_array_mut() {
            trace.extend(api.events);
            report["billing"] = trace::summarize(trace);
            include_campaign_billing(&mut report);
        }
        report["requests_attempted"] =
            json!(report["requests_attempted"].as_u64().unwrap_or(0) + u64::from(api.calls));
        if let Some(path) = cli.dashboard.as_deref() {
            dashboard::write(path, &report)?;
        }
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    if let Some(report_path) = cli.threat_synthesis_from_report.as_deref() {
        if fs::metadata(report_path).map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err("Existing review exceeds 64 MB".into());
        }
        let mut report: Value =
            serde_json::from_slice(&fs::read(report_path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("Existing review: {e}"))?;
        let model = report["security_review"]["threat_model"].clone();
        let specs = report["security_review"]["api_specs"]
            .as_object()
            .map(|_| report["security_review"]["api_specs"].clone())
            .unwrap_or_else(|| json!({"operations":[],"files":[]}));
        if report["schema_version"] != 8 || !model.is_object() {
            return Err("--threat-synthesis-from-report requires a Cyberplexity schema 8 threat model and API specs".into());
        }
        let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
        if report["project"].as_str() != root.file_name().and_then(|name| name.to_str()) {
            return Err("Existing review project does not match the selected source root".into());
        }
        let context = code_context::collect(&root, &model);
        let mut api = online::Session::new("agent", cli.search_batches, cli.audit_max_usd);
        if !api.active() {
            return Err("--threat-synthesis-from-report requires PERPLEXITY_API_KEY".into());
        }
        let research = &report["research"]["agent_references"];
        let raw = api
            .synthesize_threat(
                &model,
                &specs,
                Some(&context),
                research.as_array().map(|_| research),
            )
            .ok_or_else(|| format!("Agent threat synthesis failed: {}", api.errors.join("; ")))?;
        let grounded = threat::ground_analysis(&raw, &model, &specs)?;
        let generated_at = chrono::Utc::now().to_rfc3339();
        let prior_analysis = report["security_review"]["threat_model"]["agent_analysis"].clone();
        let prior_triage = report["security_review"]
            .as_object_mut()
            .and_then(|review| review.remove("hypothesis_triage"));
        let prior_source_trace = report["security_review"]["threat_model"]
            .as_object_mut()
            .and_then(|model| model.remove("source_trace"));
        report["security_review"]["threat_model"]
            .as_object_mut()
            .and_then(|model| model.remove("source_trace_context"));
        report["security_review"]["threat_model"]["agent_analysis"] = grounded;
        report["security_review"]["threat_model"]["shared_code_context"] =
            code_context::summary(&context);
        report["security_review"]["synthesis_refresh"] = json!({
            "generated_at":generated_at,"source_report":report_path,
            "source_root":root,"previous_agent_analysis":prior_analysis,
            "previous_hypothesis_triage":prior_triage,
            "previous_source_trace":prior_source_trace,
            "method":"one Perplexity Agent call with bounded reselected source context"});
        report["generated_at"] = json!(generated_at);
        report["security_review"]["snapshot"]["generated_at"] = json!(generated_at);
        if let Some(trace) = report["trace"].as_array_mut() {
            trace.extend(api.events);
            report["billing"] = trace::summarize(trace);
            include_campaign_billing(&mut report);
        }
        report["requests_attempted"] =
            json!(report["requests_attempted"].as_u64().unwrap_or(0) + u64::from(api.calls));
        if let Some(path) = cli.dashboard.as_deref() {
            dashboard::write(path, &report)?;
        }
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    if cli.mode() == "full" {
        cli.threat_analysis = true;
        cli.agent_code_context = true;
        cli.agent_repository_tools = true;
    }
    if cli.threat_context_preview.is_some() && !cli.threat_analysis {
        return Err(
            "--threat-context-preview requires --threat-analysis or --threat-context-from-report"
                .into(),
        );
    }
    let mode = cli.mode();
    let root = cli.project.canonicalize().map_err(|e| e.to_string())?;
    let mut tables = cli.game_economy.clone();
    let (stack, files) =
        inventory::inventory_with_tables(&root, &cli.include_extension, &mut tables)?;
    tables.sort();
    let mut economy = economy::review(&root, &files, &tables, &cli.game);
    attach_public_economy(&mut economy, cli.public_economy_evidence.as_deref())?;
    let mut api_specs = api_specs::discover(&root);
    let inventory_ms = started.elapsed().as_millis();
    let inputs = quality::collect(&cli, &root, &stack)?;
    let scanner_report = scanners::collect(&cli)?;
    let rows = match &cli.results {
        Some(path) => serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Invalid test JSON: {e}"))?,
        None => json!([]),
    };
    let counts = evidence(&rows)?;
    if let Some(path) = cli.sbom.as_deref() {
        bom::write(path, &inputs.bill)?;
    }
    let mut api = online::Session::new(mode, cli.search_batches, cli.audit_max_usd);
    if (cli.agent_threat_queries
        || cli.agent_threat_synthesis
        || cli.agent_code_context
        || cli.agent_repository_tools)
        && !api.active()
    {
        return Err(
            "Agent threat analysis requires --agent or --full and PERPLEXITY_API_KEY".into(),
        );
    }
    if cli.github_connector {
        if !api.active() {
            return Err(
                "--github-connector requires --agent or --full and PERPLEXITY_API_KEY".into(),
            );
        }
        let repo = cli.github_repo.as_deref().ok_or("--github-repo required")?;
        api.use_github(repo)?;
    }
    if api.active() {
        api.skills = skills::load(cli.skills.as_deref())?;
    }
    let agent_threat_work = cli.threat_analysis && api.active();
    let mut threat_model = if cli.threat_analysis {
        threat::execute(&root, None, "baseline")?
    } else {
        if mode == "full" {
            eprintln!("[scanners] Semgrep baseline: skipped — threat analysis off");
        }
        Value::Null
    };
    if let Some(path) = cli.threat_query_plan.as_deref() {
        if fs::metadata(path).map_err(|e| e.to_string())?.len() > 1_000_000 {
            return Err("Threat query plan exceeds 1 MB".into());
        }
        let query_plan: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Threat query plan: {e}"))?;
        threat_model = threat::execute(&root, Some(&query_plan), "saved plan")?;
        threat_model["query_plan"] = query_plan;
    }
    api_specs::compare(&mut api_specs, &threat_model);
    let scanner_signals = scanners::signals(&scanner_report);
    let mut public_stack = components::public_summary(&stack);
    if let Some(description) = cli.project_description.as_deref() {
        if description.trim().is_empty()
            || description.chars().count() > 500
            || description.chars().any(char::is_control)
        {
            return Err("--project-description must be 1-500 printable characters".into());
        }
        public_stack["project_description"] = json!(description.trim());
    }
    if let Some(brief_path) = cli.audit_brief.as_deref() {
        let bytes = fs::read(brief_path).map_err(|e| format!("Audit brief: {e}"))?;
        if bytes.len() > 8 * 1024 {
            return Err("Audit brief exceeds 8 KiB".into());
        }
        let brief = String::from_utf8(bytes).map_err(|e| format!("Audit brief UTF-8: {e}"))?;
        public_stack["audit_brief"] = json!(brief);
    }
    public_stack["api_spec_summary"] = json!({"formats":api_specs["files"].as_array().into_iter().flatten()
        .filter_map(|f|f["format"].as_str()).collect::<Vec<_>>(),
        "operation_count":api_specs["operations"].as_array().map_or(0,Vec::len)});
    if !threat_model.is_null() {
        public_stack["threat_summary"] = json!({"entry_points":threat_model["entry_points"].as_array().map_or(0,Vec::len),
            "inputs":threat_model["inputs"].as_array().map_or(0,Vec::len),
            "role_indicators":threat_model["role_model"]["guard_indicators"].as_array().map_or(0,Vec::len),
            "assets":threat_model["data_assets"].as_array().map_or(0,Vec::len),
            "sinks":threat_model["sinks"].as_array().map_or(0,Vec::len),
            "flow_candidates":threat_model["data_flows"].as_array().map_or(0,Vec::len),
            "state":threat_model["state"]});
    }
    let mut forced_sections = cli.section.clone();
    if !cli.game.is_empty() || !cli.game_economy.is_empty() || cli.public_economy_evidence.is_some()
    {
        forced_sections.push("game-economics".into());
    }
    let section_definitions = sections::load()?;
    let section_selection = sections::select(
        &mut api,
        &root,
        &files,
        &public_stack,
        public_stack["audit_brief"].as_str(),
        &forced_sections,
        &cli.skip_section,
        &section_definitions,
    )?;
    if !sections::active(&section_selection, "game-economics") {
        economy = Value::Null;
    } else if economy.is_null() {
        economy = json!({"games":[],"errors":[],"incomplete":true,
            "coverage":{"status":"needs_inputs","listed":0,"calculated":0,
                "source_analyzed":0,"missing":0,"requested":0,
                "requested_calculated":0,"invalid_inputs":0},
            "scope":"Game economics was selected; provide game names or payout tables for numeric analysis."});
    }
    let mut specialist_sections = vec![];
    for definition in &section_definitions {
        if !sections::active(&section_selection, &definition.id) {
            continue;
        }
        if definition.kind == "game_economics" {
            if api.active() {
                if let Some(review) = sections::game_review(&mut api, &economy, definition) {
                    economy["agent_review"] = review;
                }
            }
        } else {
            specialist_sections.push(sections::source_review(
                &mut api,
                &section_selection,
                definition,
            ));
        }
    }
    let document_limit = cli.context_limit.unwrap_or(10);
    let (mut plan, checks) = api.prepare(&public_stack, &counts, &scanner_signals);
    if mode == "full" && api.active() {
        let mut context_stack = stack.clone();
        context_stack["project_description"] = public_stack["project_description"].clone();
        api.document(
            &mut plan,
            &context_stack,
            document_limit,
            cli.refresh_context,
        );
    }
    let repository_investigation = if cli.agent_repository_tools {
        let mut inspector = repo_tools::Inspector::new(&root, &files, &api_specs)?;
        api.investigate_repository(&mut inspector, &threat_model, &api_specs, &public_stack)
    } else {
        Value::Null
    };
    let investigation = (!repository_investigation.is_null()).then_some(&repository_investigation);
    let query_context = (agent_threat_work && cli.agent_code_context)
        .then(|| code_context::collect(&root, &threat_model));
    if agent_threat_work && cli.threat_query_plan.is_none() {
        if let Some(raw_queries) = api.plan_threat_queries(
            &threat_model,
            &api_specs,
            &public_stack,
            query_context.as_ref(),
            None,
            investigation,
            Some(&plan["agent_references"]),
        ) {
            let mut queries = threat::normalize_agent_plan(&raw_queries);
            let mut query_execution = "bundled_only";
            if queries["queries"].as_array().is_some_and(|a| !a.is_empty()) {
                match threat::execute(&root, Some(&queries), "agent pass 1") {
                    Ok(result) => {
                        threat_model = result;
                        query_execution = "first_pass_executed";
                        api_specs::compare(&mut api_specs, &threat_model);
                        let followup_context = cli
                            .agent_code_context
                            .then(|| code_context::collect(&root, &threat_model));
                        if let Some(raw_followup) = api.plan_threat_queries(
                            &threat_model,
                            &api_specs,
                            &public_stack,
                            followup_context.as_ref(),
                            Some(&queries),
                            investigation,
                            Some(&plan["agent_references"]),
                        ) {
                            let followup = threat::normalize_agent_plan(&raw_followup);
                            let combined = threat::combine_agent_plans(&queries, &followup);
                            if combined["queries"].as_array().map_or(0, Vec::len)
                                > queries["queries"].as_array().map_or(0, Vec::len)
                            {
                                match threat::execute(&root, Some(&combined), "agent pass 2") {
                                    Ok(result) => {
                                        threat_model = result;
                                        query_execution = "both_passes_executed";
                                    }
                                    Err(e) => api.errors.push(format!(
                                        "Second Agent threat query pass rejected: {e}"
                                    )),
                                }
                            }
                            queries = combined;
                        }
                    }
                    Err(e) => api
                        .errors
                        .push(format!("Agent threat queries rejected: {e}")),
                }
            }
            queries["execution"] = json!(query_execution);
            threat_model["agent_query_plan"] = queries;
        }
    }
    if !threat_model.is_null() {
        plan["threat_summary"] = json!({"entry_points":threat_model["entry_points"].as_array().map_or(0,Vec::len),
            "inputs":threat_model["inputs"].as_array().map_or(0,Vec::len),
            "role_indicators":threat_model["role_model"]["guard_indicators"].as_array().map_or(0,Vec::len),
            "assets":threat_model["data_assets"].as_array().map_or(0,Vec::len),
            "sinks":threat_model["sinks"].as_array().map_or(0,Vec::len),
            "flow_candidates":threat_model["data_flows"].as_array().map_or(0,Vec::len),
            "state":threat_model["state"]});
    }
    api_specs::compare(&mut api_specs, &threat_model);
    threat::link_audit_cases(&mut threat_model, &api_specs);
    if !repository_investigation.is_null() {
        threat_model["repository_investigation"] = repository_investigation;
    }
    let selected_context = (cli.agent_code_context || cli.threat_context_preview.is_some())
        .then(|| code_context::collect(&root, &threat_model));
    if let Some(path) = cli.threat_context_preview.as_deref() {
        code_context::write_preview(
            path,
            selected_context.as_ref().ok_or("Missing threat context")?,
        )?;
    }
    if let Some(context) = selected_context.as_ref().filter(|_| cli.agent_code_context) {
        threat_model["shared_code_context"] = code_context::summary(context);
    }
    if agent_threat_work {
        let shared_context = selected_context.as_ref().filter(|_| cli.agent_code_context);
        if let Some(raw) = api.synthesize_threat(
            &threat_model,
            &api_specs,
            shared_context,
            Some(&plan["agent_references"]),
        ) {
            match threat::ground_analysis(&raw, &threat_model, &api_specs) {
                Ok(analysis) => threat_model["agent_analysis"] = analysis,
                Err(e) => api
                    .errors
                    .push(format!("Agent threat analysis rejected: {e}")),
            }
        }
    }
    if agent_threat_work && cli.agent_repository_tools && threat_model["agent_analysis"].is_object()
    {
        let mut inspector = repo_tools::Inspector::new(&root, &files, &api_specs)?;
        let empty_context = json!({"windows":[]});
        let context = selected_context
            .as_ref()
            .filter(|_| cli.agent_code_context)
            .unwrap_or(&empty_context);
        if let Some(traced) =
            api.trace_hypotheses(&mut inspector, &threat_model, &api_specs, context, None)
        {
            threat_model["source_trace"] = traced;
            if cli.agent_code_context {
                threat_model["source_trace_context"] = code_context::summary(context);
            }
        }
    }
    let mut index = index::Index::new(cli.embed_source);
    let mut observations = vec![];
    let local = std::time::Instant::now();
    let mut lines = 0usize;
    let mut hits = vec![];
    let mut incomplete = vec![];
    let mut reviewer = source::Review::default();
    let mut languages = json!({});
    let mut parsed = 0usize;
    for inventory::Source { path, language } in &files {
        let language = *language;
        let stats = &mut languages[language];
        if stats.is_null() {
            *stats = json!({"engine":source::engine(language),"files":stack["languages"][language],
                "checked":0, "checks":source::applied(language,&checks),"observations":{}, "policy_matches":0});
        }
        let name = path.strip_prefix(&root).map_err(|e| e.to_string())?;
        let result = fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|s| {
                lines += s.lines().count();
                let scan = reviewer.scan(language, &s, &checks)?;
                if mode == "full" && api.active() {
                    index.add(language, &name.to_string_lossy(), &s, &scan);
                }
                Ok(scan)
            });
        match result {
            Ok(found) => {
                if stats["engine"] != "text" {
                    parsed += 1
                }
                stats["checked"] = json!(stats["checked"].as_u64().unwrap_or_default() + 1);
                stats["policy_matches"] = json!(
                    stats["policy_matches"].as_u64().unwrap_or_default() + found.hits.len() as u64
                );
                for mut item in found.observations {
                    let rule = item["rule"].as_str().ok_or("Missing observation rule")?;
                    let count = &mut stats["observations"][rule];
                    *count = json!(count.as_u64().unwrap_or_default() + 1);
                    item["language"] = json!(language);
                    item["file"] = json!(name.to_string_lossy());
                    observations.push(item);
                }
                for mut item in found.hits {
                    item["language"] = json!(language);
                    item["file"] = json!(name.to_string_lossy());
                    hits.push(item)
                }
            }
            Err(reason) => incomplete
                .push(json!({"file":name.to_string_lossy(),"language":language,"reason":reason})),
        }
    }
    let observations_for = |rule: &str| {
        observations
            .iter()
            .filter(|item| item["rule"] == rule)
            .count()
    };
    let summary = json!({
        "tests":counts, "source_files_checked":files.len()-incomplete.len(),
        "files_parsed":parsed,"text_only_files":files.len()-incomplete.len()-parsed,
        "rust_files_checked":languages["Rust"]["checked"].as_u64().unwrap_or_default(),
        "languages":languages,"observations":observations.len(),
        "unreadable":incomplete.len(), "policy_matches":hits.len(),
        "ignored_tests_found":checks.ignored_tests.then(||observations_for("ignored_test")),
        "empty_tests_found":checks.empty_tests.then(||observations_for("empty_test"))
    });
    let total = files.len() + rows.as_array().map_or(0, Vec::len);
    let done = total - incomplete.len() - counts["skipped"].as_u64().unwrap_or_default() as usize;
    let completion = (total > 0).then(|| done as f64 / total as f64);
    let local_ms = local.elapsed().as_millis();
    let mut quality = inputs.finish(&cli, &root, &observations, &languages)?;
    let quality_summary = api.prioritize(&mut quality);
    if !quality_summary.is_null() {
        plan["quality"] = quality_summary;
    }
    let score = api.finish(&mut plan, &summary, &mut hits, &index, &stack);
    let mut decision = if hits.iter().any(|hit| hit["test_only"] != true)
        || counts["failed"] != 0
        || scanner_report["count"].as_u64().unwrap_or(0) > 0
        || threat_model["data_flows"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    {
        "review_required"
    } else if threat_model["state"] == "incomplete"
        || scanner_report["reports"].as_array().is_some_and(|reports| {
            reports
                .iter()
                .any(|report| report["reported_errors"].as_u64().unwrap_or(0) > 0)
        })
        || api_specs["limited"] == true
        || api_specs["errors"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        || !incomplete.is_empty()
        || economy["incomplete"] == true
        || !api.errors.is_empty()
        || counts["skipped"] != 0
        || (files.is_empty() && rows.as_array().is_some_and(Vec::is_empty))
    {
        "incomplete"
    } else {
        "no_flags_in_checked_evidence"
    };
    let mut billing = trace::summarize(&mut api.events);
    let spend_paused = mode != "offline" && api.spend_limit_reached();
    if mode != "offline" {
        billing["limit_usd"] = json!(cli.audit_max_usd);
        billing["spend_limit_reached"] = json!(spend_paused);
    }
    let generated_at = chrono::Utc::now().to_rfc3339();
    let project = root
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let mut security_review = security_review::build(
        &scanner_report,
        &plan,
        &summary,
        &incomplete,
        &project,
        &generated_at,
    );
    security_review["scanner_execution"] =
        scanners::execution(&scanner_report, cli.scanner_execution.as_deref())?;
    if let Some(path) = cli.local_research.as_deref() {
        security_review["research"]["local_sources"] = security_review::local_research(path)?;
    }
    if !threat_model.is_null() {
        threat::link_scanner_leads(&mut threat_model, &security_review["findings"], &root);
        security_review["threat_model"] = threat_model.clone();
        let flows = threat_model["data_flows"].as_array().map_or(0, Vec::len);
        security_review["executive_summary"] = json!(format!("{} The local threat query pass found {} entry points, {} role checks and {} input-to-sink paths for review.",
            security_review["executive_summary"].as_str().unwrap_or_default(),
            threat_model["entry_points"].as_array().map_or(0,Vec::len),
            threat_model["role_model"]["guard_indicators"].as_array().map_or(0,Vec::len),flows));
    }
    if api_specs["files"].as_array().is_some_and(|a| !a.is_empty())
        || api_specs["limited"] == true
        || api_specs["errors"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    {
        let count = api_specs["files"].as_array().map_or(0, Vec::len);
        security_review["executive_summary"] = json!(format!(
            "{} {} repository API contract files were detected.",
            security_review["executive_summary"]
                .as_str()
                .unwrap_or_default(),
            count
        ));
        security_review["api_specs"] = api_specs;
    }
    if let Some(path) = cli.breachloom_results.as_deref() {
        let validation = security_review::breachloom_validation(path, &security_review)?;
        let confirmed = validation["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding["status"] == "confirmed")
            .count();
        security_review["coverage"]["external_validation"] = json!({"source":"breachloom",
            "audit_status":validation["audit_status"],"findings":validation["findings"].as_array().map_or(0,Vec::len),
            "partial":validation["partial"]});
        security_review["coverage"]["runtime"] = json!({"source":"breachloom",
            "state":if validation["partial"] == true {"external_in_progress"} else {"external_completed"},
            "tested_targets":1,"audit_status":validation["audit_status"]});
        security_review["risk_summary"]["external_confirmed"] = json!(confirmed);
        security_review["executive_summary"] = json!(format!("{} Breachloom reported {} confirmed findings for the imported audit; inspect its separate evidence and status.",
            security_review["executive_summary"].as_str().unwrap_or_default(),confirmed));
        security_review["breachloom_validation"] = validation;
        if confirmed > 0 {
            decision = "review_required";
        }
    }
    let mut output = json!({
        "security_scanners":scanner_report,
        "security_review":security_review,
        "schema_version":8, "quality":quality, "observations":observations, "mitigations":if stack["rust_files"]==0 {json!({})} else {mitigation::catalog()},
        "billing":billing, "trace":api.events,
        "runtime":{"inventory_ms":inventory_ms,"policy_ms":local_ms,
                   "total_ms":started.elapsed().as_millis(),"lines_read":lines},
        "project":project,
        "generated_at":generated_at,"inventory":stack,"mode":mode,
        "game_economy":economy,
        "section_selection":section_selection,"special_sections":specialist_sections,
        "research":plan,"summary":summary,"matches":hits,"unreadable":incomplete,
        "imported_results":rows,"decision":decision,"advisory_scores":score,
        "evidence_completion":completion,"api_errors":api.errors,"requests_attempted":api.calls,
        "scope":"See language coverage for parser and check details. Text checks and maintainability observations are advisory. Syntax checks do not compile code or run tests."
    });
    if spend_paused {
        output["decision"] = json!("incomplete");
        output["security_review"]["perplexity_audit"] =
            json!({"state":"paused_spend_budget","wave":0,"api_events":[]});
        eprintln!("Perplexity spend limit reached. No further requests will be sent.");
    } else if mode == "full" && !cli.audit_quick {
        match run_source_campaign(&cli, &root, CampaignInput::Fresh(&output)) {
            Ok(enriched) => output = enriched,
            Err(error) => {
                if let Some(rows) = output["api_errors"].as_array_mut() {
                    rows.push(json!(error));
                }
                output["decision"] = json!("incomplete");
            }
        }
    }
    security_review::refresh_priorities(&mut output["security_review"]);
    if let Some(path) = cli.breachloom_context.as_deref() {
        scanners::handoff(
            path,
            cli.breachloom_scope
                .as_deref()
                .ok_or("--breachloom-scope required")?,
            cli.breachloom_url
                .as_deref()
                .ok_or("--breachloom-url required")?,
            &cli.breachloom_credential_set_id,
            &output["security_review"],
            &output["research"],
        )?;
    }
    if let Some(path) = cli.dashboard {
        dashboard::write(&path, &output)?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?
    );
    Ok(match output["decision"].as_str().unwrap_or("incomplete") {
        "review_required" => 1,
        "incomplete" => 2,
        _ => 0,
    })
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // Scanner output may include source text. The scanner already logged the exit status.
            if !e.starts_with("Semgrep failed (exit ") {
                eprintln!("{e}");
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
