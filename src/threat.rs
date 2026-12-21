//! Optional local threat-surface queries. Static paths remain hypotheses.
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path, process::Command};
use tree_sitter::{Language, Parser};

const BUILTIN: &str = include_str!("../rules/threat-surfaces.yml");

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Result<Self, String> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "cyberplexity-threat-{}-{stamp}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|e| e.to_string())?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn execute(
    root: &Path,
    generated: Option<&Value>,
    phase: &'static str,
) -> Result<Value, String> {
    let scratch = Scratch::new()?;
    let builtin = scratch.0.join("builtin.yml");
    fs::write(&builtin, BUILTIN).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(
        std::env::var_os("CYBERPLEXITY_SEMGREP_BIN").unwrap_or_else(|| "semgrep".into()),
    );
    cmd.arg("scan").arg("--config").arg(&builtin);
    let mut generated_rules = Value::Null;
    let mut generated_path = None;
    if let Some(plan) = generated {
        generated_rules = compile_queries(plan)?;
        if !generated_rules["rules"]
            .as_array()
            .is_some_and(Vec::is_empty)
        {
            let path = scratch.0.join("agent.yml");
            fs::write(&path, generated_rules.to_string()).map_err(|e| e.to_string())?;
            cmd.arg("--config").arg(&path);
            generated_path = Some(path);
        }
    }
    cmd.args([
        "--json",
        "--metrics",
        "off",
        "--disable-version-check",
        "--no-rewrite-rule-ids",
        "--timeout",
        "10",
        "--jobs",
        "2",
    ])
    .args([
        "--exclude",
        "target",
        "--exclude",
        "node_modules",
        "--exclude",
        "vendor",
        "--exclude",
        "dist",
        "--exclude",
        "build",
        "--exclude",
        ".venv",
        "--exclude",
        "*.test.*",
        "--exclude",
        "*.spec.*",
        "--exclude",
        "__tests__",
        "--exclude",
        "e2e-tests",
    ])
    .arg(root);
    let mut skipped_rules = vec![];
    let started = std::time::Instant::now();
    let mut attempts = 0;
    let output = loop {
        attempts += 1;
        eprintln!("[scanners] Semgrep {phase}: started · attempt={attempts}");
        let output = cmd.output().map_err(|e| {
            eprintln!(
                "[scanners] Semgrep {phase}: could not start ({:?})",
                e.kind()
            );
            format!("Semgrep could not start: {e}")
        })?;
        if output.status.success() {
            break output;
        }
        let invalid = serde_json::from_slice::<Value>(&output.stdout)
            .ok()
            .and_then(|v| v["errors"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|e| e["rule_id"].as_str().map(str::to_owned))
            .filter(|id| id.starts_with("cyberplexity.agent."))
            .collect::<Vec<_>>();
        let before = generated_rules["rules"].as_array().map_or(0, Vec::len);
        if invalid.is_empty() || generated_path.is_none() || before == 0 {
            break output;
        }
        if let Some(rules) = generated_rules["rules"].as_array_mut() {
            rules.retain(|rule| !invalid.iter().any(|id| rule["id"] == *id));
        }
        if generated_rules["rules"].as_array().map_or(0, Vec::len) == before {
            break output;
        }
        skipped_rules.extend(invalid);
        eprintln!(
            "[scanners] Semgrep {phase}: retrying · skipped rules={}",
            skipped_rules.len()
        );
        if let Some(path) = generated_path.as_ref() {
            fs::write(path, generated_rules.to_string()).map_err(|e| e.to_string())?;
        }
    };
    let elapsed = started.elapsed().as_millis();
    if !output.status.success() {
        eprintln!(
            "[scanners] Semgrep {phase}: failed · {} · {elapsed} ms",
            output.status
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let diagnostic = stderr
            .chars()
            .rev()
            .take(2000)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let output_tail = stdout
            .chars()
            .rev()
            .take(2000)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>();
        return Err(format!(
            "Semgrep failed (exit {}): stderr: {}; stdout: {}",
            output.status, diagnostic, output_tail
        ));
    }
    if output.stdout.len() > 64 * 1024 * 1024 {
        eprintln!("[scanners] Semgrep {phase}: output too large · {elapsed} ms");
        return Err("Semgrep output exceeds 64 MB".into());
    }
    let mut raw: Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        eprintln!("[scanners] Semgrep {phase}: invalid JSON · {elapsed} ms");
        format!("Semgrep JSON: {e}")
    })?;
    eprintln!("{}", semgrep_summary(phase, &raw, elapsed));
    hydrate_matches(&mut raw, root);
    let mut model = project(&raw, root);
    model["skipped_generated_rules"] = json!(skipped_rules);
    resolve_handlers(root, &mut model);
    Ok(model)
}

fn semgrep_summary(phase: &str, raw: &Value, elapsed: u128) -> String {
    let errors = raw["errors"].as_array().map_or(0, Vec::len);
    let files = raw["paths"]["scanned"].as_array().map(Vec::len);
    let matches = raw["results"].as_array().map(Vec::len);
    let status = if matches.is_none() {
        "invalid output"
    } else if errors > 0 || files == Some(0) {
        "partial"
    } else {
        "completed"
    };
    let count = |n: Option<usize>| n.map_or_else(|| "unknown".to_string(), |v| v.to_string());
    format!("[scanners] Semgrep {phase}: {status} · files={} · matches={} · errors={errors} · {elapsed} ms",
        count(files), count(matches))
}

// Recent Semgrep JSON omits metavars and substitutes a placeholder for lines.
// Recover only the matched source prefix for route metadata; no source is copied
// into the final threat model. Older Semgrep output already carries metavars.
fn hydrate_matches(raw: &mut Value, root: &Path) {
    let Some(rows) = raw["results"].as_array_mut() else {
        return;
    };
    let mut cache = std::collections::HashMap::<String, Vec<u8>>::new();
    for row in rows {
        if row["extra"]["metavars"].is_object() {
            continue;
        }
        let Some(path) = row["path"].as_str() else {
            continue;
        };
        let Ok(relative) = Path::new(path).strip_prefix(root) else {
            continue;
        };
        if relative
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            continue;
        }
        let source = cache.entry(path.to_owned()).or_insert_with(|| {
            let Ok(meta) = fs::metadata(path) else {
                return vec![];
            };
            if meta.len() > 2 * 1024 * 1024 {
                return vec![];
            }
            fs::read(path).unwrap_or_default()
        });
        let start = row["start"]["offset"].as_u64().unwrap_or(u64::MAX) as usize;
        let end = row["end"]["offset"].as_u64().unwrap_or(0) as usize;
        if start >= source.len() || end <= start {
            continue;
        }
        let prefix = String::from_utf8_lossy(
            &source[start..end.min(start.saturating_add(4096)).min(source.len())],
        );
        row["extra"]["lines"] = json!(prefix.as_ref());
        let rule = row["check_id"].as_str().unwrap_or_default();
        if !rule.contains(".entry.") && row["extra"]["metadata"]["query_target"] != "entry" {
            continue;
        }
        let open =
            if rule.contains(".rust.") || row["extra"]["metadata"]["query_language"] == "rust" {
                prefix
                    .find(".route(")
                    .map(|i| i + ".route".len())
                    .or_else(|| prefix.find('('))
            } else {
                prefix.find('(')
            };
        let Some(open) = open else {
            continue;
        };
        let after = &prefix[open + 1..];
        let Some(quote_at) = after
            .char_indices()
            .find(|(_, c)| matches!(c, '\'' | '"' | '`'))
            .map(|(i, _)| i)
        else {
            continue;
        };
        if !after[..quote_at].trim().is_empty() {
            continue;
        }
        let quote = after.as_bytes()[quote_at];
        let literal = &after[quote_at..];
        let mut end_quote = None;
        let mut escaped = false;
        for (i, b) in literal.as_bytes().iter().enumerate().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if *b == b'\\' {
                escaped = true;
                continue;
            }
            if *b == quote {
                end_quote = Some(i);
                break;
            }
        }
        let Some(end_quote) = end_quote else {
            continue;
        };
        let path_literal = &literal[..=end_quote];
        let line = row["start"]["line"].as_u64().unwrap_or(0)
            + prefix[..open + 1 + quote_at]
                .bytes()
                .filter(|b| *b == b'\n')
                .count() as u64;
        row["extra"]["metavars"] =
            json!({"$PATH":{"abstract_content":path_literal,"start":{"line":line}}});
    }
}

fn handler_definitions(root: &Path, file: &str) -> Vec<(String, Value)> {
    let (language, is_go): (Language, bool) =
        match Path::new(file).extension().and_then(|x| x.to_str()) {
            Some("js" | "jsx" | "mjs" | "cjs") => (tree_sitter_javascript::LANGUAGE.into(), false),
            Some("ts") => (tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(), false),
            Some("tsx") => (tree_sitter_typescript::LANGUAGE_TSX.into(), false),
            Some("go") => (tree_sitter_go::LANGUAGE.into(), true),
            _ => return vec![],
        };
    let Ok(canonical_root) = root.canonicalize() else {
        return vec![];
    };
    let Ok(path) = root.join(file).canonicalize() else {
        return vec![];
    };
    if !path.starts_with(canonical_root)
        || fs::metadata(&path).map_or(true, |m| m.len() > 1024 * 1024)
    {
        return vec![];
    }
    let Ok(source) = fs::read(&path) else {
        return vec![];
    };
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return vec![];
    }
    let Some(tree) = parser.parse(&source, None) else {
        return vec![];
    };
    let mut out = vec![];
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let valid = match node.kind() {
            "function_declaration" => true,
            "variable_declarator" if !is_go => {
                node.child_by_field_name("value").is_some_and(|value| {
                    matches!(value.kind(), "arrow_function" | "function_expression")
                })
            }
            _ => false,
        };
        if valid {
            if let Some(name) = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(&source).ok())
            {
                let first = node.start_position().row + 1;
                let end = node.end_position();
                let last = end.row + usize::from(end.column > 0);
                out.push((
                    name.to_owned(),
                    json!({"file":file,"line":first,"end_line":last}),
                ));
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    out
}

fn resolve_handlers(root: &Path, model: &mut Value) {
    let Some(routes) = model["entry_points"].as_array_mut() else {
        return;
    };
    let mut cache: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
    for route in routes {
        let Some(file) = route["location"]["file"].as_str() else {
            continue;
        };
        let Some(handler) = route["handler"].as_str() else {
            continue;
        };
        if handler.is_empty()
            || !handler
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            continue;
        }
        let definitions = cache
            .entry(file.to_owned())
            .or_insert_with(|| handler_definitions(root, file));
        let mut matches = definitions.iter().filter(|(name, _)| name == handler);
        let Some((_, location)) = matches.next() else {
            continue;
        };
        if matches.next().is_none() {
            route["handler_location"] = location.clone();
            route["handler_resolution"] = json!("unique_same_file_definition");
        } else {
            route["handler_resolution"] = json!("ambiguous_same_file_definition");
        }
    }
}

fn compile_queries(plan: &Value) -> Result<Value, String> {
    let rows = plan["queries"]
        .as_array()
        .ok_or("Threat query plan lacks queries")?;
    if rows.len() > 8 {
        return Err("Threat query plan exceeds eight rules".into());
    }
    let mut rules = vec![];
    for (i, row) in rows.iter().enumerate() {
        let lang = row["language"]
            .as_str()
            .ok_or("Threat query language missing")?;
        if !matches!(
            lang,
            "python"
                | "javascript"
                | "typescript"
                | "go"
                | "java"
                | "rust"
                | "ruby"
                | "php"
                | "csharp"
        ) {
            return Err("Unsupported threat query language".into());
        }
        let mode = row["mode"].as_str().ok_or("Threat query mode missing")?;
        let purpose = row["purpose"]
            .as_str()
            .ok_or("Threat query purpose missing")?;
        if purpose.is_empty() || purpose.len() > 180 {
            return Err("Invalid threat query purpose".into());
        }
        let mut rule = json!({"id":format!("cyberplexity.agent.q{}",i+1),"languages":[lang],
            "severity":"WARNING","message":purpose,"metadata":{"query_mode":mode,
                "query_target":row["target_kind"].as_str().unwrap_or("other"),"query_language":lang}});
        let target = rule["metadata"]["query_target"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if !matches!(
            target.as_str(),
            "entry" | "input" | "guard" | "asset" | "sink" | "flow" | "other"
        ) {
            return Err("Unsupported threat query target".into());
        }
        if (mode == "taint" && !matches!(target.as_str(), "flow" | "other"))
            || (target == "flow" && mode != "taint")
        {
            return Err("Threat query target requires a compatible mode".into());
        }
        match mode {
            "search" => {
                let search_pattern = pattern(&row["pattern"])?;
                if target == "entry" && !search_pattern.contains("$PATH") {
                    return Err("Entry query must bind $PATH".into());
                }
                rule["pattern"] = json!(search_pattern);
            }
            "taint" => {
                let sources = patterns(&row["sources"])?;
                let sinks = patterns(&row["sinks"])?;
                rule["mode"] = json!("taint");
                rule["pattern-sources"] = json!(sources
                    .iter()
                    .map(|s| json!({"pattern":s}))
                    .collect::<Vec<_>>());
                rule["pattern-sinks"] = json!(sinks
                    .iter()
                    .map(|s| json!({"pattern":s}))
                    .collect::<Vec<_>>());
            }
            _ => return Err("Unsupported threat query mode".into()),
        }
        rules.push(rule);
    }
    Ok(json!({"rules":rules}))
}

fn query_key(candidate: &Value) -> String {
    format!(
        "{}\0{}\0{}\0{}\0{}\0{}",
        candidate["language"],
        candidate["target_kind"],
        candidate["mode"],
        candidate["pattern"],
        candidate["sources"],
        candidate["sinks"]
    )
}

pub fn normalize_agent_plan(raw: &Value) -> Value {
    let mut queries = vec![];
    let mut adjustments = vec![];
    let mut seen = std::collections::BTreeSet::new();
    for (i, row) in raw["queries"]
        .as_array()
        .into_iter()
        .flatten()
        .take(4)
        .enumerate()
    {
        let mut candidate = row.clone();
        for field in ["sources", "sinks"] {
            if let Some(patterns) = candidate[field].as_array() {
                if patterns.len() > 3 {
                    candidate[field] = json!(patterns.iter().take(3).collect::<Vec<_>>());
                    adjustments.push(format!(
                        "Query {}: kept the first three {field} patterns",
                        i + 1
                    ));
                }
            }
        }
        match compile_queries(&json!({"queries":[candidate.clone()]})) {
            Ok(_) => {
                if seen.insert(query_key(&candidate)) {
                    queries.push(candidate);
                } else {
                    adjustments.push(format!("Query {}: duplicate skipped", i + 1));
                }
            }
            Err(error) => adjustments.push(format!("Query {}: skipped ({error})", i + 1)),
        }
    }
    let gaps = raw["gaps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|s| s.len() <= 250)
        .take(6)
        .collect::<Vec<_>>();
    json!({"queries":queries,"gaps":gaps,"adjustments":adjustments})
}

pub fn combine_agent_plans(first: &Value, second: &Value) -> Value {
    let mut queries = first["queries"].as_array().cloned().unwrap_or_default();
    let mut adjustments = first["adjustments"].as_array().cloned().unwrap_or_default();
    let mut keys = queries
        .iter()
        .map(query_key)
        .collect::<std::collections::BTreeSet<_>>();
    for row in second["queries"].as_array().into_iter().flatten() {
        if keys.insert(query_key(row)) && queries.len() < 8 {
            queries.push(row.clone());
        } else {
            adjustments.push(json!("Second pass: duplicate or excess query skipped"));
        }
    }
    adjustments.extend(
        second["adjustments"]
            .as_array()
            .into_iter()
            .flatten()
            .cloned(),
    );
    let mut gaps = vec![];
    let mut seen = std::collections::BTreeSet::new();
    for row in first["gaps"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(second["gaps"].as_array().into_iter().flatten())
    {
        if let Some(gap) = row.as_str() {
            if seen.insert(gap.to_owned()) && gaps.len() < 12 {
                gaps.push(gap.to_owned());
            }
        }
    }
    json!({"queries":queries,"gaps":gaps,"adjustments":adjustments,
        "rounds":[{"gaps":first["gaps"],"queries":first["queries"]},
            {"gaps":second["gaps"],"queries":second["queries"]}]})
}
fn pattern(value: &Value) -> Result<&str, String> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 240 && !s.contains('\0'))
        .ok_or_else(|| "Invalid Semgrep pattern".into())
}
fn patterns(value: &Value) -> Result<Vec<&str>, String> {
    let list = value
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 3)
        .ok_or("Threat query sources/sinks must have one to three patterns")?;
    list.iter().map(pattern).collect()
}

pub fn ground_analysis(raw: &Value, model: &Value, specs: &Value) -> Result<Value, String> {
    let mut ids = std::collections::BTreeSet::new();
    for key in [
        "entry_points",
        "inputs",
        "data_assets",
        "sinks",
        "data_flows",
        "query_observations",
    ] {
        for row in model[key].as_array().into_iter().flatten() {
            if let Some(id) = row["id"].as_str() {
                ids.insert(id);
            }
        }
    }
    for row in model["role_model"]["guard_indicators"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(id) = row["id"].as_str() {
            ids.insert(id);
        }
    }
    for row in specs["operations"].as_array().into_iter().flatten() {
        if let Some(id) = row["id"].as_str() {
            ids.insert(id);
        }
    }
    let summary = raw["summary"]
        .as_str()
        .filter(|s| s.len() <= 800)
        .ok_or("Invalid threat summary")?;
    let mut out = json!({"state":"unverified_hypotheses","summary":summary});
    for key in ["actors", "assets", "invariants", "attack_ideas"] {
        let max_items = match key {
            "actors" | "assets" => 12,
            "invariants" => 16,
            _ => 20,
        };
        let rows = raw[key]
            .as_array()
            .filter(|a| a.len() <= max_items)
            .ok_or("Invalid threat analysis list")?;
        let mut kept = vec![];
        for row in rows {
            let field = if matches!(key, "actors" | "assets") {
                "name"
            } else {
                "statement"
            };
            if !row[field]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 400)
            {
                continue;
            }
            if !matches!(key, "actors" | "assets")
                && !row["validation_step"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 400)
            {
                continue;
            }
            let basis = row["basis_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|id| ids.contains(id))
                .take(8)
                .collect::<Vec<_>>();
            if basis.is_empty() {
                continue;
            }
            kept.push(if matches!(key,"actors"|"assets") {json!({"name":row[field],"basis_ids":basis})}
                else {json!({"statement":row[field],"basis_ids":basis,"validation_step":row["validation_step"]})});
        }
        out[key] = json!(kept);
    }
    out["unknowns"] = json!(raw["unknowns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|s| s.len() <= 250)
        .take(8)
        .collect::<Vec<_>>());
    Ok(out)
}

fn case_id(route: Option<&Value>, operation: Option<&Value>) -> String {
    let key = format!(
        "{}\0{}",
        route.map_or("", |r| r["id"].as_str().unwrap_or_default()),
        operation.map_or("", |o| o["id"].as_str().unwrap_or_default())
    );
    let hash = key.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    format!("C-{hash:016x}")
}
fn handler_span(route: &Value) -> Option<&Value> {
    if !route["handler_location"].is_null() {
        return Some(&route["handler_location"]);
    }
    (route["location"]["end_line"].as_u64().unwrap_or(0)
        > route["location"]["line"].as_u64().unwrap_or(0))
    .then_some(&route["location"])
}
fn enclosed(route: &Value, point: &Value) -> bool {
    let Some(loc) = handler_span(route) else {
        return false;
    };
    let first = loc["line"].as_u64().unwrap_or(0);
    let last = loc["end_line"].as_u64().unwrap_or(0);
    let at = point["location"]["line"].as_u64().unwrap_or(0);
    first > 0 && at >= first && at <= last && loc["file"] == point["location"]["file"]
}
fn ids_in_route(route: &Value, points: &Value) -> Vec<Value> {
    points
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| enclosed(route, p))
        .map(|p| p["id"].clone())
        .take(40)
        .collect()
}
fn audit_case(route: Option<&Value>, operation: Option<&Value>, model: &Value) -> Value {
    let route_id = route.map(|r| r["id"].clone()).unwrap_or(Value::Null);
    let op_id = operation.map(|o| o["id"].clone()).unwrap_or(Value::Null);
    let linked = route.and_then(handler_span).is_some();
    let guards = route
        .map(|r| ids_in_route(r, &model["role_model"]["guard_indicators"]))
        .unwrap_or_default();
    let inputs = route
        .map(|r| ids_in_route(r, &model["inputs"]))
        .unwrap_or_default();
    let assets = route
        .map(|r| ids_in_route(r, &model["data_assets"]))
        .unwrap_or_default();
    let sinks = route
        .map(|r| ids_in_route(r, &model["sinks"]))
        .unwrap_or_default();
    let flows = route
        .map(|r| ids_in_route(r, &model["data_flows"]))
        .unwrap_or_default();
    let path = operation.map_or_else(
        || {
            route
                .map_or("", |r| r["route"].as_str().unwrap_or_default())
                .to_owned()
        },
        |o| o["path"].as_str().unwrap_or_default().to_owned(),
    );
    let method = operation.map_or_else(
        || {
            route
                .and_then(|r| r["http_methods"].as_array())
                .filter(|methods| methods.len() == 1)
                .and_then(|methods| methods[0].as_str())
                .unwrap_or("HTTP method unknown")
        },
        |o| o["method"].as_str().unwrap_or("HTTP method unknown"),
    );
    let auth = operation.map_or("unspecified", |o| {
        o["auth_declaration"].as_str().unwrap_or("unspecified")
    });
    let mut basis = vec![];
    if !op_id.is_null() {
        basis.push(op_id.clone());
    }
    if !route_id.is_null() {
        basis.push(route_id.clone());
    }
    let mut invariants = vec![];
    let mut ideas = vec![];
    if matches!(auth, "declared" | "inherited" | "directive_present") {
        invariants.push(json!({"statement":format!("Declared authentication for {method} {path} should be enforced on the matching implementation path."),
            "basis_ids":basis,"kind":"contract_expectation","validation_state":"not_performed"}));
        ideas.push(json!({"class":"auth_enforcement","step":"Compare the documented authentication requirement with handler dependencies and middleware; then test only on an authorized target.",
            "basis_ids":basis,"state":"needs_validation"}));
    }
    let has_object_id = path
        .split('/')
        .any(|part| part.starts_with('{') || part.starts_with('<') || part.starts_with(':'))
        || operation.is_some_and(|o| {
            o["inputs"].as_array().is_some_and(|inputs| {
                inputs.iter().any(|input| {
                    input["name"].as_str().is_some_and(|name| {
                        let lower = name.to_ascii_lowercase();
                        lower == "id" || lower.ends_with("_id") || name.ends_with("Id")
                    })
                })
            })
        });
    if has_object_id {
        invariants.push(json!({"statement":"A caller should access only resource identifiers permitted by its effective role and ownership policy.",
            "basis_ids":basis,"kind":"hypothesis","validation_state":"not_performed"}));
        ideas.push(json!({"class":"object_authorization","step":"Use two authorized identities with distinct resources; compare read and write behavior for each other's identifiers within the approved scope.",
            "basis_ids":basis,"state":"needs_validation"}));
    }
    let mutating = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE" | "MUTATION");
    if mutating
        && (!assets.is_empty() || operation.is_some_and(|o| o["request_body_declared"] == true))
    {
        invariants.push(json!({"statement":"A state-changing operation should enforce the intended actor, object and state-transition rules before modifying protected data.",
            "basis_ids":basis,"kind":"hypothesis","validation_state":"not_performed"}));
        ideas.push(json!({"class":"state_transition","step":"Map allowed and forbidden state changes for each testing identity; compare before and after state, and test repeat or out-of-order requests within scope.",
            "basis_ids":basis,"state":"needs_validation"}));
    }
    if mutating
        && operation.is_some_and(|o| {
            o["request_body_declared"] == true
                || o["inputs"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|i| i["in"] == "body"))
        })
    {
        ideas.push(json!({"class":"property_authorization","step":"Compare accepted request fields with the intended writable fields for each role; test whether protected ownership, role or state properties can be changed by a lower-privilege identity.",
            "basis_ids":basis,"state":"needs_validation"}));
    }
    if !sinks.is_empty() && flows.is_empty() {
        ideas.push(json!({"class":"sink_reachability","step":"Trace the observed sink backward to its inputs and guards; determine whether external input can reach it before attempting any safe reproduction.",
            "basis_ids":sinks,"state":"needs_validation"}));
    }
    if !flows.is_empty() {
        ideas.push(json!({"class":"input_to_sink","step":"Trace the static source-to-sink path through guards and sanitizers, then reproduce safely in the authorized environment.",
            "basis_ids":flows,"state":"needs_validation"}));
    }
    let mut unknowns = if route.is_none() {
        if operation.is_some_and(|o| o["match_state"] == "observed_method_mismatch") {
            vec!["No route with a compatible HTTP method was matched by the current query pack."]
        } else {
            vec!["No implementation route was matched by the current query pack."]
        }
    } else if !linked {
        vec!["The route registration does not expose a complete handler body; guard and sink association is unknown."]
    } else if guards.is_empty() {
        vec!["No role-check indicator appeared inside the matched handler span; middleware and called functions remain unexamined."]
    } else {
        vec!["A role-check indicator appears in the handler span; its effectiveness and control-flow dominance are unverified."]
    };
    if route.is_some_and(|r| !r["handler_location"].is_null()) {
        unknowns.push("The named handler was resolved by a unique same-file definition; middleware, wrappers, imports and deployed call paths remain unverified.");
    }
    if let Some(op) = operation {
        if op["match_state"] == "ambiguous_route_shape_match" {
            unknowns.push("Multiple route declarations share this contract path; determine which implementation is deployed.");
        }
        if route.is_some_and(|r| r["http_methods"].as_array().is_none_or(Vec::is_empty)) {
            unknowns.push("The HTTP method was not resolved from the matched route syntax.");
        }
        if op["match_state"] == "observed_method_mismatch" {
            unknowns.push("Observed code routes with this path declare other HTTP methods; the current query pack may miss the intended implementation.");
        }
    }
    json!({"id":case_id(route,operation),"route_id":route_id,"api_operation_id":op_id,
        "path":path,"method":method,"auth_declaration":auth,
        "evidence_association":if route.is_none(){"contract_only"}else if operation.is_some_and(|o|o["match_state"]=="ambiguous_route_shape_match"){"ambiguous_route_shape"}else if route.is_some_and(|r| !r["handler_location"].is_null()){"resolved_handler_reference"}else if linked{"lexical_handler_span"}else{"route_registration_only"},
        "guard_ids":guards,"input_ids":inputs,"data_asset_ids":assets,"sink_ids":sinks,"flow_ids":flows,
        "invariants":invariants,"attack_ideas":ideas,"unknowns":unknowns,"validation_state":"not_performed"})
}
pub fn link_audit_cases(model: &mut Value, specs: &Value) {
    if model.is_null() {
        return;
    }
    let routes = model["entry_points"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let operations = specs["operations"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut cases = vec![];
    for route in routes {
        let related = operations
            .iter()
            .filter(|o| {
                o["matched_code_entries"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(&route["id"]))
            })
            .collect::<Vec<_>>();
        if related.is_empty() {
            cases.push(audit_case(Some(route), None, model));
        } else {
            for op in related {
                cases.push(audit_case(Some(route), Some(op), model));
            }
        }
    }
    for op in operations {
        if op["matched_code_entries"]
            .as_array()
            .is_none_or(Vec::is_empty)
        {
            cases.push(audit_case(None, Some(op), model));
        }
    }
    model["audit_cases"] = json!(cases);
}

fn repo_file(root: &Path, raw: &str) -> Option<String> {
    let path = Path::new(raw.strip_prefix("file://").unwrap_or(raw));
    let relative = if path.is_absolute() {
        path.strip_prefix(root).ok()?
    } else {
        path
    };
    let mut parts = vec![];
    for part in relative.components() {
        match part {
            std::path::Component::Normal(name) => parts.push(name.to_str()?.to_owned()),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn in_handler(root: &Path, route: &Value, location: &Value) -> bool {
    let Some(span) = handler_span(route) else {
        return false;
    };
    let first = span["line"].as_u64().unwrap_or(0);
    let last = span["end_line"].as_u64().unwrap_or(0);
    let at = location["line"].as_u64().unwrap_or(0);
    let same_file = match (
        repo_file(root, location["file"].as_str().unwrap_or_default()),
        repo_file(root, span["file"].as_str().unwrap_or_default()),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    first > 0 && last >= first && (first..=last).contains(&at) && same_file
}

pub fn link_scanner_leads(model: &mut Value, findings: &Value, root: &Path) {
    if model.is_null() {
        return;
    }
    let routes = model["entry_points"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let Some(cases) = model["audit_cases"].as_array_mut() else {
        return;
    };
    for case in cases {
        let route = routes
            .iter()
            .find(|route| route["id"] == case["route_id"] && !case["route_id"].is_null());
        let mut leads = vec![];
        if let Some(route) = route {
            for finding in findings.as_array().into_iter().flatten() {
                if finding["category"] != "sast" {
                    continue;
                }
                let association = if in_handler(root, route, &finding["location"]) {
                    Some(("primary_location_in_handler", None))
                } else {
                    finding["evidence"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .flat_map(|evidence| {
                            evidence["flow_steps"].as_array().into_iter().flatten()
                        })
                        .enumerate()
                        .find(|(_, step)| in_handler(root, route, step))
                        .map(|(index, _)| ("flow_step_in_handler", Some(index)))
                };
                if let Some((kind, index)) = association {
                    leads.push(json!({"finding_id":finding["id"],"association":kind,
                        "flow_step_index":index,"state":"unverified_signal"}));
                }
            }
        }
        case["scanner_leads"] = json!(leads);
    }
}

fn compact(value: &Value) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(160)
        .collect()
}
fn metavariable(row: &Value, name: &str) -> String {
    compact(&row["extra"]["metavars"][name]["abstract_content"])
}
fn route_methods(rule: &str, row: &Value) -> Vec<&'static str> {
    let start = row["start"]["line"].as_u64().unwrap_or(0);
    let path_line = row["extra"]["metavars"]["$PATH"]["start"]["line"]
        .as_u64()
        .unwrap_or(0);
    let lines = row["extra"]["lines"]
        .as_str()
        .unwrap_or_default()
        .lines()
        .collect::<Vec<_>>();
    let offset = path_line.saturating_sub(start) as usize;
    let line = lines.get(offset).copied().unwrap_or_default();
    if line.is_empty() {
        return vec![];
    }
    let prefix = lines
        .iter()
        .take(offset.saturating_add(1))
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    let methods = [
        ("get", "GET"),
        ("post", "POST"),
        ("put", "PUT"),
        ("patch", "PATCH"),
        ("delete", "DELETE"),
    ];
    if rule.contains(".entry.python.flask") {
        let Some((_, declared)) = line.split_once("methods=") else {
            return vec![];
        };
        let Some((declared, _)) = declared.split_once(']') else {
            return vec![];
        };
        return methods
            .iter()
            .filter(|(_, method)| {
                declared.contains(&format!("\"{method}\""))
                    || declared.contains(&format!("'{method}'"))
            })
            .map(|(_, method)| *method)
            .collect();
    }
    for (lower, upper) in methods {
        let matched = if rule.contains(".entry.java.") {
            let annotation = format!("@{}Mapping(", upper[..1].to_owned() + &lower[1..]);
            prefix.contains(&annotation)
        } else if rule.contains(".entry.go.") {
            prefix.contains(&format!(".{upper}("))
        } else if rule.contains(".entry.rust.") {
            let path = metavariable(row, "$PATH");
            line.split_once(&path)
                .is_some_and(|(_, after)| after.contains(&format!("{lower}(")))
        } else {
            prefix.contains(&format!(".{lower}("))
        };
        if matched {
            return vec![upper];
        }
    }
    vec![]
}
fn location(root: &Path, row: &Value) -> Option<Value> {
    let path = Path::new(row["path"].as_str()?);
    let relative = path.strip_prefix(root).ok()?;
    Some(
        json!({"file":relative.to_string_lossy(),"line":row["start"]["line"],
        "end_line":row["end"]["line"]}),
    )
}
fn observation_id(rule: &str, where_: &Value, column: &Value) -> String {
    let key = format!(
        "{}\0{}\0{}\0{}",
        rule,
        where_["file"].as_str().unwrap_or_default(),
        where_["line"],
        column
    );
    let hash = key.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    format!("T-{hash:016x}")
}
fn flow_trace(row: &Value) -> Value {
    let trace = &row["extra"]["dataflow_trace"];
    if trace.is_null() {
        return Value::Null;
    }
    json!({"source":compact(&trace["taint_source"][1][1]),
        "sink":compact(&trace["taint_sink"][1][1]),
        "intermediate":trace["intermediate_vars"].as_array().into_iter().flatten()
            .take(12).map(|v| json!({"expression":compact(&v["content"]),"line":v["location"]["start"]["line"]})).collect::<Vec<_>>()})
}
fn dedupe_routes(mut routes: Vec<Value>) -> Vec<Value> {
    routes.sort_by_key(|r| {
        r["query_id"]
            .as_str()
            .is_some_and(|id| id.contains(".agent."))
    });
    let mut out: Vec<Value> = vec![];
    let mut seen = BTreeMap::<String, Vec<usize>>::new();
    for mut route in routes {
        let key = format!(
            "{}\0{}\0{}\0{}",
            route["location"]["file"],
            route["location"]["line"],
            route["route"],
            route["http_methods"]
        );
        let query_id = route["query_id"].clone();
        let index = seen.get(&key).and_then(|indices| {
            indices.iter().copied().find(|&i| {
                out[i]["handler"] == route["handler"]
                    || out[i]["handler"] == ""
                    || route["handler"] == ""
            })
        });
        if let Some(index) = index {
            if out[index]["handler"] == "" && route["handler"] != "" {
                out[index]["handler"] = route["handler"].clone();
            }
            if let Some(ids) = out[index]["query_ids"].as_array_mut() {
                if !ids.contains(&query_id) {
                    ids.push(query_id);
                }
            } else {
                out[index]["query_ids"] = json!([query_id]);
            }
        } else {
            route["query_ids"] = json!([query_id]);
            seen.entry(key).or_default().push(out.len());
            out.push(route);
        }
    }
    out
}
fn project(raw: &Value, root: &Path) -> Value {
    let mut routes = vec![];
    let mut guards = vec![];
    let mut inputs = vec![];
    let mut flows = vec![];
    let mut sinks = vec![];
    let mut assets = vec![];
    let mut query_observations = vec![];
    let mut match_counts = BTreeMap::<String, usize>::new();
    let mut truncated = false;
    let mut roles = std::collections::BTreeSet::new();
    let rows = raw["results"].as_array().map_or(&[][..], Vec::as_slice);
    for row in rows.iter().take(50_000) {
        let Some(where_) = location(root, row) else {
            continue;
        };
        let rule = row["check_id"].as_str().unwrap_or_default();
        let kind = if rule.contains(".agent.") {
            match row["extra"]["metadata"]["query_target"]
                .as_str()
                .unwrap_or_default()
            {
                "entry" if !metavariable(row, "$PATH").is_empty() => "entry",
                "input" => "input",
                "guard" => "role",
                "asset" => "asset",
                "sink" => "sink",
                "flow" => "flow_candidate",
                _ if row["extra"]["metadata"]["query_mode"] == "taint" => "flow_candidate",
                _ => "query_observation",
            }
        } else if rule.contains(".entry.") {
            "entry"
        } else if rule.contains(".input.") {
            "input"
        } else if rule.contains(".role.") {
            "role"
        } else if rule.contains(".asset.") {
            "asset"
        } else if rule.contains(".sink.") {
            "sink"
        } else if rule.contains(".flow.") {
            "flow_candidate"
        } else {
            "other"
        };
        let count = match_counts.entry(kind.to_owned()).or_default();
        *count += 1;
        let limit = match kind {
            "entry" => 2500,
            "input" => 2000,
            "asset" => 4000,
            "role" | "sink" | "flow_candidate" => 1000,
            "query_observation" => 500,
            _ => 0,
        };
        if *count > limit {
            truncated = true;
            continue;
        }
        let id = observation_id(rule, &where_, &row["start"]["col"]);
        let role = metavariable(row, "$ROLE");
        if !role.is_empty() {
            roles.insert(role.clone());
        }
        let methods = if kind == "entry" {
            route_methods(rule, row)
        } else {
            vec![]
        };
        let point = json!({"id":id,"kind":kind,"query_id":rule,"location":where_,
            "route":metavariable(row,"$PATH"),"handler":metavariable(row,"$HANDLER"),
            "http_methods":methods,"method_basis":if methods.is_empty(){"unknown"}else{"route_syntax"},
            "role":role,"message":compact(&row["extra"]["message"]),"flow_trace":flow_trace(row),
            "state":"static_observation"});
        match kind {
            "entry" => routes.push(point.clone()),
            "role" => guards.push(point.clone()),
            "input" => inputs.push(point.clone()),
            "flow_candidate" => flows.push(point.clone()),
            "sink" => sinks.push(point.clone()),
            "asset" => assets.push(point.clone()),
            "query_observation" => query_observations.push(point),
            _ => {}
        }
    }
    truncated |= rows.len() > 50_000;
    let routes = dedupe_routes(routes);
    let trust_boundaries = routes
        .iter()
        .map(|p| {
            json!({"kind":"external_http_to_handler",
        "entry_id":p["id"],"state":"inferred_from_route"})
        })
        .collect::<Vec<_>>();
    let errors = raw["errors"].as_array().map_or(&[][..], Vec::as_slice);
    let attack_vectors = flows.iter().map(|p|json!({"class":if p["query_id"].as_str().unwrap_or_default().contains(".agent.") {"agent_proposed_flow"} else {"request_to_command"},"evidence_id":p["id"],"state":"needs_validation"})).collect::<Vec<_>>();
    json!({"schema_version":"threat-model-v1","state":if errors.is_empty() && !truncated && raw["paths"]["scanned"].as_array().is_some_and(|a|!a.is_empty()) {"partial_model"} else {"incomplete"},
        "engine":{"name":"semgrep","version":raw["version"],"scanned_files":raw["paths"]["scanned"].as_array().map_or(0,Vec::len),
            "rules":"bundled_and_optional_agent_queries","errors":errors.iter().take(20).map(|e|compact(&e["message"])).collect::<Vec<_>>(),
            "error_count":errors.len(),"match_counts":match_counts,"truncated":truncated},
        "entry_points":routes,"inputs":inputs,"role_model":{"observed_roles":roles,"guard_indicators":guards,"completeness":"unknown"},
        "data_assets":assets,"sinks":sinks,"data_flows":flows,
        "trust_boundaries":trust_boundaries,
        "attack_vectors":attack_vectors,
        "query_observations":query_observations,
        "limitations":["Routes and role checks are syntax matches, not a complete authorization model.",
            "Semgrep taint results suggest a code path but do not establish exploitability or a bypass.",
            "Missing matches do not prove absence; framework, language and scan coverage vary."]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn semgrep_log_contains_only_counts_and_phase() {
        let raw = json!({"paths":{"scanned":["private.rs"]},"results":[{"text":"private"}],
            "errors":[{"message":"private"}]});
        assert_eq!(
            semgrep_summary("baseline", &raw, 15),
            "[scanners] Semgrep baseline: partial · files=1 · matches=1 · errors=1 · 15 ms"
        );
        let empty = json!({"paths":{"scanned":["private.rs"]},"results":[]});
        assert!(
            semgrep_summary("agent pass 1", &empty, 0).contains("completed · files=1 · matches=0")
        );
        assert!(semgrep_summary("agent pass 2", &json!({}), 0).contains("invalid output"));
    }
    #[test]
    fn recent_semgrep_route_metadata_is_recovered_from_source() {
        let dir = std::env::temp_dir().join(format!("cyberplexity-hydrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("routes.ts");
        let source = "fastify.get(\n  '/keys/:id',\n  async (request) => request.params.id\n);\n";
        fs::write(&path, source).unwrap();
        let mut raw = json!({"results":[{"check_id":"cyberplexity.entry.javascript.express","path":path,
            "start":{"line":1,"offset":0},"end":{"line":4,"offset":source.len()},
            "extra":{"lines":"requires login"}},
            {"check_id":"cyberplexity.agent.q1","path":path,
            "start":{"line":1,"offset":0},"end":{"line":4,"offset":source.len()},
            "extra":{"lines":"requires login","metadata":{"query_target":"entry","query_language":"typescript"}}}]});
        hydrate_matches(&mut raw, &dir);
        let row = &raw["results"][0];
        assert_eq!(metavariable(row, "$PATH"), "'/keys/:id'");
        assert_eq!(
            route_methods("cyberplexity.entry.javascript.express", row),
            vec!["GET"]
        );
        assert!(row["extra"]["lines"]
            .as_str()
            .unwrap()
            .starts_with("fastify.get"));
        assert_eq!(metavariable(&raw["results"][1], "$PATH"), "'/keys/:id'");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn generated_queries_are_bounded_and_structural() {
        let valid = json!({"queries":[{"language":"python","mode":"taint","purpose":"Trace request data to commands",
            "sources":["request.args.get(...)"],"sinks":["os.system(...)"]}]});
        assert_eq!(
            compile_queries(&valid).unwrap()["rules"][0]["mode"],
            "taint"
        );
        assert!(compile_queries(
            &json!({"queries":[{"language":"shell","mode":"search","purpose":"bad","pattern":"x"}]})
        )
        .is_err());
        assert!(compile_queries(&json!({"queries":[{"language":"javascript","target_kind":"entry",
            "mode":"search","purpose":"find route","pattern":"app.get('/x', handler)","sources":[],"sinks":[]}]})).is_err());
        assert_eq!(compile_queries(&json!({"queries":[{"language":"javascript","target_kind":"entry",
            "mode":"search","purpose":"find route","pattern":"app.get($PATH, $HANDLER)","sources":[],"sinks":[]}]})).unwrap()["rules"][0]["metadata"]["query_target"], "entry");
    }
    #[test]
    fn agent_query_matches_can_become_typed_route_and_input_evidence() {
        let raw = json!({"version":"1","errors":[],"paths":{"scanned":["/tmp/project/routes.js"]},"results":[
            {"check_id":"cyberplexity.agent.q1","path":"/tmp/project/routes.js","start":{"line":2,"col":1},"end":{"line":2},
                "extra":{"message":"route","lines":"app.get('/users', getUser);","metadata":{"query_target":"entry","query_mode":"search"},
                    "metavars":{"$PATH":{"abstract_content":"'/users'","start":{"line":2}},"$HANDLER":{"abstract_content":"getUser"}}}},
            {"check_id":"cyberplexity.agent.q2","path":"/tmp/project/routes.js","start":{"line":4,"col":1},"end":{"line":4},
                "extra":{"message":"request input","metadata":{"query_target":"input","query_mode":"search"}}}]});
        let model = project(&raw, Path::new("/tmp/project"));
        assert_eq!(model["entry_points"][0]["route"], "'/users'");
        assert_eq!(model["entry_points"][0]["http_methods"], json!(["GET"]));
        assert_eq!(model["inputs"][0]["kind"], "input");
        assert_eq!(model["query_observations"], json!([]));
    }
    #[test]
    fn bundled_request_and_network_matches_are_typed_evidence() {
        let raw = json!({"results":[
            {"check_id":"cyberplexity.input.javascript.body","path":"/tmp/project/routes.ts",
             "start":{"line":5,"col":10},"end":{"line":5},"extra":{"message":"Request body input candidate"}},
            {"check_id":"cyberplexity.sink.javascript.network","path":"/tmp/project/routes.ts",
             "start":{"line":8,"col":3},"end":{"line":8},"extra":{"message":"Outbound network request candidate"}}
        ]});
        let model = project(&raw, Path::new("/tmp/project"));
        assert_eq!(model["inputs"].as_array().unwrap().len(), 1);
        assert_eq!(model["sinks"].as_array().unwrap().len(), 1);
        assert_eq!(
            model["inputs"][0]["query_id"],
            "cyberplexity.input.javascript.body"
        );
    }
    #[test]
    fn rediscovered_route_keeps_query_provenance_without_creating_ambiguity() {
        let builtin = json!({"id":"T-built","query_id":"cyberplexity.entry.javascript.express",
            "location":{"file":"routes.js","line":2},"route":"'/users'","handler":"getUser","http_methods":["GET"]});
        let generated = json!({"id":"T-agent","query_id":"cyberplexity.agent.q1",
            "location":{"file":"routes.js","line":2},"route":"'/users'","handler":"getUser","http_methods":["GET"]});
        let routes = dedupe_routes(vec![generated, builtin]);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["id"], "T-built");
        assert_eq!(
            routes[0]["query_ids"],
            json!([
                "cyberplexity.entry.javascript.express",
                "cyberplexity.agent.q1"
            ])
        );
        let generic = json!({"id":"T-generic","query_id":"cyberplexity.agent.q2",
            "location":{"file":"routes.js","line":2},"route":"'/users'","handler":"","http_methods":["GET"]});
        let merged = dedupe_routes(vec![routes[0].clone(), generic]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["handler"], "getUser");
    }
    #[test]
    fn generated_batch_keeps_valid_queries_when_another_is_invalid() {
        let raw = json!({"gaps":["Find request inputs"],"queries":[
            {"language":"javascript","target_kind":"input","mode":"search","purpose":"input",
                "pattern":"req.params.$KEY","sources":[],"sinks":[]},
            {"language":"javascript","target_kind":"entry","mode":"search","purpose":"bad route",
                "pattern":"app.get('/x', handler)","sources":[],"sinks":[]},
            {"language":"javascript","target_kind":"flow","mode":"taint","purpose":"trace database",
                "pattern":"","sources":["req.params","req.query","req.body","req.headers"],"sinks":["db.query(...)"]}]});
        let result = normalize_agent_plan(&raw);
        assert_eq!(result["queries"].as_array().unwrap().len(), 2);
        assert_eq!(result["queries"][1]["sources"].as_array().unwrap().len(), 3);
        assert_eq!(result["adjustments"].as_array().unwrap().len(), 2);
        assert!(compile_queries(&result).is_ok());
        let combined = combine_agent_plans(&result, &result);
        assert_eq!(combined["queries"].as_array().unwrap().len(), 2);
        assert_eq!(combined["rounds"].as_array().unwrap().len(), 2);
    }
    #[test]
    fn static_path_preserves_provenance_without_claiming_exploit() {
        let root = Path::new("/tmp/project");
        let raw = json!({"version":"1","errors":[],"paths":{"scanned":["/tmp/project/app.py"]},"results":[
            {"check_id":"cyberplexity.flow.python.request_to_command","path":"/tmp/project/app.py","start":{"line":4},
            "extra":{"message":"possible flow","dataflow_trace":{"taint_source":["CliLoc",[{},"request.args.get('x')"]],
                "taint_sink":["CliLoc",[{},"os.system(x)"]],"intermediate_vars":[]}}}]});
        let report = project(&raw, root);
        assert_eq!(report["data_flows"][0]["location"]["file"], "app.py");
        assert!(report["data_flows"][0]["id"]
            .as_str()
            .unwrap()
            .starts_with("T-"));
        assert_eq!(report["attack_vectors"][0]["state"], "needs_validation");
        assert_eq!(
            report["data_flows"][0]["flow_trace"]["sink"],
            "os.system(x)"
        );
    }
    #[test]
    fn route_method_is_taken_from_matched_syntax_line() {
        let js = json!({"start":{"line":2},"extra":{"lines":"app.post('/users', handler);",
            "metavars":{"$PATH":{"abstract_content":"'/users'","start":{"line":2}}}}});
        assert_eq!(
            route_methods("cyberplexity.entry.javascript.express", &js),
            vec!["POST"]
        );
        let fastify = json!({"start":{"line":10},"extra":{"lines":"fastify.patch(\n  '/api/keys/:id',\n  { schema: {} },\n  async (request) => {}\n);",
            "metavars":{"$PATH":{"abstract_content":"'/api/keys/:id'","start":{"line":11}}}}});
        assert_eq!(
            route_methods("cyberplexity.entry.javascript.express", &fastify),
            vec!["PATCH"]
        );
        let rust = json!({"start":{"line":1},"extra":{"lines":"router.route(\"/users\", get(handler));",
            "metavars":{"$PATH":{"abstract_content":"\"/users\"","start":{"line":1}}}}});
        assert_eq!(
            route_methods("cyberplexity.entry.rust.router", &rust),
            vec!["GET"]
        );
        let flask = json!({"start":{"line":1},"extra":{"lines":"@app.route('/users', methods=['POST'])\ndef users(): pass",
            "metavars":{"$PATH":{"abstract_content":"'/users'","start":{"line":1}}}}});
        assert_eq!(
            route_methods("cyberplexity.entry.python.flask", &flask),
            vec!["POST"]
        );
        let cases = [
            (
                "cyberplexity.entry.python.fastapi",
                "@router.delete('/users')",
                "DELETE",
            ),
            (
                "cyberplexity.entry.go.http",
                "router.POST(\"/users\", handler)",
                "POST",
            ),
            (
                "cyberplexity.entry.java.spring",
                "@PutMapping(\"/users\")",
                "PUT",
            ),
        ];
        for (rule, line, expected) in cases {
            let row = json!({"start":{"line":1},"extra":{"lines":line,
                "metavars":{"$PATH":{"abstract_content":"\"/users\"","start":{"line":1}}}}});
            assert_eq!(route_methods(rule, &row), vec![expected]);
        }
    }
    #[test]
    fn agent_ideas_require_existing_evidence_ids() {
        let model = json!({"entry_points":[{"id":"T-1"}],"role_model":{"guard_indicators":[]},
            "data_assets":[],"sinks":[],"data_flows":[],"query_observations":[]});
        let specs = json!({"operations":[{"id":"A-1"}]});
        let raw = json!({"summary":"Possible authorization boundary","actors":[],"assets":[],
            "invariants":[{"statement":"Only owners read records","basis_ids":["A-1","invented"],"validation_step":"Test two accounts"}],
            "attack_ideas":[{"statement":"Invented bug","basis_ids":["bad"],"validation_step":"Try it"}],"unknowns":[]});
        let result = ground_analysis(&raw, &model, &specs).unwrap();
        assert_eq!(result["invariants"][0]["basis_ids"], json!(["A-1"]));
        assert_eq!(result["attack_ideas"], json!([]));
        assert_eq!(result["state"], "unverified_hypotheses");
    }
    #[test]
    fn route_case_links_only_observations_inside_handler_span() {
        let mut model = json!({"entry_points":[{"id":"T-route","route":"/users/<id>","location":{"file":"app.py","line":4,"end_line":10}}],
            "role_model":{"guard_indicators":[{"id":"T-guard","location":{"file":"app.py","line":6}},
                {"id":"T-other","location":{"file":"app.py","line":20}}]},
            "data_assets":[],"sinks":[],"data_flows":[{"id":"T-flow","location":{"file":"app.py","line":9}}]});
        let specs = json!({"operations":[{"id":"A-op","format":"openapi","method":"GET","path":"/users/{id}",
            "auth_declaration":"declared","matched_code_entries":["T-route"],"match_state":"route_shape_match"}]});
        link_audit_cases(&mut model, &specs);
        let case = &model["audit_cases"][0];
        assert_eq!(case["evidence_association"], "lexical_handler_span");
        assert_eq!(case["guard_ids"], json!(["T-guard"]));
        assert_eq!(case["flow_ids"], json!(["T-flow"]));
        assert_eq!(case["attack_ideas"].as_array().unwrap().len(), 3);
    }
    #[test]
    fn named_handlers_link_same_file_evidence_and_keep_unresolved_routes_separate() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-handlers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("routes.js"), "app.get('/users', auth, getUser);\nfunction getUser(req, res) {\n  if (req.user.role === 'admin') return db.query('users');\n}\n").unwrap();
        fs::write(dir.join("routes.go"), "package main\nfunc setup() { http.HandleFunc(\"/users\", getUser) }\nfunc getUser(w http.ResponseWriter, r *http.Request) {\n  if user.Role == \"admin\" { return }\n}\n").unwrap();
        let mut model = json!({"entry_points":[
            {"id":"T-js","query_id":"cyberplexity.entry.javascript.express","handler":"getUser","route":"/users","location":{"file":"routes.js","line":1,"end_line":1}},
            {"id":"T-go","query_id":"cyberplexity.entry.go.http","handler":"getUser","route":"/users","location":{"file":"routes.go","line":2,"end_line":2}},
            {"id":"T-unknown","query_id":"cyberplexity.entry.javascript.express","handler":"importedHandler","route":"/other","location":{"file":"routes.js","line":1,"end_line":1}}],
            "role_model":{"guard_indicators":[{"id":"T-js-guard","location":{"file":"routes.js","line":3}},
                {"id":"T-go-guard","location":{"file":"routes.go","line":4}}]},
            "data_assets":[],"sinks":[],"data_flows":[]});
        resolve_handlers(&dir, &mut model);
        link_audit_cases(&mut model, &json!({"operations":[]}));
        assert_eq!(model["entry_points"][0]["handler_location"]["line"], 2);
        assert_eq!(model["entry_points"][1]["handler_location"]["line"], 3);
        assert_eq!(
            model["audit_cases"][0]["evidence_association"],
            "resolved_handler_reference"
        );
        assert_eq!(model["audit_cases"][0]["guard_ids"], json!(["T-js-guard"]));
        assert_eq!(model["audit_cases"][1]["guard_ids"], json!(["T-go-guard"]));
        assert_eq!(
            model["audit_cases"][2]["evidence_association"],
            "route_registration_only"
        );
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn write_contract_generates_state_and_property_checks_from_declared_inputs() {
        let mut model = json!({"entry_points":[{"id":"T-route","route":"/users/:id",
            "location":{"file":"app.py","line":4,"end_line":12}}],
            "role_model":{"guard_indicators":[]},
            "data_assets":[{"id":"T-asset","location":{"file":"app.py","line":8}}],
            "sinks":[],"data_flows":[]});
        let specs = json!({"operations":[{"id":"A-op","format":"openapi","method":"PATCH","path":"/users/{id}",
            "auth_declaration":"unspecified","request_body_declared":true,
            "inputs":[{"name":"role","in":"body"}],"matched_code_entries":["T-route"],"match_state":"route_shape_match"}]});
        link_audit_cases(&mut model, &specs);
        let case = &model["audit_cases"][0];
        let classes = case["attack_ideas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|idea| idea["class"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(classes.contains(&"object_authorization"));
        assert!(classes.contains(&"state_transition"));
        assert!(classes.contains(&"property_authorization"));
        assert!(case["invariants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["basis_ids"]
                .as_array()
                .unwrap()
                .iter()
                .all(|id| id.is_string())));
    }
    #[test]
    fn scanner_leads_link_only_exact_handler_locations_or_flow_steps() {
        let root = Path::new("/tmp/project");
        let mut model = json!({"entry_points":[{"id":"T-route","route":"/users/:id",
            "location":{"file":"app.py","line":4,"end_line":12}}],
            "audit_cases":[{"id":"C-1","route_id":"T-route"}]});
        let findings = json!([
            {"id":"S-primary","category":"sast","location":{"file":"./app.py","line":8}},
            {"id":"S-flow","category":"sast","location":{"file":"lib.py","line":40},
                "evidence":[{"flow_steps":[{"file":"file:///tmp/project/app.py","line":6}]}]},
            {"id":"S-outside","category":"sast","location":{"file":"/tmp/elsewhere/app.py","line":8}},
            {"id":"S-dependency","category":"sca","location":{"file":"app.py","line":7}}]);
        link_scanner_leads(&mut model, &findings, root);
        let leads = model["audit_cases"][0]["scanner_leads"].as_array().unwrap();
        assert_eq!(leads.len(), 2);
        assert_eq!(leads[0]["finding_id"], "S-primary");
        assert_eq!(leads[0]["association"], "primary_location_in_handler");
        assert_eq!(leads[1]["finding_id"], "S-flow");
        assert_eq!(leads[1]["flow_step_index"], 0);
    }
}
