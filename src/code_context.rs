//! Bounded source excerpts for an explicit Agent opt-in. The excerpts are never saved in the report.
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::Path,
};

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 24 * 1024;
const MAX_WINDOW_BYTES: usize = 3000;
const MAX_WINDOWS: usize = 20;

fn read_inside(root: &Path, relative: &str) -> Option<String> {
    let canonical_root = root.canonicalize().ok()?;
    let path = root.join(relative).canonicalize().ok()?;
    path.strip_prefix(canonical_root).ok()?;
    if !path.is_file() || fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn excerpt(root: &Path, point: &Value) -> Option<Value> {
    let location = if point["kind"] == "entry" && !point["handler_location"].is_null() {
        &point["handler_location"]
    } else {
        &point["location"]
    };
    let file = location["file"].as_str()?;
    let at = location["line"].as_u64()? as usize;
    if at == 0 || file.is_empty() {
        return None;
    }
    let body = read_inside(root, file)?;
    let lines = body.lines().collect::<Vec<_>>();
    if at > lines.len() {
        return None;
    }
    // A sink's security decision is commonly just above the call itself.
    let first = at
        .saturating_sub(if point["kind"] == "sink" { 15 } else { 3 })
        .max(1);
    let end_line = location["end_line"].as_u64().unwrap_or(at as u64) as usize;
    let last = if point["kind"] == "entry" && end_line > at {
        end_line.saturating_add(2).min(at + 35).min(lines.len())
    } else {
        at.saturating_add(if point["kind"] == "sink" { 8 } else { 6 })
            .min(lines.len())
    };
    let mut text = String::new();
    let mut actual_last = first;
    for number in first..=last {
        let line = lines[number - 1].chars().take(500).collect::<String>();
        let item = format!("{number}: {line}\n");
        if text.len() + item.len() > MAX_WINDOW_BYTES {
            break;
        }
        text.push_str(&item);
        actual_last = number;
    }
    (!text.is_empty()).then(|| {
        json!({"basis_id":point["id"],"kind":point["kind"],
        "file":file,"first_line":first,"last_line":actual_last,"text":text})
    })
}

fn context_file(point: &Value) -> &str {
    let location = if point["kind"] == "entry" && !point["handler_location"].is_null() {
        &point["handler_location"]
    } else {
        &point["location"]
    };
    location["file"].as_str().unwrap_or_default()
}

pub(crate) fn file_priority(file: &str) -> i32 {
    let path = file.to_ascii_lowercase();
    let mut score = 0;
    if path.contains("/src/") || path.starts_with("src/") {
        score += 4;
    }
    if ["backend/", "server/", "api/"]
        .iter()
        .any(|part| path.contains(part))
    {
        score += 3;
    }
    if ["/routes/", "/controllers/", "/handlers/"]
        .iter()
        .any(|part| path.contains(part))
    {
        score += 2;
    }
    if path.contains("/services/") {
        score += 2;
    }
    if [
        "auth",
        "access",
        "permission",
        "gateway",
        "proxy",
        "identity",
        "credential",
        "secret",
        "tenant",
        "workspace",
        "agent",
        "outbound",
        "network",
        "webhook",
    ]
    .iter()
    .any(|part| path.contains(part))
    {
        score += 4;
    }
    if ["outbound", "network", "fetch", "http"]
        .iter()
        .any(|part| path.contains(part))
    {
        score += 3;
    }
    if [
        ".test.",
        ".spec.",
        "test-helper",
        ".mock.",
        "/tests/",
        "/testing/",
        "/fixtures/",
        "/expected/",
        "/examples/",
        "/bench",
    ]
    .iter()
    .any(|part| path.contains(part))
    {
        score -= 12;
    }
    score
}

fn priority(point: &Value) -> i32 {
    file_priority(context_file(point))
        + if !point["handler_location"].is_null() {
            2
        } else {
            0
        }
}

fn feature_group(file: &str) -> &'static str {
    let path = file.to_ascii_lowercase();
    if path.contains("mcp") {
        "mcp"
    } else if ["llm", "proxy", "provider", "model"]
        .iter()
        .any(|term| path.contains(term))
    {
        "llm_gateway"
    } else if [
        "auth", "identity", "oauth", "saml", "sso", "session", "token",
    ]
    .iter()
    .any(|term| path.contains(term))
    {
        "identity"
    } else if ["workspace", "sandbox", "file"]
        .iter()
        .any(|term| path.contains(term))
    {
        "workspace"
    } else if ["agent", "a2a"].iter().any(|term| path.contains(term)) {
        "agent"
    } else if ["admin", "setting", "config", "role", "permission"]
        .iter()
        .any(|term| path.contains(term))
    {
        "administration"
    } else {
        "other"
    }
}

pub fn collect(root: &Path, model: &Value) -> Value {
    let mut selected = vec![];
    let mut ids = BTreeSet::new();
    let mut rejected = BTreeSet::new();
    let mut per_file = BTreeMap::<String, usize>::new();
    let mut omitted = 0usize;
    let mut bytes = 0usize;
    for (source, limit) in [
        (&model["data_flows"], 4),
        (&model["entry_points"], 9),
        (&model["inputs"], 3),
        (&model["sinks"], 3),
        (&model["data_assets"], 2),
        (&model["role_model"]["guard_indicators"], 3),
    ] {
        let mut candidates = source.as_array().into_iter().flatten().collect::<Vec<_>>();
        candidates.sort_by(|a, b| {
            priority(b)
                .cmp(&priority(a))
                .then_with(|| context_file(a).cmp(context_file(b)))
        });
        let mut accepted = 0usize;
        let mut per_group = BTreeMap::<&str, usize>::new();
        'passes: for diverse_first in [true, false] {
            for point in &candidates {
                if accepted >= limit || selected.len() >= MAX_WINDOWS {
                    break 'passes;
                }
                let id = point["id"].as_str().unwrap_or_default();
                if id.is_empty() || ids.contains(id) || rejected.contains(id) {
                    continue;
                }
                let file = context_file(point);
                if per_file.contains_key(file) {
                    rejected.insert(id.to_owned());
                    omitted += 1;
                    continue;
                }
                let group = feature_group(file);
                if diverse_first && per_group.get(group).is_some_and(|count| *count >= 2) {
                    continue;
                }
                let Some(window) = excerpt(root, point) else {
                    rejected.insert(id.to_owned());
                    omitted += 1;
                    continue;
                };
                let size = window["text"].as_str().map_or(0, str::len);
                if bytes + size > MAX_TOTAL_BYTES {
                    rejected.insert(id.to_owned());
                    omitted += 1;
                    continue;
                }
                bytes += size;
                ids.insert(id.to_owned());
                *per_file.entry(file.to_owned()).or_default() += 1;
                *per_group.entry(group).or_default() += 1;
                selected.push(window);
                accepted += 1;
            }
        }
    }
    let overview = ["README.md", "README.rst"]
        .iter()
        .find_map(|name| read_inside(root, name))
        .map(|body| body.chars().take(1800).collect::<String>());
    json!({"schema_version":"threat-code-context-v1","overview":overview,"windows":selected,
        "budget":{"source_bytes":bytes,"windows":selected.len(),"omitted":omitted,
            "overview_chars":overview.as_ref().map_or(0,|s|s.chars().count()),"max_source_bytes":MAX_TOTAL_BYTES}})
}

pub fn summary(context: &Value) -> Value {
    json!({"state":"shared_with_perplexity","windows":context["budget"]["windows"],
        "source_bytes":context["budget"]["source_bytes"],"overview_chars":context["budget"]["overview_chars"],
        "omitted":context["budget"]["omitted"]})
}

pub fn write_preview(path: &Path, context: &Value) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let body = serde_json::to_vec_pretty(context).map_err(|e| e.to_string())?;
    file.write_all(&body).map_err(|e| e.to_string())?;
    file.write_all(b"\n").map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpts_are_bounded_and_paths_cannot_escape_root() {
        let dir = std::env::temp_dir().join(format!("cyberplexity-context-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("README.md"), "A sample service.").unwrap();
        fs::write(dir.join("app.py"), "a\nb\nc\nd\ne\nf\ng\n").unwrap();
        let model = json!({"entry_points":[
            {"id":"T-good","kind":"entry","location":{"file":"app.py","line":3,"end_line":5}},
            {"id":"T-outside","kind":"entry","location":{"file":"../outside.py","line":1}}],
            "data_flows":[],"sinks":[],"data_assets":[],"role_model":{"guard_indicators":[]}});
        let result = collect(&dir, &model);
        assert_eq!(result["budget"]["windows"], 1);
        assert_eq!(result["budget"]["omitted"], 1);
        assert!(result["windows"][0]["text"]
            .as_str()
            .unwrap()
            .contains("3: c"));
        assert_eq!(result["overview"], "A sample service.");
        assert!(!summary(&result).to_string().contains("sample service"));
        let preview = dir.join("preview.json");
        write_preview(&preview, &result).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&preview).unwrap()).unwrap(),
            result
        );
        assert!(write_preview(&preview, &result).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn aggregate_source_budget_is_enforced() {
        let dir = std::env::temp_dir().join(format!(
            "cyberplexity-context-budget-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("app.py"),
            format!("{}\n", "x".repeat(490)).repeat(200),
        )
        .unwrap();
        let routes = (0..12)
            .map(|i| {
                json!({"id":format!("T-{i}"),"kind":"entry",
            "location":{"file":"app.py","line":10+i*10,"end_line":20+i*10}})
            })
            .collect::<Vec<_>>();
        let model = json!({"entry_points":routes,"data_flows":[],"sinks":[],"data_assets":[],
            "role_model":{"guard_indicators":[]}});
        let result = collect(&dir, &model);
        assert!(result["budget"]["source_bytes"].as_u64().unwrap() <= MAX_TOTAL_BYTES as u64);
        assert!(result["budget"]["omitted"].as_u64().unwrap() > 0);
        assert!(result["windows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|window| window["text"].as_str().unwrap().len() <= MAX_WINDOW_BYTES));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn source_windows_prioritize_runtime_paths_and_preserve_benchmark_context() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-context-rank-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("platform/backend/src/routes")).unwrap();
        fs::create_dir_all(dir.join("ai-labs/tasks/expected")).unwrap();
        fs::write(
            dir.join("platform/backend/src/routes/auth.ts"),
            "a\nb\nc\nd\ne\n",
        )
        .unwrap();
        fs::write(
            dir.join("ai-labs/tasks/expected/generate.py"),
            "a\nb\nc\nd\ne\n",
        )
        .unwrap();
        let model = json!({"entry_points":[
            {"id":"T-bench","kind":"entry","location":{"file":"ai-labs/tasks/expected/generate.py","line":2}},
            {"id":"T-auth-1","kind":"entry","location":{"file":"platform/backend/src/routes/auth.ts","line":2}},
            {"id":"T-auth-2","kind":"entry","location":{"file":"platform/backend/src/routes/auth.ts","line":3}},
            {"id":"T-auth-3","kind":"entry","location":{"file":"platform/backend/src/routes/auth.ts","line":4}}
        ],"inputs":[],"data_flows":[],"sinks":[],"data_assets":[],"role_model":{"guard_indicators":[]}});
        let result = collect(&dir, &model);
        let windows = result["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0]["basis_id"], "T-auth-1");
        assert_eq!(windows[1]["basis_id"], "T-bench");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn network_sink_excerpt_includes_the_preceding_trust_decision() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-context-sink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("backend/src/services")).unwrap();
        let lines = (1..=30)
            .map(|n| match n {
                9 => "if (!trusted) validateOutboundUrl(url);".to_string(),
                20 => "await fetch(url);".to_string(),
                _ => format!("const line{n} = true;"),
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(dir.join("backend/src/services/outbound.ts"), lines).unwrap();
        let model = json!({"entry_points":[],"inputs":[],"data_flows":[],"sinks":[
            {"id":"T-network","kind":"sink","location":{"file":"backend/src/services/outbound.ts","line":20}}
        ],"data_assets":[],"role_model":{"guard_indicators":[]}});
        let result = collect(&dir, &model);
        assert!(result["windows"][0]["text"]
            .as_str()
            .unwrap()
            .contains("9: if (!trusted) validateOutboundUrl(url);"));
        fs::remove_dir_all(dir).unwrap();
    }
}
