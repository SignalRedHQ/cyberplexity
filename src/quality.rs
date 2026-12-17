// Import only known maintainability diagnostics. Free-form tool output stays local.
use crate::{bom, cli::Cli};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const CLIPPY: &[&str] = &[
    "clippy::too_many_lines",
    "clippy::cognitive_complexity",
    "clippy::similar_names",
    "clippy::too_many_arguments",
    "clippy::type_complexity",
    "clippy::needless_return",
    "clippy::redundant_closure",
    "clippy::collapsible_if",
    "clippy::single_match",
    "clippy::needless_borrow",
    "clippy::manual_map",
];
const RUFF: &[&str] = &["F401", "F841", "E501", "C901", "I001"];

fn read(path: &Path) -> Result<String, String> {
    if fs::metadata(path).map_err(|e| e.to_string())?.len() > 64_000_000 {
        return Err("Quality report exceeds 64 MB".into());
    }
    fs::read_to_string(path).map_err(|e| format!("Reading {}: {e}", path.display()))
}
fn load(path: &Path) -> Result<Value, String> {
    serde_json::from_str(&read(path)?)
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))
}
fn required<'a>(row: &'a Value, key: &str) -> Result<&'a str, String> {
    row[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing diagnostic {key}"))
}
fn number(row: &Value, key: &str) -> Result<u64, String> {
    row[key]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("Missing diagnostic {key}"))
}

#[derive(Default)]
struct Queue {
    rows: BTreeMap<String, Value>,
    ignored: usize,
    native_checks: BTreeSet<(String, String)>,
}
impl Queue {
    fn push(&mut self, tool: &str, rule: &str, location: Value, message: &str) {
        let id = json!([tool, rule, location]).to_string();
        let row = self.rows.entry(id.clone()).or_insert_with(|| {
            json!({
                "id":id,"tool":tool,"rule":rule,"location":location,"message":message,
                "occurrences":0,"actions":[],"priority":"Review","probability":null
            })
        });
        row["occurrences"] = json!(row["occurrences"].as_u64().unwrap_or_default() + 1);
    }
    fn lint(&mut self, root: &Path, tool: &str, rule: &str, span: (&str, u64, u64), msg: &str) {
        let (name, line, column) = span;
        let path = Path::new(name);
        let path = path.strip_prefix(root).unwrap_or(path);
        self.push(
            tool,
            rule,
            json!({"file":path,"line":line,"column":column}),
            msg,
        );
    }
    fn clippy(&mut self, root: &Path, text: &str) -> Result<(), String> {
        let mut complete = false;
        for line in text.lines().filter(|s| !s.trim().is_empty()) {
            let row: Value =
                serde_json::from_str(line).map_err(|e| format!("Invalid Clippy JSON: {e}"))?;
            match row["reason"].as_str() {
                Some("build-finished") => {
                    if row["success"] != true {
                        return Err("Clippy build failed".into());
                    }
                    complete = true;
                }
                Some("compiler-message") => {
                    let msg = &row["message"];
                    let rule = msg["code"]["code"].as_str().unwrap_or_default();
                    if !CLIPPY.contains(&rule) {
                        self.ignored += 1;
                        continue;
                    }
                    let span = msg["spans"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|s| s["is_primary"] == true)
                        .ok_or("No primary Clippy span")?;
                    self.lint(
                        root,
                        "Clippy",
                        rule,
                        (
                            required(span, "file_name")?,
                            number(span, "line_start")?,
                            number(span, "column_start")?,
                        ),
                        required(msg, "message")?,
                    );
                }
                Some("compiler-artifact" | "build-script-executed") => {}
                _ => return Err("Unexpected Cargo message".into()),
            }
        }
        if !complete {
            return Err("Incomplete Clippy report, missing build-finished".into());
        }
        Ok(())
    }
    fn ruff(&mut self, root: &Path, data: &Value) -> Result<(), String> {
        for row in data.as_array().ok_or("Expected Ruff JSON array")? {
            let rule = required(row, "code")?;
            if !RUFF.contains(&rule) {
                self.ignored += 1;
                continue;
            }
            let pos = &row["location"];
            self.lint(
                root,
                "Ruff",
                rule,
                (
                    required(row, "filename")?,
                    number(pos, "row")?,
                    number(pos, "column")?,
                ),
                required(row, "message")?,
            );
        }
        Ok(())
    }
    fn observations(&mut self, rows: &[Value], languages: &Value) -> Result<(), String> {
        for (lang, summary) in languages.as_object().into_iter().flatten() {
            if summary["files"] == summary["checked"] {
                for rule in summary["checks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    self.native_checks.insert((lang.clone(), rule.to_owned()));
                }
            }
        }
        for row in rows {
            let rule = required(row, "rule")?;
            let language = required(row, "language")?;
            let line = number(row, "line")?;
            let message = match rule {
                "long_line" => format!(
                    "Check whether this line can be split for readability ({}/120)",
                    number(row, "length")?
                ),
                "long_function" => format!(
                    "Consider extracting a separate responsibility ({}/100)",
                    number(row, "end_line")? + 1 - line
                ),
                "trailing_whitespace" => {
                    "Check for unnecessary whitespace at the end of the line.".into()
                }
                "ignored_test" => "Check why this test is ignored and when to enable it.".into(),
                "empty_test" => "Check whether this test needs assertions.".into(),
                _ => return Err("Unknown source observation".into()),
            };
            self.push(
                "Cyberplexity",
                rule,
                json!({"file":row["file"],"line":line,"language":language}),
                &message,
            );
        }
        Ok(())
    }
    fn licenses(&mut self, bill: &Value) {
        for pkg in bill["components"].as_array().into_iter().flatten() {
            let property = |key: &str| {
                pkg["properties"]
                    .as_array()?
                    .iter()
                    .find(|p| p["name"] == key)?["value"]
                    .as_str()
            };
            let (rule, advice) = match property("cyberplexity:license-status") {
                Some("missing") => (
                    "missing_license",
                    "Verify the license declaration against the package metadata.",
                ),
                Some("unlisted") => (
                    "unlisted_license",
                    "Compare the exact declaration with the supplied allowlist.",
                ),
                Some("conflicting") => (
                    "conflicting_license",
                    "Reconcile conflicting declarations for this version.",
                ),
                _ => continue,
            };
            self.push("Licenses",rule,json!({"ecosystem":property("cyberplexity:ecosystem"),"package":pkg["name"],"version":pkg["version"],"licenses":pkg["licenses"],"properties":pkg["properties"]}),advice);
        }
    }
    fn history(
        &mut self,
        root: &Path,
        report: &Value,
        sources: &[&str],
        allowed: &[String],
    ) -> Result<Value, String> {
        if report["project"].as_str() != root.file_name().and_then(|s| s.to_str()) {
            return Err("History project name differs".into());
        }
        let prior = &report["quality"];
        let items = prior["items"]
            .as_array()
            .ok_or("Expected exported quality history")?;
        let previous_sources = prior["sources"]
            .as_array()
            .ok_or("Missing prior quality sources")?;
        let prior_allowed = prior["allowed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>();
        let policy_changed =
            prior_allowed != allowed.iter().map(String::as_str).collect::<BTreeSet<_>>();
        for row in self.rows.values_mut() {
            row["change"] = json!(if previous_sources.contains(&row["tool"]) {
                "New"
            } else {
                "Baseline"
            });
        }
        let mut prior_ids = BTreeSet::new();
        let mut absent = vec![];
        for item in items {
            let id = required(item, "id")?;
            if !prior_ids.insert(id) {
                return Err("Duplicate history item".into());
            }
            let tool = required(item, "tool")?;
            let actions = item["actions"].as_array().ok_or("Missing review actions")?;
            for action in actions {
                if !matches!(
                    required(action, "status")?,
                    "Open" | "Reviewed" | "Deferred" | "In progress"
                ) {
                    return Err("Invalid review action".into());
                }
                required(action, "at")?;
            }
            if let Some(row) = self.rows.get_mut(id) {
                let same =
                    item["message"] == row["message"] && !(tool == "Licenses" && policy_changed);
                if same {
                    row["actions"] = json!(actions);
                }
                row["change"] = json!(if same { "Recurring" } else { "Changed" });
                row["previous"] = json!({"message":item["message"],"probability":item["probability"].as_f64(),
                    "status":actions.last().and_then(|a|a["status"].as_str()).unwrap_or("Open")});
            } else {
                let skipped = tool == "Cyberplexity"
                    && !self.native_checks.contains(&(
                        required(&item["location"], "language")?.to_owned(),
                        required(item, "rule")?.to_owned(),
                    ));
                let change = if !sources.contains(&tool) || skipped {
                    "Not rechecked"
                } else if tool == "Licenses" && policy_changed {
                    "Policy changed"
                } else {
                    "No longer reported"
                };
                absent.push(
                    json!({"tool":tool,"rule":item["rule"],"location":item["location"],
                    "message":item["message"],"actions":actions,"change":change}),
                );
            }
        }
        self.find_moves(&mut absent);
        Ok(
            json!({"generated_at":report["generated_at"],"absent":absent,
            "license_policy_changed":policy_changed && sources.contains(&"Licenses") && previous_sources.iter().any(|s|s=="Licenses")}),
        )
    }
    // A unique repeat elsewhere in one file is a hint. A move always needs a fresh review.
    fn find_moves(&mut self, absent: &mut Vec<Value>) {
        fn key(row: &Value) -> Option<String> {
            let file = row["location"]["file"].as_str()?;
            Some(json!([row["tool"], row["rule"], file, row["message"]]).to_string())
        }
        let mut candidates = BTreeMap::<String, Vec<&mut Value>>::new();
        for row in self.rows.values_mut().filter(|r| r["change"] == "New") {
            if let Some(k) = key(row) {
                candidates.entry(k).or_default().push(row);
            }
        }
        let mut prior = BTreeMap::new();
        for k in absent.iter().filter_map(key) {
            *prior.entry(k).or_insert(0usize) += 1;
        }
        absent.retain(|old|{
            let Some(k)=key(old) else{return true};
            if old["change"]!="No longer reported" || prior.get(&k)!=Some(&1){return true}
            let Some(rows)=candidates.get_mut(&k) else{return true};
            if let [row]=rows.as_mut_slice(){
                row["change"]=json!("Possible move");
                row["previous"]=json!({"location":old["location"],"status":old["actions"].as_array().and_then(|a|a.last()).and_then(|a|a["status"].as_str()).unwrap_or("Open")});
                return false;
            }
            true
        });
    }
}

pub struct Inputs {
    queue: Queue,
    sources: Vec<&'static str>,
    pub bill: Value,
    prior: Option<Value>,
}

pub fn collect(cli: &Cli, root: &Path, stack: &Value) -> Result<Inputs, String> {
    let mut queue = Queue::default();
    let mut sources = vec![];
    if let Some(path) = &cli.clippy {
        queue.clippy(root, &read(path)?)?;
        sources.push("Clippy");
    }
    if let Some(path) = &cli.ruff {
        queue.ruff(root, &load(path)?)?;
        sources.push("Ruff");
    }
    let mut bill = Value::Null;
    if cli.sbom.is_some() || cli.cargo_metadata.is_some() || !cli.allow_license.is_empty() {
        if cli.allow_license.iter().any(|s| s.trim().is_empty()) {
            return Err("Empty approved license".into());
        }
        let meta = cli.cargo_metadata.as_deref().map(load).transpose()?;
        bill = bom::build(stack, meta.as_ref(), &cli.allow_license)?;
        queue.licenses(&bill);
        sources.push("Licenses");
    }
    if sources.is_empty()
        && stack["source_files"] == 0
        && (cli.history.is_some() || cli.mode() == "decider")
    {
        return Err("Provide source files, a lint report or license evidence".into());
    }
    let prior = cli.history.as_deref().map(load).transpose()?;
    Ok(Inputs {
        queue,
        sources,
        bill,
        prior,
    })
}

impl Inputs {
    pub fn finish(
        self,
        cli: &Cli,
        root: &Path,
        observations: &[Value],
        languages: &Value,
    ) -> Result<Value, String> {
        let Self {
            mut queue,
            mut sources,
            bill,
            prior,
        } = self;
        if languages.as_object().is_some_and(|l| !l.is_empty()) {
            queue.observations(observations, languages)?;
            sources.push("Cyberplexity");
        }
        if sources.is_empty() {
            return Ok(Value::Null);
        }
        let comparison = if let Some(report) = prior {
            queue.history(root, &report, &sources, &cli.allow_license)?
        } else {
            Value::Null
        };
        let items: Vec<_> = queue.rows.into_values().collect();
        let duplicates: u64 = items
            .iter()
            .filter_map(|i| i["occurrences"].as_u64())
            .sum::<u64>()
            - items.len() as u64;
        Ok(
            json!({"comparison":comparison,"sources":sources,"items":items,"ignored":queue.ignored,"duplicates":duplicates,"sbom":bill,"allowed":cli.allow_license}),
        )
    }
}

// Keep only counts in the Agent summary.
pub fn groups(report: &Value) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for row in report["items"].as_array().into_iter().flatten() {
        if let Some(rule) = row["rule"].as_str() {
            *counts.entry(rule.to_owned()).or_default() += 1;
        }
    }
    counts
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_queue_ranks_fixed_facts_and_marks_skipped_checks() -> Result<(), String> {
        let mut queue = Queue::default();
        let scan = json!({"file":"private.ts","line":3,"language":"TypeScript","rule":"long_function","end_line":112});
        let stats = json!({"TypeScript":{"files":1,"checked":1,"checks":["long_function"]}});
        queue.observations(&[scan], &stats)?;
        let mut report = json!({"project":"demo","quality":{"sources":["Cyberplexity"],"items":queue.rows.values().collect::<Vec<_>>()}});
        crate::priorities::rank(&mut report["quality"], |state| {
            assert_eq!(state["quality_0"]["observed"], 110);
            assert_eq!(state["quality_0"]["language"], "TypeScript");
            assert!(!state.to_string().contains("private"));
            json!({"quality_0":0.9})
        });
        assert_eq!(report["quality"]["items"][0]["priority"], "First");
        let mut next = Queue::default();
        let compare = next.history(Path::new("/demo"), &report, &["Cyberplexity"], &[])?;
        assert_eq!(compare["absent"][0]["change"], "Not rechecked");
        next.observations(&[], &stats)?;
        let compare = next.history(Path::new("/demo"), &report, &["Cyberplexity"], &[])?;
        assert_eq!(compare["absent"][0]["change"], "No longer reported");
        Ok(())
    }

    #[test]
    fn lint_imports_are_scoped_and_deduplicated() -> Result<(), String> {
        let mut queue = Queue::default();
        let root = Path::new("/project");
        let row = json!({"code":"E501","filename":"/project/private.py","location":{"row":9,"column":11},"message":"private text"});
        queue.ruff(root, &json!([row,row,{"code":"unknown"}]))?;
        let lint = json!({"reason":"compiler-message","message":{"message":"long function","code":{"code":"clippy::too_many_lines"},"spans":[{"is_primary":true,"file_name":"private.rs","line_start":1,"column_start":5}]}});
        queue.clippy(
            root,
            &format!(
                "{lint}\n{}",
                json!({"reason":"build-finished","success":true})
            ),
        )?;
        assert_eq!(queue.rows.len(), 2);
        assert_eq!(queue.ignored, 1);
        assert!(queue
            .rows
            .values()
            .any(|v| v["occurrences"] == 2 && v["location"]["file"] == "private.py"));
        let mut report = json!({"items":queue.rows.values().collect::<Vec<_>>()});
        assert_eq!(
            json!(groups(&report)),
            json!({"E501":1,"clippy::too_many_lines":1})
        );
        crate::priorities::rank(&mut report, |state| {
            assert!(!state.to_string().contains("private"));
            let mut answer = json!({});
            for (key, signal) in state.as_object().into_iter().flatten() {
                answer[key] = json!(if signal["rule"] == "E501" { 0.12 } else { 0.89 });
            }
            answer
        });
        assert_eq!(report["items"][0]["priority"], "First");
        assert_eq!(report["items"][1]["priority"], "Later");
        crate::priorities::rank(&mut report, |_| json!({"quality_0":1.3}));
        assert!(report["items"].as_array().is_some_and(|rows| rows
            .iter()
            .all(|r| r["priority"] == "Review" && r["probability"].is_null())));
        Ok(())
    }

    #[test]
    fn rejects_partial_diagnostics() {
        let mut queue = Queue::default();
        let root = Path::new(".");
        for raw in [
            "",
            "{",
            r#"{"reason":"build-finished","success":false}"#,
            r#"{"reason":"compiler-artifact"}"#,
        ] {
            assert!(queue.clippy(root, raw).is_err());
        }
        assert!(queue.ruff(root, &json!([{"code":"F401"}])).is_err());
        assert!(queue.ruff(root, &json!({})).is_err());
    }

    #[test]
    fn licenses_keep_versions_and_do_not_approve_by_substring() -> Result<(), String> {
        let stack = json!({"manifests":[
            {"manifest":"Cargo.toml","components":[{"name":"a","version":"1","kind":"dependencies"}]},
            {"manifest":"Cargo.lock","components":[{"name":"a","version":"1.0","kind":"locked"},{"name":"a","version":"2.0","kind":"locked"}]},
            {"manifest":"package-lock.json","components":[{"name":"a","version":"1.0","kind":"locked","license":"MIT"}]},
            {"manifest":"requirements.txt","components":[{"name":"b","version":">=3","kind":"requirement"}]}
        ]});
        let data = json!({"packages":[{"name":"a","version":"1.0","license":"MIT OR Apache-2.0"}]});
        let bill = bom::build(&stack, Some(&data), &["MIT".to_string()])?;
        assert_eq!(bill["components"].as_array().map(Vec::len), Some(4));
        assert!(bill["components"][3].get("version").is_none());
        let mut queue = Queue::default();
        queue.licenses(&bill);
        assert_eq!(queue.rows.len(), 3);
        assert!(queue.rows.values().any(|v| v["rule"] == "unlisted_license"));
        assert!(bom::build(&stack, Some(&json!({"packages":[]})), &[]).is_err());
        Ok(())
    }

    #[test]
    fn only_restore_review_actions_for_matching_items() -> Result<(), String> {
        let mut queue = Queue::default();
        queue.push("Ruff", "F401", json!({"file":"x"}), "unused");
        let mut item = queue.rows.values().next().ok_or("missing")?.clone();
        item["actions"] = json!([{"status":"Deferred","at":"2026-12-01T12:30:00Z"}]);
        let history = json!({"project":"demo","quality":{"sources":["Ruff"],"items":[item]}});
        assert!(queue
            .history(Path::new("/other"), &history, &["Ruff"], &[])
            .is_err());
        queue.history(Path::new("/demo"), &history, &["Ruff"], &[])?;
        assert!(queue
            .rows
            .values()
            .any(|r| r["actions"][0]["status"] == "Deferred"));
        Ok(())
    }

    #[test]
    fn comparison_distinguishes_moves_changed_messages_and_missing_inputs() -> Result<(), String> {
        let mut prior = Queue::default();
        prior.push("Ruff", "E501", json!({"file":"x","line":1}), "long");
        prior.push("Ruff", "F401", json!({"file":"x","line":7}), "old");
        prior.push("Ruff", "I001", json!({"file":"y","line":1}), "sort");
        prior.push(
            "Clippy",
            "clippy::type_complexity",
            json!({"file":"z","line":1}),
            "complex",
        );
        for row in prior.rows.values_mut() {
            row["actions"] = json!([{"at":"2026-12-01","status":"Reviewed"}]);
        }
        let history = json!({"project":"demo","quality":{"sources":["Clippy","Ruff"],"items":prior.rows.into_values().collect::<Vec<_>>()}});
        let mut current = Queue::default();
        current.push("Ruff", "E501", json!({"file":"x","line":2}), "long");
        current.push("Ruff", "F401", json!({"file":"x","line":7}), "updated");
        current.push("Ruff", "F841", json!({"file":"z","line":1}), "unused");
        current.push(
            "Licenses",
            "missing_license",
            json!({"package":"demo"}),
            "verify",
        );
        let changes = current.history(Path::new("/demo"), &history, &["Ruff", "Licenses"], &[])?;
        let lookup = |rule: &str| {
            current
                .rows
                .values()
                .find(|v| v["rule"] == rule)
                .ok_or("expected item")
        };
        assert_eq!(lookup("E501")?["change"], "Possible move");
        assert_eq!(lookup("E501")?["previous"]["location"]["line"], 1);
        assert_eq!(lookup("F401")?["change"], "Changed");
        assert_eq!(lookup("F841")?["change"], "New");
        assert_eq!(lookup("missing_license")?["change"], "Baseline");
        assert!(current.rows.values().all(|row| row["actions"] == json!([])));
        assert_eq!(changes["absent"][0]["change"], "Not rechecked");
        assert_eq!(changes["absent"][1]["change"], "No longer reported");
        Ok(())
    }
    #[test]
    fn license_policy_changes_require_review_again() -> Result<(), String> {
        let mut q = Queue::default();
        q.push(
            "Licenses",
            "missing_license",
            json!({"package":"a"}),
            "verify",
        );
        let mut item = q.rows.values().next().ok_or("missing item")?.clone();
        item["actions"] = json!([{"status":"Reviewed","at":"2026-12-01"}]);
        let history = json!({"project":"demo","quality":{"sources":["Licenses"],"allowed":["MIT"],"items":[item]}});
        let changes = q.history(
            Path::new("/demo"),
            &history,
            &["Licenses"],
            &["BSD-3-Clause".into()],
        )?;
        assert_eq!(changes["license_policy_changed"], true);
        assert!(q
            .rows
            .values()
            .all(|r| r["change"] == "Changed" && r["actions"] == json!([])));
        Ok(())
    }
}
