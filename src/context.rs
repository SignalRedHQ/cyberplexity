// Documentation is untrusted evidence. Only approved passages go to the models.
use crate::search::approved;
use chrono::Utc;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const TTL: i64 = 86400;
type Locks = BTreeMap<String, BTreeSet<String>>;

fn locks(stack: &Value) -> Locks {
    let mut out = Locks::new();
    let labels = stack["stack_hints"].as_array();
    for manifest in stack["manifests"].as_array().into_iter().flatten() {
        if !manifest["manifest"]
            .as_str()
            .is_some_and(|s| Path::new(s).ends_with("Cargo.lock"))
        {
            continue;
        }
        for row in manifest["components"].as_array().into_iter().flatten() {
            if row["kind"] != "locked" || !labels.is_some_and(|a| a.contains(&row["name"])) {
                continue;
            }
            let (Some(name), Some(version)) = (row["name"].as_str(), row["version"].as_str())
            else {
                continue;
            };
            if version.split('.').count() == 3
                && version.split('.').all(|n| n.parse::<u64>().is_ok())
            {
                out.entry(name.to_owned())
                    .or_default()
                    .insert(version.to_owned());
            }
        }
    }
    out
}

fn docs_rs(url: &str) -> Option<(&str, &str)> {
    let path = url
        .strip_prefix("https://docs.rs/")?
        .split(['?', '#'])
        .next()?;
    let mut parts = path.strip_prefix("crate/").unwrap_or(path).split('/');
    Some((parts.next()?, parts.next().unwrap_or("")))
}

fn select(sources: &[Value], stack: &Value, limit: usize) -> Vec<Value> {
    let versions = locks(stack);
    let mut batches = BTreeMap::<u64, Vec<Value>>::new();
    let mut seen = BTreeSet::new();
    for source in sources {
        let Some(original) = source["url"].as_str().filter(|s| approved(s)) else {
            continue;
        };
        let batch = source["batch"].as_u64().unwrap_or(1);
        let mut add = |url: String, name: Option<&str>, version: Option<&str>| {
            if seen.insert(url.trim_end_matches('/').to_owned()) {
                batches
                    .entry(batch)
                    .or_default()
                    .push(json!({"url":url,"search_url":original,
                    "batch":batch,"package":name,"version":version,"source_kind":crate::search::source_kind(&url)}));
            }
        };
        if let Some((name, found)) = docs_rs(original) {
            if let Some(pins) = versions.get(name) {
                if pins.contains(found) {
                    add(original.into(), Some(name), Some(found));
                } else {
                    // Never reuse the original snippet, title or incompatible deep link.
                    for v in pins {
                        add(
                            format!("https://docs.rs/{name}/{v}/{}/", name.replace('-', "_")),
                            Some(name),
                            Some(v),
                        );
                    }
                }
                continue;
            }
            if !versions.is_empty() {
                continue;
            }
        }
        add(original.into(), None, None);
    }
    let mut queues = batches
        .into_values()
        .map(|mut rows| {
            rows.sort_by_key(|r| r["version"].is_null());
            rows.into_iter()
        })
        .collect::<Vec<_>>();
    let mut selected = vec![];
    while selected.len() < limit {
        let before = selected.len();
        selected.extend(
            queues
                .iter_mut()
                .filter_map(Iterator::next)
                .take(limit - before),
        );
        if selected.len() == before {
            break;
        }
    }
    selected
}

fn options(queries: &[String], project_description: Option<&str>) -> Value {
    let topics = queries.join(" | ").chars().take(750).collect::<String>();
    let relevance = project_description.filter(|s| !s.trim().is_empty())
        .map(|description| format!("Does the page document behavior or verification guidance relevant to this project's role ({description}) and at least one of these topics? {topics} A comparable product with a different role is not relevant merely because both use AI or the same language."))
        .unwrap_or_else(|| format!("Does the page document behavior or verification guidance for at least one of these observed-technology topics? {topics}"));
    json!({
        "formats":["highlights"],
        "highlights":{"query":format!("Find documentation and verification guidance for: {topics}"),"max_tokens_per_url":350},
        "criteria":{
            "relevant":{"type":"noul","instructions":relevance},
            "authority":{"type":"noul","instructions":"Is this an authoritative advisory or official technical document, an original publicly disclosed case, or a clearly sourced technical reference? Discount marketing and unsupported claims."},
            "verification":{"type":"noul","instructions":"Does the page include concrete examples, tests or measurable expected behavior?"}
        }
    })
}

fn probability(row: &Value, key: &str) -> Option<f64> {
    row["criteria"][key]["noul"]
        .as_f64()
        .filter(|p| (0.0..=1.0).contains(p))
}

fn evaluate(candidate: &Value, result: &Value) -> Value {
    let mut page = candidate.clone();
    let status = result["status"]["type"].as_str().unwrap_or("missing");
    page["status"] = json!(status);
    page["accepted"] = json!(false);
    if status != "ok" {
        return page;
    }
    let meta = &result["metadata"];
    let source = meta["source_url"].as_str().unwrap_or_default();
    let original_host = candidate["url"]
        .as_str()
        .and_then(|url| url.split('/').nth(2));
    let source_host = source.split('/').nth(2);
    if !approved(source)
        || source_host != original_host
        || (candidate["version"].is_string()
            && docs_rs(source)
                != candidate["package"]
                    .as_str()
                    .zip(candidate["version"].as_str()))
    {
        page["status"] = json!("source_mismatch");
        return page;
    }
    page["source_url"] = json!(source);
    page["title"] = json!(meta["title"]
        .as_str()
        .unwrap_or(source)
        .chars()
        .take(160)
        .collect::<String>());
    page["origin"] = meta["origin"].clone();
    page["fetched_at"] = meta["fetched_at"].clone();
    let relevance = probability(result, "relevant");
    let authority = probability(result, "authority");
    page["scores"] = json!({"relevant":relevance,"authority":authority,"verification":probability(result,"verification")});
    let text = result["highlights"].as_str().unwrap_or("").trim();
    if text.is_empty() {
        page["status"] = json!("no_highlights");
    } else if relevance.is_none() || authority.is_none() {
        page["status"] = json!("unscored");
    } else if relevance.is_some_and(|p| p < 0.5)
        || authority.is_some_and(|p| p < 0.5)
        || (matches!(
            page["source_kind"].as_str(),
            Some("disclosed_case" | "technique" | "project_history")
        ) && probability(result, "verification").is_none_or(|p| p < 0.65))
    {
        page["status"] = json!("below_threshold");
    } else {
        page["passage"] = json!(text.chars().take(1800).collect::<String>());
        page["accepted"] = json!(true);
    }
    page
}

// Keep only the last batch of public documents. Recheck URL, version, age and
// scoring criteria before reuse. A cache miss never prevents an online review.
fn read_cache(path: &Path, options: &Value, now: i64) -> Option<Value> {
    if fs::metadata(path).ok()?.len() > 1_000_000 {
        return None;
    }
    let data: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    if data["options"] != *options || !(0..TTL).contains(&now.checked_sub(data["saved"].as_i64()?)?)
    {
        return None;
    }
    Some(data["results"].clone())
}

fn save_cache(path: &Path, options: &Value, results: &[Value], now: i64) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    let data = json!({"options":options,"saved":now,"results":results});
    let result = file
        .write_all(data.to_string().as_bytes())
        .and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn fresh(row: &Value, now: i64) -> bool {
    row["metadata"]["fetched_at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .is_some_and(|t| (-60..TTL).contains(&(now - t.timestamp())))
}

pub struct Run {
    pub report: Value,
    pub references: Vec<Value>,
}

pub fn collect(
    sources: &[Value],
    queries: &[String],
    stack: &Value,
    limit: u8,
    refresh: bool,
    cache: Option<&Path>,
    mut post: impl FnMut(Value) -> Value,
) -> Run {
    let candidates = select(sources, stack, limit.into());
    let options = options(queries, stack["project_description"].as_str());
    let now = Utc::now().timestamp();
    let cached = cache
        .filter(|_| !refresh)
        .and_then(|path| read_cache(path, &options, now))
        .unwrap_or_default();
    let mut missing = vec![];
    let mut results = vec![];
    for c in &candidates {
        if let Some(row) =
            cached.as_array().into_iter().flatten().find(|r| {
                r["url"] == c["url"] && fresh(r, now) && evaluate(c, r)["accepted"] == true
            })
        {
            results.push(row.clone());
        } else {
            missing.push(c["url"].clone());
        }
    }
    let hits = results.len();
    if !missing.is_empty() {
        let mut req = options.clone();
        req["urls"] = json!(missing);
        req["max_age_seconds"] = json!(if refresh { 0 } else { TTL });
        let data = post(req);
        for row in data["results"].as_array().into_iter().flatten() {
            if missing.contains(&row["url"]) && !results.iter().any(|r| r["url"] == row["url"]) {
                let meta = &row["metadata"];
                results.push(json!({"url":row["url"],"status":row["status"],"criteria":row["criteria"],
                    "highlights":row["highlights"],"metadata":{"title":meta["title"],"source_url":meta["source_url"],
                    "fetched_at":meta["fetched_at"],"origin":meta["origin"]}}));
            }
        }
    }
    let mut pages = vec![];
    let mut references = vec![];
    let mut seen = BTreeSet::new();
    let mut keep = vec![];
    for c in &candidates {
        let found = results.iter().position(|r| r["url"] == c["url"]);
        let row = found.map(|i| &results[i]).unwrap_or(&Value::Null);
        let mut page = evaluate(c, row);
        page["local_cache"] = json!(found.is_some_and(|i| i < hits));
        if page["accepted"] == true {
            if seen.insert(
                page["source_url"]
                    .as_str()
                    .unwrap_or_default()
                    .trim_end_matches('/')
                    .to_owned(),
            ) {
                let id = references.len() + 1;
                page["reference"] = json!(id);
                references.push(
                    json!({"id":id,"url":page["source_url"],"title":page["title"],
                    "package":page["package"],"version":page["version"],"passage":page["passage"],
                    "batch":page["batch"],"scores":page["scores"],"source_kind":page["source_kind"]}),
                );
                keep.push(row.clone());
            } else {
                page["accepted"] = json!(false);
                page["status"] = json!("duplicate");
            }
        }
        pages.push(page);
    }
    let cache_error = cache.is_some_and(|path| {
        !missing.is_empty() && !keep.is_empty() && save_cache(path, &options, &keep, now).is_err()
    });
    Run {
        report: json!({"pages":pages,"limit":limit,"candidates":candidates.len(),
            "requested":missing.len(),"cache_hits":hits,"cache_write_failed":cache_error,"accepted":references.len()}),
        references,
    }
}

pub fn report_schema() -> Value {
    json!({"type":"json_schema","json_schema":{"name":"review","schema":{
        "type":"object","properties":{"summary":{"type":"string"},"recommendations":{"type":"array","items":{
            "type":"object","properties":{"action":{"type":"string"},"verification":{"type":"string"},
                "reference":{"type":"integer"},"region":{"type":"integer"}},
            "additionalProperties":false,"required":["action","verification","reference","region"]}}},
        "additionalProperties":false,"required":["summary","recommendations"]}}})
}

fn version_change(action: &str) -> bool {
    action
        .split(|c: char| !c.is_ascii_alphabetic())
        .any(|word| {
            matches!(
                word.to_ascii_lowercase().as_str(),
                "upgrade" | "update" | "bump" | "pin" | "install" | "downgrade"
            )
        })
}

fn declared_package(stack: &Value, package: &str) -> bool {
    let normalized = package.to_ascii_lowercase().replace('_', "-");
    stack["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|manifest| manifest["components"].as_array().into_iter().flatten())
        .filter_map(|component| component["name"].as_str())
        .any(|name| name.to_ascii_lowercase().replace('_', "-") == normalized)
}

pub fn attach(plan: &mut Value, raw: &str, stack: &Value) -> Result<(), String> {
    let doc: Value = serde_json::from_str(raw).map_err(|_| "Invalid Agent review JSON")?;
    let summary = doc["summary"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("Missing review summary")?;
    let actions = doc["recommendations"]
        .as_array()
        .ok_or("Missing recommendations")?;
    let mut recommendations = vec![];
    let mut rejected = vec![];
    for item in actions.iter().take(3) {
        let action = item["action"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Missing review action")?;
        let verification = item["verification"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Missing verification")?;
        let reference = plan["agent_references"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["id"] == item["reference"]);
        if version_change(action) {
            let package = reference.and_then(|r| r["package"].as_str());
            let supported = package.is_some_and(|name| {
                declared_package(stack, name)
                    && action
                        .split(|c: char| !c.is_ascii_alphanumeric() && !"-_./@+".contains(c))
                        .any(|token| {
                            token
                                .trim_end_matches('.')
                                .replace('_', "-")
                                .eq_ignore_ascii_case(&name.replace('_', "-"))
                        })
            });
            if !supported {
                rejected.push(json!({"action":action,
                    "reason":"Version change requires a matching documented package in the project manifests and its reference"}));
                continue;
            }
        }
        let region = plan["index"]["matches"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| {
                m["id"] == item["region"] && reference.is_none_or(|r| r["batch"] == m["query"])
            });
        recommendations.push(json!({"action":action,"verification":verification,
            "reference":reference.map(|r|&r["id"]),"region":region.map(|m|&m["id"])}));
    }
    plan["suggested_plan"] = json!(summary);
    plan["recommendations"] = json!(recommendations);
    if rejected.is_empty() {
        if let Some(record) = plan.as_object_mut() {
            record.remove("rejected_recommendations");
        }
    } else {
        plan["rejected_recommendations"] = json!(rejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PIN: &str = "https://docs.rs/ureq/2.12.1/ureq/";
    fn stack() -> Value {
        json!({"stack_hints":["ureq"],"manifests":[{"manifest":"Cargo.lock","components":[
            {"name":"ureq","kind":"locked","version":"2.12.1"},
            {"name":"private","kind":"locked","version":"2.0.1"}]}]})
    }
    fn ok(url: &str) -> Value {
        json!({"url":url,"metadata":{"source_url":url,"fetched_at":Utc::now().to_rfc3339(),"origin":"live"},
            "criteria":{"relevant":{"noul":0.85},"authority":{"noul":0.98},"verification":{"noul":0.7}},
            "status":{"type":"ok"},"highlights":"Check the timeout."})
    }
    #[test]
    fn pins_public_locked_versions_and_validates_redirects() {
        let sources = [
            json!({"url":"https://docs.rs/crate/ureq/latest","snippet":"obsolete"}),
            json!({"url":"https://docs.rs/ureq/3.5.0/ureq/"}),
            json!({"url":"https://docs.rs/private/latest/"}),
        ];
        let rows = select(&sources, &stack(), 10);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["url"], PIN);
        assert!(!rows[0].to_string().contains("obsolete"));
        for bad in [
            "https://docs.rs/crate/ureq/3.5.0",
            "https://docs.rs/bad/2.12.1/",
            "https://elsewhere.invalid/",
        ] {
            let mut redirect = ok(PIN);
            redirect["metadata"]["source_url"] = json!(bad);
            assert_eq!(evaluate(&rows[0], &redirect)["status"], "source_mismatch");
        }
        assert_eq!(evaluate(&rows[0], &ok(PIN))["accepted"], true);
    }
    #[test]
    fn preserves_query_diversity_and_excludes_failed_or_unscored_pages() {
        let sources = [
            json!({"url":"https://doc.rust-lang.org/a","batch":1}),
            json!({"url":"https://doc.rust-lang.org/b","batch":1}),
            json!({"url":PIN,"batch":2}),
        ];
        let run = collect(
            &sources,
            &["test".into()],
            &stack(),
            2,
            false,
            None,
            |request| {
                assert_eq!(request["urls"], json!(["https://doc.rust-lang.org/a", PIN]));
                json!({"results":[ok(PIN),{"url":"https://doc.rust-lang.org/a","status":{"type":"transient_error"}}]})
            },
        );
        assert_eq!(run.references.len(), 1);
        assert_eq!(run.references[0]["batch"], 2);
        assert_eq!(run.report["pages"][0]["status"], "transient_error");
        let mut result = ok(PIN);
        for value in [json!(-1), json!(1.1), Value::Null, json!(0.49)] {
            result["criteria"]["authority"]["noul"] = value;
            assert_eq!(evaluate(&sources[2], &result)["accepted"], false);
        }
    }
    #[test]
    fn reuse_cache_only_with_current_pages_and_identical_topics() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("cyberplexity-docs-{}", std::process::id()));
        fs::create_dir(&dir).map_err(|e| e.to_string())?;
        let path = dir.join("cache.json");
        let sources = [json!({"url":PIN,"batch":1})];
        let mut calls = 0;
        for (topic, refresh, hits) in [
            ("first", false, 0),
            ("first", false, 1),
            ("other", false, 0),
            ("other", true, 0),
        ] {
            let run = collect(
                &sources,
                &[topic.into()],
                &stack(),
                10,
                refresh,
                Some(&path),
                |body| {
                    calls += 1;
                    assert_eq!(body["max_age_seconds"], if refresh { 0 } else { TTL });
                    json!({"results":[ok(PIN)]})
                },
            );
            assert_eq!(run.report["cache_hits"], hits);
            assert_eq!(run.references.len(), 1);
        }
        assert_eq!(calls, 3);
        assert!(!fresh(&ok(PIN), Utc::now().timestamp() + TTL + 5));
        fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
        Ok(())
    }
    #[test]
    fn recommendations_only_link_supplied_evidence() -> Result<(), String> {
        let mut plan = json!({"agent_references":[{"id":1,"batch":1}],"index":{"matches":[{"id":4,"query":1},{"id":5,"query":2}]}});
        let rec = |reference, region| json!({"action":"Test","verification":"Pass","reference":reference,"region":region});
        attach(
            &mut plan,
            &json!({"summary":"Review","recommendations":[rec(1,4),rec(1,5),rec(99,77)]})
                .to_string(),
            &stack(),
        )?;
        assert_eq!(plan["recommendations"][0]["region"], 4);
        assert!(plan["recommendations"][1]["region"].is_null());
        assert!(plan["recommendations"][2]["reference"].is_null());
        Ok(())
    }
    #[test]
    fn external_analogy_cannot_become_unlisted_dependency_upgrade() -> Result<(), String> {
        let mut plan = json!({"agent_references":[
            {"id":1,"source_kind":"disclosed_case","title":"Peer product advisory","package":null},
            {"id":2,"source_kind":"documentation","package":"ureq"}]});
        attach(&mut plan, &json!({"summary":"Review","recommendations":[
            {"action":"Upgrade PeerProduct to 9.0","verification":"Check","reference":1,"region":0},
            {"action":"Upgrade ureq-extra to a reviewed release","verification":"Check","reference":2,"region":0},
            {"action":"Upgrade ureq to a reviewed release","verification":"Run tests","reference":2,"region":0}
        ]}).to_string(), &stack())?;
        assert_eq!(plan["recommendations"].as_array().unwrap().len(), 1);
        assert!(plan["recommendations"][0]["action"]
            .as_str()
            .unwrap()
            .contains("ureq"));
        assert_eq!(
            plan["rejected_recommendations"].as_array().unwrap().len(),
            2
        );
        Ok(())
    }
    #[test]
    fn context_usage_counted_once() {
        let mut trace = vec![crate::trace::event(
            "v1/context",
            &json!({}),
            &json!({"usage":{"cost":{"total_cost":0.0012},"criteria":{"input_tokens":3100}}}),
            Some(200),
            4,
        )];
        let bill = crate::trace::summarize(&mut trace);
        assert_eq!(bill["tokens"], 3100);
        assert_eq!(bill["known_usd"], 0.0012);
        assert_eq!(trace[0]["component"], "Context");
    }
}
