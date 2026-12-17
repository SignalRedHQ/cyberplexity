// Only fixed labels and numeric observations leave the local quality queue.
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};

const LIMIT: usize = 64;

fn measurement(rule: &str, message: &str) -> Option<(u32, u32)> {
    let separator = match rule {
        "clippy::too_many_lines" | "clippy::too_many_arguments" | "long_line" | "long_function" => {
            "/"
        }
        "E501" | "C901" | "clippy::cognitive_complexity" => ">",
        _ => return None,
    };
    let (_, tail) = message.strip_suffix(')')?.rsplit_once('(')?;
    let (observed, limit) = tail.split_once(separator)?;
    let observed = observed.trim().parse::<u32>().ok()?;
    let limit = limit.trim().parse::<u32>().ok()?;
    (observed > limit && limit > 0).then_some((observed, limit))
}

fn signals(row: &Value) -> Value {
    // Rule names come from the closed set in quality.rs, never from history.
    let rule = row["rule"].as_str().unwrap_or_default();
    let mut facts = json!({"rule":rule});
    if let Some((observed, limit)) = measurement(rule, row["message"].as_str().unwrap_or_default())
    {
        facts["observed"] = json!(observed);
        facts["limit"] = json!(limit);
    }
    if row["tool"] == "Cyberplexity" {
        facts["language"] = row["location"]["language"].clone();
    }
    if row["tool"] == "Licenses" {
        let loc = &row["location"];
        facts["version_known"] = json!(loc["version"].is_string());
        facts["manifests"] = json!(loc["properties"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["name"] == "cyberplexity:manifest")
            .count());
    }
    if let Some(change @ ("New" | "Changed" | "Recurring")) = row["change"].as_str() {
        facts["comparison"] = json!(change);
    }
    facts
}

// One question per distinct set of facts. Rotate through rules before allocating
// extra slots to a common rule so a formatting-heavy project cannot fill the batch.
pub fn rank(report: &mut Value, score: impl FnOnce(&Value) -> Value) -> Value {
    let Some(items) = report["items"].as_array_mut() else {
        return Value::Null;
    };
    let mut by_rule = BTreeMap::<String, VecDeque<String>>::new();
    let mut indices = BTreeMap::<String, Vec<usize>>::new();
    for (i, row) in items.iter_mut().enumerate() {
        let facts = signals(row);
        let id = facts.to_string();
        let entries = indices.entry(id.clone()).or_default();
        if entries.is_empty() {
            by_rule
                .entry(facts["rule"].as_str().unwrap_or_default().to_owned())
                .or_default()
                .push_back(id);
        }
        entries.push(i);
        row["signals"] = facts;
        row["question"] = Value::Null;
    }
    let mut questions = json!({});
    let mut count = 0;
    while count < indices.len().min(LIMIT) {
        for id in by_rule
            .values_mut()
            .filter_map(VecDeque::pop_front)
            .take(LIMIT - count)
        {
            let key = format!("quality_{count}");
            let rows = &indices[&id];
            let mut facts = items[rows[0]]["signals"].clone();
            facts["items_with_same_evidence"] = json!(rows.len());
            questions[&key] = facts;
            for i in rows {
                items[*i]["question"] = json!(key);
            }
            count += 1;
        }
    }
    let answers = if count == 0 {
        Value::Null
    } else {
        score(&questions)
    };
    let mut scored = 0;
    let mut omitted = 0;
    for row in items.iter_mut() {
        let key = row["question"].as_str();
        if key.is_none() {
            omitted += 1;
        }
        let p = key
            .and_then(|k| answers[k].as_f64())
            .filter(|v| (0.0..=1.0).contains(v));
        if p.is_some() {
            scored += 1;
        }
        row["probability"] = json!(p);
        row["priority"] = json!(match p {
            Some(n) if n >= 0.75 => "First",
            Some(n) if n < 0.35 => "Later",
            _ => "Review",
        });
    }
    items.sort_by(|a, b| {
        let score = |row: &Value| row["probability"].as_f64().unwrap_or(0.5);
        score(b).total_cmp(&score(a))
    });
    json!({"questions":count,"scored":scored,"unscored":items.len()-scored,"over_budget":omitted})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn different_excesses_get_distinct_questions_and_identical_evidence_shares_one() {
        let item = |n| {
            json!({"rule":"clippy::too_many_lines","tool":"Clippy",
            "message":format!("private function details ({n}/100)"),"actions":[{"status":"Deferred"}],
            "location":{"file":"confidential.rs"},"change":"Recurring"})
        };
        let mut report = json!({"items":[item(112),item(198),item(112)]});
        let coverage = rank(&mut report, |state| {
            let raw = state.to_string();
            for private in ["private", "confidential", "Deferred"] {
                assert!(!raw.contains(private));
            }
            assert_eq!(state["quality_0"]["items_with_same_evidence"], 2);
            assert_eq!(state["quality_1"]["observed"], 198);
            assert_eq!(state["quality_1"]["comparison"], "Recurring");
            json!({"quality_1":0.95,"quality_0":0.36})
        });
        assert_eq!(coverage["questions"], 2);
        assert_eq!(coverage["scored"], 3);
        assert_eq!(report["items"][0]["signals"]["observed"], 198);
        assert_eq!(report["items"][1]["probability"], 0.36);
        assert_eq!(report["items"][2]["probability"], 0.36);
    }

    #[test]
    fn one_batch_rotates_between_rules_and_retains_overflow() {
        let mut items:Vec<Value>=(100..170).map(|n|json!({"tool":"Ruff","rule":"E501","message":format!("Line too long ({n} > 88)")})).collect();
        items.push(
            json!({"tool":"Licenses","rule":"missing_license","location":{"package":"private"}}),
        );
        let mut report = json!({"items":items});
        let coverage = rank(&mut report, |state| {
            assert_eq!(state.as_object().map(|s| s.len()), Some(LIMIT));
            assert_eq!(state["quality_1"]["rule"], "missing_license");
            assert!(!state.to_string().contains("private"));
            json!({"quality_1":0.8})
        });
        assert_eq!(coverage["scored"], 1);
        assert_eq!(coverage["over_budget"], 7);
        assert_eq!(coverage["unscored"], 70);
        assert_eq!(report["items"].as_array().map(Vec::len), Some(71));
        assert_eq!(report["items"][0]["rule"], "missing_license");
        assert_eq!(report["items"][70]["priority"], "Review");
    }
    #[test]
    fn invalid_measurements_are_not_forwarded() {
        for msg in [
            "private (10/0)",
            "text (501/100) more",
            "name (2/9)",
            "name (a/b)",
        ] {
            assert_eq!(measurement("clippy::too_many_lines", msg), None);
        }
        assert_eq!(measurement("F401", "name (23 > 9)"), None);
    }
}
