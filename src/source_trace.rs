//! Ground an Agent's source-path interpretation in exact, locally checked lines.
use crate::repo_tools::Inspector;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn path_tokens(path: &str) -> BTreeSet<String> {
    const GENERIC: &[&str] = &[
        "platform",
        "backend",
        "frontend",
        "server",
        "service",
        "services",
        "routes",
        "route",
        "src",
        "source",
        "agent",
        "agents",
        "index",
        "handler",
        "handlers",
        "models",
        "model",
        "utils",
        "shared",
        "typescript",
        "javascript",
    ];
    path.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| part.len() >= 3 && !GENERIC.contains(part))
        .map(str::to_owned)
        .collect()
}

fn params_properties(text: &str) -> BTreeSet<String> {
    text.split("params.")
        .skip(1)
        .filter_map(|tail| {
            let name = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>();
            (name.len() >= 3 && name.len() <= 80).then_some(name)
        })
        .collect()
}

pub fn prompt_evidence(
    model: &Value,
    specs: &Value,
    analysis: &Value,
    context: &Value,
    focus_index: usize,
    inspector: &Inspector,
) -> Value {
    let mut by_id = BTreeMap::<String, Value>::new();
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
                by_id.insert(
                    id.to_owned(),
                    json!({"id":id,"kind":row["kind"],
                    "location":row["location"],"route":row["route"],"handler":row["handler"]}),
                );
            }
        }
    }
    for row in model["role_model"]["guard_indicators"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(id) = row["id"].as_str() {
            by_id.insert(
                id.to_owned(),
                json!({"id":id,"kind":"guard","location":row["location"]}),
            );
        }
    }
    for row in specs["operations"].as_array().into_iter().flatten() {
        if let Some(id) = row["id"].as_str() {
            by_id.insert(
                id.to_owned(),
                json!({"id":id,"kind":"api_contract","file":row["file"],
                "method":row["method"],"path":row["path"]}),
            );
        }
    }
    let windows = context["windows"].as_array();
    let ideas = analysis["attack_ideas"]
        .as_array()
        .into_iter()
        .flatten()
        .take(4)
        .enumerate()
        .filter(|(index, _)| *index == focus_index)
        .map(|(index, idea)| {
            let ids = idea["basis_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let bases = ids
                .iter()
                .filter_map(|id| by_id.get(*id))
                .collect::<Vec<_>>();
            let excerpts = windows
                .into_iter()
                .flatten()
                .filter(|w| w["basis_id"].as_str().is_some_and(|id| ids.contains(&id)))
                .take(3)
                .collect::<Vec<_>>();
            let basis_tokens = bases
                .iter()
                .flat_map(|row| {
                    row["location"]["file"]
                        .as_str()
                        .or_else(|| row["file"].as_str())
                        .map(path_tokens)
                        .unwrap_or_default()
                })
                .collect::<BTreeSet<_>>();
            let mut related = windows
                .into_iter()
                .flatten()
                .filter(|w| {
                    w["kind"] == "sink"
                        && !w["basis_id"].as_str().is_some_and(|id| ids.contains(&id))
                })
                .filter_map(|w| {
                    let overlap = w["file"]
                        .as_str()
                        .map(path_tokens)
                        .unwrap_or_default()
                        .intersection(&basis_tokens)
                        .count();
                    (overlap > 0).then_some((overlap, w))
                })
                .collect::<Vec<_>>();
            related.sort_by_key(|a| std::cmp::Reverse(a.0));
            let related_sinks = related
                .into_iter()
                .take(2)
                .map(|(_, w)| w)
                .collect::<Vec<_>>();
            let related_assignments = related_sinks
                .iter()
                .flat_map(|w| {
                    let path = w["file"].as_str().unwrap_or_default();
                    let properties = params_properties(w["text"].as_str().unwrap_or_default());
                    properties
                        .into_iter()
                        .flat_map(move |property| inspector.assignment_leads(path, &property))
                })
                .take(3)
                .collect::<Vec<_>>();
            json!({"idea_index":index,"statement":idea["statement"],
                "validation_step":idea["validation_step"],"basis":bases,
                "source_windows":excerpts,"related_sink_leads":related_sinks,
                "related_property_assignments":related_assignments})
        })
        .collect::<Vec<_>>();
    json!({"ideas":ideas,"limits":{"max_tool_calls":12,"max_shared_source_bytes":48*1024,
        "read_only":true}})
}

pub fn ground(raw: &Value, inspector: &Inspector, idea_count: usize) -> Result<Value, String> {
    let rows = raw["traces"]
        .as_array()
        .filter(|a| a.len() <= 5)
        .ok_or("Invalid source trace list")?;
    let mut seen = BTreeSet::new();
    let mut out = vec![];
    for row in rows {
        let Some(index) = row["idea_index"]
            .as_u64()
            .map(|n| n as usize)
            .filter(|n| *n < idea_count)
        else {
            continue;
        };
        if !seen.insert(index) {
            continue;
        }
        let assessment = row["assessment"].as_str().unwrap_or("unresolved");
        let mut references = vec![];
        for reference in row["references"].as_array().into_iter().flatten().take(6) {
            let (Some(path), Some(line), Some(quote)) = (
                reference["path"].as_str(),
                reference["line"].as_u64(),
                reference["quote"].as_str(),
            ) else {
                continue;
            };
            if let Some(checked) = inspector.checked_reference(path, line as usize, quote) {
                references.push(checked);
            }
        }
        let model_references_kept = references.len();
        if assessment == "candidate_bypass"
            && !references.iter().any(|reference| {
                let line = reference["source_line"].as_str().unwrap_or_default().trim();
                (line.starts_with("if ") || line.starts_with("if("))
                    && ["validate", "assert", "authorize", "check"]
                        .iter()
                        .any(|word| line.to_ascii_lowercase().contains(word))
            })
        {
            for reference in references.clone() {
                let (Some(path), Some(line)) =
                    (reference["path"].as_str(), reference["line"].as_u64())
                else {
                    continue;
                };
                if let Some(guard) = inspector.nearby_quoted_guard(
                    path,
                    line as usize,
                    row["guard"].as_str().unwrap_or_default(),
                ) {
                    if !references.iter().any(|existing| {
                        existing["path"] == guard["path"] && existing["line"] == guard["line"]
                    }) {
                        references.push(guard);
                    }
                    break;
                }
            }
        }
        let has_guard_line = references.iter().any(|reference| {
            let line = reference["source_line"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            [
                "if ",
                "if(",
                "authorize",
                "validate",
                "assert",
                "require",
                "permission",
                "guard",
                "deny",
                "throw ",
            ]
            .iter()
            .any(|keyword| line.contains(keyword))
        });
        let conditional_validator = references.iter().any(|reference| {
            let line = reference["source_line"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            (line.starts_with("if ") || line.starts_with("if("))
                && ["validate", "assert", "authorize", "check"]
                    .iter()
                    .any(|word| line.contains(word))
                && !line.contains("throw ")
                && !line.contains("return ")
        });
        let accepted = matches!(assessment, "candidate_bypass" | "guard_observed")
            && references.len()
                >= if assessment == "candidate_bypass" {
                    2
                } else {
                    1
                }
            && has_guard_line
            && !(assessment == "guard_observed" && conditional_validator && references.len() < 3)
            && (assessment != "candidate_bypass"
                || !bounded_text(&row["bypass_condition"]).is_empty());
        let bounded = |field: &str| bounded_text(&row[field]);
        out.push(json!({"idea_index":index,
            "assessment":if accepted {assessment} else {"unresolved"},
            "assessment_reason":if !accepted && assessment=="guard_observed" && conditional_validator {
                "Conditional validator cited without enough references to establish which branch receives caller input"
            } else if !accepted {"Source support was insufficient for this assessment"} else {"Checked source lines support a static interpretation only"},
            "state":"agent_interpretation_not_runtime_verified",
            "flow":bounded("flow"),"guard":bounded("guard"),
            "bypass_condition":bounded("bypass_condition"),
            "next_check":bounded("next_check"),"references":references,
            "references_rejected":row["references"].as_array().map_or(0,Vec::len).saturating_sub(model_references_kept),
            "references_added_locally":references.len().saturating_sub(model_references_kept)}));
    }
    for index in 0..idea_count.min(4) {
        if !seen.contains(&index) {
            out.push(json!({"idea_index":index,"assessment":"unresolved",
                "assessment_reason":"No source trace returned","state":"not_traced",
                "flow":"","guard":"","bypass_condition":"",
                "next_check":"","references":[],"references_rejected":0,
                "references_added_locally":0}));
        }
    }
    out.sort_by_key(|row| row["idea_index"].as_u64().unwrap_or(u64::MAX));
    Ok(
        json!({"state":"agent_source_interpretation_unverified","traces":out,
        "tool_summary":inspector.summary()}),
    )
}

pub fn merge(previous: &Value, updated: Value, idea_count: usize) -> Value {
    let Some(old_rows) = previous["traces"].as_array() else {
        return updated;
    };
    let Some(new_rows) = updated["traces"].as_array() else {
        return updated;
    };
    let mut by_index = BTreeMap::<usize, Value>::new();
    for row in old_rows.iter().chain(new_rows) {
        if let Some(index) = row["idea_index"]
            .as_u64()
            .map(|n| n as usize)
            .filter(|n| *n < idea_count)
        {
            by_index.insert(index, row.clone());
        }
    }
    let mut merged = updated;
    merged["traces"] = json!(by_index.into_values().collect::<Vec<_>>());
    merged["total_ideas"] = json!(idea_count);
    merged["traced_ideas"] = json!(merged["traces"].as_array().map_or(0, |rows| rows
        .iter()
        .filter(|row| row["state"] != "not_traced")
        .count()));
    for field in ["tool_calls", "shared_bytes", "idea_sessions"] {
        merged["tool_summary"][field] = json!(
            previous["tool_summary"][field].as_u64().unwrap_or(0)
                + merged["tool_summary"][field].as_u64().unwrap_or(0)
        );
    }
    for field in ["read_paths", "search_queries"] {
        let values = previous["tool_summary"][field]
            .as_array()
            .into_iter()
            .flatten()
            .chain(
                merged["tool_summary"][field]
                    .as_array()
                    .into_iter()
                    .flatten(),
            )
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>();
        merged["tool_summary"][field] = json!(values);
    }
    merged
}

fn bounded_text(value: &Value) -> &str {
    value.as_str().filter(|s| s.len() <= 600).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Source;
    use std::fs;

    #[test]
    fn trace_rejects_invented_lines_and_downgrades_unanchored_bypass() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-source-trace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("app.ts"),
            "const trusted = caller.origin;\nif (!trusted) validate(url);\nfetch(url);\n",
        )
        .unwrap();
        let inspector = Inspector::new(
            &dir,
            &[Source {
                path: dir.join("app.ts"),
                language: "TypeScript",
            }],
            &json!({"files":[]}),
        )
        .unwrap();
        let raw = json!({"traces":[{"idea_index":0,"assessment":"candidate_bypass",
            "flow":"Caller chooses origin","guard":"Skipped for trusted origin",
            "bypass_condition":"Caller controls the trusted origin","next_check":"Test private URL",
            "references":[{"path":"app.ts","line":1,"quote":"caller.origin"},
                {"path":"app.ts","line":2,"quote":"if (!trusted)"},
                {"path":"app.ts","line":3,"quote":"invented"}]}]});
        let result = ground(&raw, &inspector, 2).unwrap();
        assert_eq!(result["traces"][0]["assessment"], "candidate_bypass");
        assert_eq!(
            result["traces"][0]["references"].as_array().unwrap().len(),
            2
        );
        assert_eq!(result["traces"][0]["references_rejected"], 1);
        assert_eq!(result["traces"][1]["assessment"], "unresolved");
        let only_one = json!({"traces":[{"idea_index":0,"assessment":"candidate_bypass",
            "references":[{"path":"app.ts","line":1,"quote":"caller.origin"}]}]});
        assert_eq!(
            ground(&only_one, &inspector, 1).unwrap()["traces"][0]["assessment"],
            "unresolved"
        );
        let asserted_guard = json!({"traces":[{"idea_index":0,"assessment":"guard_observed",
            "references":[{"path":"app.ts","line":1,"quote":"caller.origin"},
                {"path":"app.ts","line":2,"quote":"if (!trusted) validate"}]}]});
        assert_eq!(
            ground(&asserted_guard, &inspector, 1).unwrap()["traces"][0]["assessment"],
            "unresolved"
        );
        let nearby = json!({"traces":[{"idea_index":0,"assessment":"candidate_bypass",
            "flow":"caller to fetch","guard":"if (!trusted) validate(url);",
            "bypass_condition":"caller controls trusted","next_check":"test",
            "references":[{"path":"app.ts","line":1,"quote":"caller.origin"},
                {"path":"app.ts","line":3,"quote":"fetch(url)"}]}]});
        let with_guard = ground(&nearby, &inspector, 1).unwrap();
        assert_eq!(with_guard["traces"][0]["assessment"], "candidate_bypass");
        assert_eq!(with_guard["traces"][0]["references_added_locally"], 1);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn route_basis_includes_a_matching_network_sink_as_a_lead() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-trace-lead-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("backend/src/services")).unwrap();
        let path = dir.join("backend/src/services/a2a-outbound-registry.ts");
        fs::write(
            &path,
            "const options = {\n  trustedOrigin: new URL(source.url).origin,\n};\n",
        )
        .unwrap();
        let inspector = Inspector::new(
            &dir,
            &[Source {
                path,
                language: "TypeScript",
            }],
            &json!({"files":[]}),
        )
        .unwrap();
        let model = json!({"entry_points":[{"id":"T-route","kind":"entry",
            "location":{"file":"backend/src/routes/a2a-remote-agent/routes.ts","line":20}}],
            "sinks":[{"id":"T-sink","kind":"sink",
                "location":{"file":"backend/src/services/a2a-outbound-registry.ts","line":90}}]});
        let analysis = json!({"attack_ideas":[{"statement":"SSRF through A2A inspection",
            "validation_step":"Check URL","basis_ids":["T-route"]}]});
        let context = json!({"windows":[{"basis_id":"T-sink","kind":"sink",
            "file":"backend/src/services/a2a-outbound-registry.ts",
            "text":"const trusted = isTrusted(url, params.trustedOrigin);\nif (!trusted) validateOutboundUrl(url);"}]});
        let evidence = prompt_evidence(
            &model,
            &json!({"operations":[]}),
            &analysis,
            &context,
            0,
            &inspector,
        );
        assert_eq!(
            evidence["ideas"][0]["related_sink_leads"][0]["basis_id"],
            "T-sink"
        );
        assert!(
            evidence["ideas"][0]["related_property_assignments"][0]["text"]
                .as_str()
                .unwrap()
                .contains("new URL(source.url).origin")
        );
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn focused_refresh_replaces_only_its_idea_and_accumulates_tool_usage() {
        let old = json!({"traces":[{"idea_index":0,"assessment":"unresolved"},
            {"idea_index":1,"assessment":"guard_observed"}],
            "tool_summary":{"tool_calls":10,"shared_bytes":100,"idea_sessions":2,
                "read_paths":["a.ts"],"search_queries":["auth"]}});
        let new = json!({"traces":[{"idea_index":0,"assessment":"candidate_bypass"}],
            "tool_summary":{"tool_calls":4,"shared_bytes":50,"idea_sessions":1,
                "read_paths":["a.ts","b.ts"],"search_queries":["trusted"]}});
        let result = merge(&old, new, 2);
        assert_eq!(result["traces"][0]["assessment"], "candidate_bypass");
        assert_eq!(result["traces"][1]["assessment"], "guard_observed");
        assert_eq!(result["tool_summary"]["tool_calls"], 14);
        assert_eq!(
            result["tool_summary"]["read_paths"],
            json!(["a.ts", "b.ts"])
        );
    }
}
