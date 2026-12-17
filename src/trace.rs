// Retain public output text and usage. Never record HTTP headers or hidden model data.
use serde_json::{json, Value};

pub fn answer(data: &Value) -> String {
    data["output"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["type"] == "message")
        .flat_map(|m| m["content"].as_array().into_iter().flatten())
        .filter(|c| c["type"] == "output_text")
        .filter_map(|c| c["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn event(path: &str, request: &Value, data: &Value, status: Option<u16>, ms: u64) -> Value {
    let threat_name = request["response_format"]["json_schema"]["name"]
        .as_str()
        .unwrap_or_default();
    let threat_synthesis = path == "v1/agent" && threat_name == "threat_analysis";
    let threat_queries = path == "v1/agent" && threat_name == "threat_queries";
    let repository_investigation = path == "v1/agent" && threat_name == "repository_investigation";
    let (component, phase, response) = match path {
        "v1/agent" => (
            "Agent",
            if threat_synthesis {
                "Threat synthesis"
            } else if threat_queries {
                "Threat query planning"
            } else if repository_investigation {
                "Repository investigation"
            } else if request["response_format"]["json_schema"]["name"] != "plan" {
                "Review synthesis"
            } else {
                "Stack analysis"
            },
            if threat_synthesis || threat_queries || repository_investigation {
                json!({"answer_chars":answer(data).len(),"function_calls":data["output"].as_array().into_iter().flatten()
                    .filter(|item|item["type"]=="function_call").count()})
            } else {
                json!(answer(data))
            },
        ),
        "search" => (
            "Search",
            "Documentation search",
            json!({"received":data["results"].as_array().map_or(0,Vec::len),"sources":crate::search::references(data).unwrap_or_default()}),
        ),
        "v1/context" => (
            "Context","Documentation passages",
            json!(data["results"].as_array().into_iter().flatten().take(10).map(|row|json!({
                "url":row["url"],"status":row["status"]["type"],"source_url":row["metadata"]["source_url"],
                "criteria":row["criteria"],"highlight_chars":row["highlights"].as_str().map(str::len)
            })).collect::<Vec<_>>())
        ),
        "v1/embeddings" => (
            "Embeddings",
            if request["input_type"] == "document" {
                "Index source windows"
            } else {
                "Retrieve matching regions"
            },
            json!({"vectors":data["data"].as_array().map_or(0,Vec::len)}),
        ),
        "v1/decisions" => (
            "Decisions",
            if request["questions"].get("quality_0").is_some() {
                "Quality priorities"
            } else if request["questions"].get("long_lines").is_some() {
                "Check selection"
            } else {
                "Evidence and triage"
            },
            data["answers"].clone(),
        ),
        _ => (
            "Orchestrator",
            "Review methodology",
            data["choices"][0]["message"]["content"].clone(),
        ),
    };
    let redacted;
    let request = if threat_synthesis || threat_queries || repository_investigation {
        redacted = json!({"model":request["model"],"response_format":threat_name,
            "input_chars":request["input"].as_str().map_or_else(||request["input"].to_string().len(),str::len)});
        &redacted
    } else if path == "v1/embeddings" {
        redacted = json!({"model":request["model"],"input_type":request["input_type"],"count":request["input"].as_array().map_or(0,Vec::len)});
        &redacted
    } else {
        request
    };
    let tools: Vec<_> = data["output"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["type"].as_str())
        .filter(|kind| kind.contains("search") || *kind == "skill_loaded")
        .collect();
    let usage = &data["usage"];
    let price = usage["cost"]["total_cost"]
        .as_f64()
        .or_else(|| usage["cost"].as_f64())
        .or_else(|| usage["total_cost"].as_f64());
    let (cost, basis) = if let Some(amount) = price {
        (Some(amount), "API usage")
    } else if path == "search" && status.is_some_and(|n| (200..300).contains(&n)) {
        (Some(0.005), "List rate")
    } else {
        (None, "Unavailable")
    };
    json!({"component":component,"phase":phase,"path":path,"request":request,
        "model":data["model"].as_str().or(request["model"].as_str()),
        "response":response,"status":status,"agent_status":if path=="v1/agent" {data["status"].clone()} else {Value::Null},
        "incomplete_reason":if path=="v1/agent" {data["incomplete_details"]["reason"].clone()} else {Value::Null},
        "elapsed_ms":ms,"usage":usage,"tools":tools,"cost_usd":cost,"basis":basis})
}

// Rate card checked 2026-12-14. Unknown values remain null instead of zero.
pub fn summarize(events: &mut [Value]) -> Value {
    let mut reported = 0.;
    let mut estimated = 0.;
    let mut missing = 0;
    let mut tokens = 0;
    let mut elapsed = 0;
    for item in events.iter_mut() {
        let usage = &item["usage"];
        elapsed += item["elapsed_ms"].as_u64().unwrap_or(0);
        tokens += usage["total_tokens"].as_u64().unwrap_or_else(|| {
            usage["input_tokens"]
                .as_u64()
                .or_else(|| usage["criteria"]["input_tokens"].as_u64())
                .unwrap_or(0)
                + usage["output_tokens"].as_u64().unwrap_or(0)
        });
        if item["basis"] == "API usage" {
            if let Some(cost) = item["cost_usd"].as_f64() {
                reported += cost;
                continue;
            }
        }
        let price = match item["model"].as_str() {
            Some(model @ ("google/gemini-3.5-flash-lite" | "google/gemini-3.7-flash"))
                if item["component"] == "Orchestrator" =>
            {
                let (input_rate, output_rate) = if model.ends_with("-lite") {
                    (0.30, 2.50)
                } else {
                    (0.75, 3.75)
                };
                let cached = usage["prompt_tokens_details"]["cached_tokens"]
                    .as_f64()
                    .unwrap_or(0.);
                usage["prompt_tokens"]
                    .as_f64()
                    .zip(usage["completion_tokens"].as_f64())
                    .map(|(input, output)| {
                        ((input - 0.9 * cached) * input_rate + output * output_rate) / 1e6
                    })
            }
            Some("pplx-embed-v2-context-0.6b") => usage["total_tokens"]
                .as_f64()
                .or_else(|| usage["prompt_tokens"].as_f64())
                .map(|t| t * 0.02 / 1e6),
            Some("pplx-decider-latest") if item["request"]["mode"] != "web_grounding" => {
                usage["input_tokens"].as_f64().map(|n| n * 0.02 / 1e6)
            }
            _ => item["cost_usd"].as_f64(),
        };
        if let Some(p) = price {
            item["cost_usd"] = json!(p);
            item["basis"] = json!("List rate");
            estimated += p;
        } else {
            missing += 1;
        }
    }
    json!({"reported_usd":reported,"estimated_usd":estimated,"known_usd":reported+estimated,
        "unpriced_requests":missing,"tokens":tokens,"network_ms":elapsed,"rates_checked":"2026-12-14"})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threat_synthesis_trace_does_not_retain_source_text() {
        let request = json!({"model":"test","input":"private source secret",
            "response_format":{"json_schema":{"name":"threat_analysis"}}});
        let response = json!({"output":[{"type":"message","content":[{"type":"output_text","text":"private source secret"}]}]});
        let entry = event("v1/agent", &request, &response, Some(200), 1);
        assert_eq!(entry["phase"], "Threat synthesis");
        assert!(!entry.to_string().contains("private source secret"));
        assert_eq!(entry["request"]["input_chars"], 21);
    }
    #[test]
    fn threat_query_trace_does_not_retain_source_text() {
        let request = json!({"model":"test","input":"private source secret",
            "response_format":{"json_schema":{"name":"threat_queries"}}});
        let response = json!({"output":[{"type":"message","content":[{"type":"output_text","text":"private source secret"}]}]});
        let entry = event("v1/agent", &request, &response, Some(200), 1);
        assert_eq!(entry["phase"], "Threat query planning");
        assert!(!entry.to_string().contains("private source secret"));
    }
    #[test]
    fn repository_tool_trace_does_not_retain_file_contents_or_search_terms() {
        let request = json!({"model":"test","input":[{"type":"function_call_output",
            "output":"private source secret"}],"response_format":{"json_schema":{"name":"repository_investigation"}}});
        let response = json!({"output":[{"type":"function_call","name":"search_project_code",
            "arguments":"{\"query\":\"private source secret\"}"}]});
        let entry = event("v1/agent", &request, &response, Some(200), 1);
        assert_eq!(entry["phase"], "Repository investigation");
        assert!(!entry.to_string().contains("private source secret"));
    }
}
