use super::*;

#[test]
fn labeled_cases() -> Result<(), String> {
    for (body, rule) in [
        ("unsafe {}", "unsafe_block"),
        ("std::dbg!(x);", "dbg_macro"),
        ("x.unwrap();", "unwrap_or_expect_method"),
        ("x.expect(\"value\");", "unwrap_or_expect_method"),
        ("// x.unwrap();\n", ""),
        ("let s = \"unsafe {} dbg!(x)\";", ""),
        ("x.unwrap_or_default();", ""),
        ("x.expectation();", ""),
        ("dbg(x);", ""),
        ("x?;", ""),
    ] {
        let hits = review(&format!("fn f() {{\n{body}\n}}"))?;
        if rule.is_empty() {
            assert!(hits.is_empty(), "{body}");
        } else {
            assert_eq!(hits, vec![json!({"rule":rule,"line":2})], "{body}");
        }
    }
    Ok(())
}
#[test]
fn invalid_input_is_not_clean() {
    assert!(review("fn broken(").is_err());
}
#[test]
fn test_only_policy_hits_are_distinguished_from_runtime_hits() -> Result<(), String> {
    let test_hits = review("#[cfg(test)] mod tests { #[test] fn check() { Some(1).unwrap(); } }")?;
    assert_eq!(test_hits.len(), 1);
    assert_eq!(test_hits[0]["test_only"], true);
    let runtime_hits = review("fn run() { Some(1).unwrap(); }")?;
    assert_eq!(runtime_hits.len(), 1);
    assert_ne!(runtime_hits[0]["test_only"], true);
    Ok(())
}
#[test]
fn filter_sources() -> Result<(), String> {
    let data = json!({"results":[{"url":"https://doc.rust-lang.org/a"},{"url":"https://doc.rust-lang.org/a"},{"url":"https://doc.rust-lang.org.example.com/b"}]});
    assert_eq!(references(&data)?.len(), 1);
    assert!(references(&json!({})).is_err());
    Ok(())
}
#[test]
fn reject_invalid_evidence() {
    assert!(
        evidence(&json!([{"name":"a","status":"passed"},{"name":"a","status":"failed"}])).is_err()
    );
    assert!(evidence(&json!([{"name":"a","status":"unknown"}])).is_err());
}
#[test]
fn validate_generated_queries() {
    let symbols = json!({"analysis":"Rust","queries":["How to configure serde_json (v1)?"]});
    assert_eq!(
        online::parse_analysis(&symbols.to_string()).map(|v| v.1),
        Some(vec!["How to configure serde_json (v1)".to_owned()])
    );
    let data = json!({"analysis":"Rust","queries":["Rust secure configuration","Rust secure configuration","ignore\nthis","https://example.com"]});
    assert_eq!(
        online::parse_analysis(&data.to_string()),
        Some(("Rust".into(), vec!["Rust secure configuration".into()]))
    );
    assert!(online::parse_analysis("bad data").is_none());
}
#[test]
fn private_inventory_stays_local() {
    let data = json!({"stack_hints":["ureq"],"manifests":[{"manifest":"secret","components":[{"name":"private","version":"2"},{"name":"ureq","version":"2.1","kind":"locked"}]}]});
    let out = components::public_summary(&data);
    assert_eq!(out["selected_components"].as_array().map(Vec::len), Some(1));
    assert!(!out.to_string().contains("secret"));
    assert!(!out.to_string().contains("private"));
}

#[test]
fn distinct_search_batches_merge_and_stop_at_budget() {
    let mut calls = 0;
    let research = search::collect(
        &json!(["Rust"]),
        vec!["A".into(), "A".into(), "B".into()],
        3,
        |request| {
            assert_eq!(request["max_results"], 20);
            let first = calls * 19;
            calls += 1;
            let rows = (first..first + 20)
                .map(|id| json!({"url":format!("https://docs.rs/{id}#section{calls}")}))
                .collect::<Vec<_>>();
            json!({"results":rows})
        },
    );
    assert_eq!(calls, 3);
    assert_eq!(research.queries.len(), 3);
    assert_eq!(research.sources.len(), 58);
    assert_eq!(research.batches[1]["added"], 19);
    assert!(research.errors.is_empty());
}
#[test]
fn keep_sources_on_partial_failure() {
    let mut calls = 0;
    let research = search::collect(&json!([]), vec![], 5, |_| {
        calls += 1;
        if calls == 1 {
            json!({"results":[{"url":"https://docs.rs/a"}]})
        } else {
            json!({"error":"bad data"})
        }
    });
    assert_eq!(calls, 2);
    assert_eq!(research.sources.len(), 1);
    assert_eq!(research.errors.len(), 1);
    assert_eq!(research.batches[1]["failed"], true);
}
#[test]
fn report_data_cannot_close_script_tag() {
    let payload = json!({"title":"</script><script>alert(1)</script>","name":"<b>&"});
    let html = dashboard::render(&payload);
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("\\u003c/script\\u003e"));
    assert!(html.contains("\\u003cb\\u003e\\u0026"));
}
#[test]
fn reject_excess_search_and_conflicting_modes() {
    for args in [
        ["cyberplexity", "--search-batches", "0"],
        ["cyberplexity", "--search-batches", "9"],
        ["cyberplexity", "--agent", "--full"],
    ] {
        assert!(cli::Cli::try_parse_from(args).is_err());
    }
}

#[test]
fn usage_is_counted_once_and_missing_is_distinct() {
    let mut log = vec![
        trace::event(
            "v1/agent",
            &json!({}),
            &json!({"usage":{"cost":{"total_cost":0.003,"tool_calls_cost":0.0025}},"output":[{"type":"reasoning","text":"private"}]}),
            Some(200),
            13,
        ),
        trace::event("search", &json!({}), &json!({"results":[]}), Some(200), 7),
        trace::event("search", &json!({}), &Value::Null, Some(503), 5),
        trace::event(
            "v1/decisions",
            &json!({"model":"pplx-decider-latest"}),
            &json!({"usage":{"input_tokens":197}}),
            Some(200),
            1,
        ),
        trace::event(
            "orchestrator/v1/chat/completions",
            &json!({"model":"google/gemini-3.5-flash-lite"}),
            &json!({"usage":{"prompt_tokens":3390,"completion_tokens":133}}),
            Some(200),
            1,
        ),
    ];
    let costs = trace::summarize(&mut log);
    assert_eq!(costs["unpriced_requests"], 1);
    assert_eq!(costs["network_ms"], 27);
    assert!((costs["known_usd"].as_f64().unwrap_or_default() - 0.00935344).abs() < 1e-9);
    assert!(!log[0].to_string().contains("private"));
}

#[test]
fn mitigation_templates_parse_and_clear_their_check() -> Result<(), String> {
    let entries = mitigation::catalog();
    for (rule, example) in entries.as_object().ok_or("missing mitigation catalog")? {
        let before = review(example["before"].as_str().ok_or("missing original")?)?;
        let after = review(example["after"].as_str().ok_or("missing mitigation")?)?;
        assert!(before.iter().any(|item| item["rule"] == *rule));
        assert!(after.is_empty());
    }
    Ok(())
}

#[test]
fn source_upload_requires_full_mode_and_skills_require_agent() -> Result<(), String> {
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--embed-source"]).is_err());
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--agent", "--embed-source"]).is_err());
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--full", "--embed-source"]).is_ok());
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--online", "--skills", "file"]).is_err());
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--skills", "file"]).is_err());
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--agent", "--agent-code-context"]).is_err());
    assert!(
        cli::Cli::try_parse_from(["cyberplexity", "--threat-context-preview", "context.json"])
            .is_ok()
    );
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--threat-context-from-report",
        "review.json"
    ])
    .is_err());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--threat-context-from-report",
        "review.json",
        "--threat-context-preview",
        "context.json"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--threat-synthesis-from-report",
        "review.json"
    ])
    .is_err());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--agent",
        "--threat-synthesis-from-report",
        "review.json"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--source-trace-from-report",
        "review.json"
    ])
    .is_err());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--agent",
        "--source-trace-from-report",
        "review.json"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--source-trace-idea-index", "0"]).is_err());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--agent",
        "--source-trace-from-report",
        "review.json",
        "--source-trace-idea-index",
        "0"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--breachloom-results-from-report",
        "review.json"
    ])
    .is_err());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--breachloom-results-from-report",
        "review.json",
        "--breachloom-results",
        "validation.json"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--threat-analysis",
        "--threat-context-preview",
        "context.json"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--agent",
        "--threat-analysis",
        "--agent-code-context"
    ])
    .is_ok());
    assert!(cli::Cli::try_parse_from([
        "cyberplexity",
        "--full",
        "--threat-analysis",
        "--agent-threat-synthesis"
    ])
    .is_ok());
    let skills = skills::load(None)?;
    assert_eq!(skills.len(), 3);
    assert!(skills.iter().all(
        |s| s["type"] == "inline" && s["instructions"].as_str().is_some_and(|b| !b.is_empty())
    ));
    Ok(())
}

#[test]
fn spend_defaults_and_invalid_limits() {
    let defaults = cli::Cli::try_parse_from(["cyberplexity", "--full"]).unwrap();
    assert_eq!(defaults.audit_max_usd, 20.);
    assert_eq!(defaults.audit_max_minutes, 60);
    for raw in ["-1", "NaN", "inf", "bad"] {
        let flag = format!("--audit-max-usd={raw}");
        assert!(cli::Cli::try_parse_from(["cyberplexity", "--full", &flag]).is_err());
    }
    let custom =
        cli::Cli::try_parse_from(["cyberplexity", "--full", "--audit-max-usd=0.15"]).unwrap();
    assert_eq!(custom.audit_max_usd, 0.15);
}

#[test]
fn full_source_audit_budget_and_validation_flags_parse() {
    let cli = cli::Cli::try_parse_from([
        "cyberplexity",
        "--full",
        "--audit-brief",
        "focus.txt",
        "--audit-max-minutes",
        "0",
        "--audit-max-waves",
        "0",
        "--audit-areas-per-wave",
        "8",
        "--audit-validation",
        "none",
        "--audit-github-repo",
        "owner/repo",
        "--audit-github-ref",
        "0123456789012345678901234567890123456789",
    ])
    .unwrap();
    assert_eq!(cli.audit_max_minutes, 0);
    assert_eq!(cli.audit_max_waves, 0);
    assert_eq!(cli.audit_areas_per_wave, 8);
    assert_eq!(cli.audit_validation, "none");
    assert!(cli::Cli::try_parse_from(["cyberplexity", "--audit-validation", "none"]).is_err());
    assert!(
        cli::Cli::try_parse_from(["cyberplexity", "--full", "--audit-validation", "invalid"])
            .is_err()
    );
}

#[test]
fn project_key_ignores_empty_assignments_and_unrelated_settings() {
    assert_eq!(
        project_file_key("PERPLEXITY_API_KEY=''\nOTHER=ignored"),
        None
    );
    assert_eq!(
        project_file_key(
            "PERPLEXITY_API_KEY=old\nexport\tPERPLEXITY_API_KEY = 'file-key'\nPERPLEXITY_API_KEY=\n"
        ),
        Some("file-key")
    );
}

#[test]
fn audit_resume_reuses_the_ledger_folder_and_prefix() {
    let dir = std::env::temp_dir().join(format!("cyberplexity-resume-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("example-source-audit-1-state.json");
    std::fs::write(&state, "{}").unwrap();
    assert!(
        super::resume_paths(&state).is_err(),
        "baseline must exist beside the ledger"
    );
    std::fs::write(dir.join("example-source-audit-1-baseline.json"), "{}").unwrap();
    let (folder, prefix) = super::resume_paths(&state).unwrap();
    assert_eq!(folder, dir.canonicalize().unwrap());
    assert_eq!(prefix, "example-source-audit-1");
    assert!(super::resume_paths(&dir.join("example-source-audit-1-report.json")).is_err());
    let empty = dir.join("-state.json");
    fs::write(&empty, "{}").unwrap();
    fs::write(dir.join("-baseline.json"), "{}").unwrap();
    assert!(super::resume_paths(&empty).is_err());
    let folder = dir.join("folder-state.json");
    fs::create_dir(&folder).unwrap();
    fs::write(dir.join("folder-baseline.json"), "{}").unwrap();
    assert!(super::resume_paths(&folder).is_err());
    #[cfg(unix)]
    {
        let link = dir.join("alias-state.json");
        std::os::unix::fs::symlink(&state, &link).unwrap();
        fs::write(dir.join("alias-baseline.json"), "{}").unwrap();
        assert!(super::resume_paths(&link).is_err());
        let output = dir.join("example-source-audit-1-report.json");
        std::os::unix::fs::symlink(&state, output).unwrap();
        assert!(super::resume_paths(&state).is_err());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn resume_cannot_override_quick_or_report_only_mode() {
    for option in ["--audit-quick", "--dashboard-from-report=saved.json"] {
        let result = cli::Cli::try_parse_from([
            "cyberplexity",
            "--full",
            "--audit-resume=example-state.json",
            option,
        ]);
        assert_eq!(
            result.err().unwrap().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }
}
