use serde_json::Value;
use std::{fs, process::Command};
#[test]
fn cross_stack_evidence() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("cyberplexity-test-{}", std::process::id()));
    fs::create_dir(&dir)?;
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"express":"4"}}"#,
    )?;
    let file = dir.join("results.json");
    for (input, code) in [
        ("[]", 2),
        (r#"[{"name":"a","status":"passed"}]"#, 0),
        (r#"[{"name":"a","status":"failed"}]"#, 1),
        (r#"[{"name":"a","status":"skipped"}]"#, 2),
    ] {
        fs::write(&file, input)?;
        let out = Command::new(env!("CARGO_BIN_EXE_cyberplexity"))
            .arg(&dir)
            .arg("--results")
            .arg(&file)
            .output()?;
        assert_eq!(out.status.code(), Some(code));
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            report["inventory"]["stack_hints"],
            serde_json::json!(["Node.js", "express"])
        );
        assert_eq!(
            report["inventory"]["manifests"][0]["components"][0]["version"],
            "4"
        );
        assert_eq!(report["requests_attempted"], 0);
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn multilingual_without_manifests() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("cyberplexity-sources-{}", std::process::id()));
    fs::create_dir(&dir)?;
    fs::write(dir.join("one.py"), "def inc(x):\n    return x + 1\n")?;
    fs::write(dir.join("two.ts"), "export const value: number = 42;\n")?;
    fs::write(dir.join("three.sql"), "SELECT 1;  \n")?;
    fs::write(dir.join("four.custom"), "a".repeat(121))?;
    fs::create_dir(dir.join("node_modules"))?;
    fs::write(dir.join("node_modules/invalid.js"), "invalid(")?;
    let run = |code| -> Result<Value, Box<dyn std::error::Error>> {
        let out = Command::new(env!("CARGO_BIN_EXE_cyberplexity"))
            .arg(&dir)
            .args(["--include-extension", ".custom", "--dashboard"])
            .arg(dir.join("report.html"))
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    let report = run(0)?;
    assert_eq!(report["inventory"]["source_files"], 4);
    assert_eq!(report["summary"]["source_files_checked"], 4);
    assert_eq!(report["summary"]["files_parsed"], 2);
    assert_eq!(report["summary"]["text_only_files"], 2);
    assert_eq!(report["summary"]["observations"], 2);
    assert_eq!(
        report["summary"]["languages"]["SQL"]["observations"]["trailing_whitespace"],
        1
    );
    assert_eq!(
        report["summary"]["languages"]["Other"]["observations"]["long_line"],
        1
    );
    assert!(report["summary"]["ignored_tests_found"].is_null());
    assert_eq!(report["evidence_completion"], 1.0);
    fs::write(dir.join("one.py"), "def broken(\n")?;
    let partial = run(2)?;
    assert_eq!(partial["unreadable"][0]["language"], "Python");
    assert_eq!(partial["evidence_completion"], 0.75);
    fs::write(dir.join("test.rs"), "fn example() { dbg!(1); }")?;
    let mixed = run(1)?;
    assert_eq!(mixed["summary"]["source_files_checked"], 4);
    assert_eq!(mixed["summary"]["rust_files_checked"], 1);
    assert_eq!(mixed["matches"][0]["language"], "Rust");
    fs::remove_dir_all(dir)?;
    Ok(())
}
