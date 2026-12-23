use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn specialist_sections_require_agent_choice_or_explicit_force(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("cyberplexity-sections-{}", std::process::id()));
    fs::create_dir_all(dir.join("example"))?;
    fs::write(dir.join("example/example.go"),
        "package example\nimport \"crypto/sha256\"\nfunc digest(b []byte) [32]byte { return sha256.Sum256(b) }\n")?;
    let run = |args: &[&str]| -> Result<Value, Box<dyn std::error::Error>> {
        let output = Command::new(env!("CARGO_BIN_EXE_cyberplexity"))
            .arg(&dir)
            .args(args)
            .output()?;
        assert!(
            matches!(output.status.code(), Some(0 | 2)),
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let ordinary = run(&[])?;
    assert_eq!(ordinary["section_selection"]["state"], "explicit_only");
    assert!(ordinary["section_selection"]["warning"].is_null());
    fs::write(dir.join("game-economy.yaml"), "invalid: [")?;
    let with_legacy_file = run(&[])?;
    assert!(with_legacy_file.get("game_economy").is_none());
    assert_eq!(ordinary["decision"], with_legacy_file["decision"]);
    assert_eq!(
        ordinary["section_selection"],
        with_legacy_file["section_selection"]
    );
    assert_eq!(
        ordinary["special_sections"].as_array().map(Vec::len),
        Some(0)
    );
    assert!(ordinary["section_selection"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["active"] == false));
    let crypto = run(&["--section", "cryptography"])?;
    assert_eq!(crypto["special_sections"][0]["id"], "cryptography");
    assert!(crypto["special_sections"][0]["evidence"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty()));
    assert!(ordinary.get("game_economy").is_none());
    assert!(ordinary["section_selection"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["id"] != "game-economics"));
    fs::remove_dir_all(dir)?;
    Ok(())
}
