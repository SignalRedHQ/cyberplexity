use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn economy_coverage_records_candidates_and_missing_tables() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = std::env::temp_dir().join(format!("cyberplexity-economy-{}", std::process::id()));
    fs::create_dir(&dir)?;
    fs::create_dir_all(dir.join("games/Example"))?;
    fs::write(dir.join("games/Example/play.go"), "package example\n")?;
    let run = |args: &[&str], code| {
        let out = Command::new(env!("CARGO_BIN_EXE_cyberplexity"))
            .arg(&dir)
            .args(args)
            .env_remove("PERPLEXITY_API_KEY")
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok::<Value, Box<dyn std::error::Error>>(serde_json::from_slice(&out.stdout)?)
    };
    let first = run(&[], 0)?;
    assert!(first["game_economy"].is_null());
    let requested = run(&["--game", "Example"], 2)?;
    assert_eq!(requested["game_economy"]["coverage"]["missing"], 1);
    assert!(requested["game_economy"]["games"][0]["ev"].is_null());
    let missing = run(&["--game", "Example", "--game", "Other"], 2)?;
    assert_eq!(missing["game_economy"]["coverage"]["listed"], 2);
    fs::write(dir.join("game-economy.yaml"),"games:\n  - name: example\n    cost: 2\n    unit: points\n    outcomes:\n      - {weight: 1, payout: 3}\n      - {weight: 1, payout: 0}\n")?;
    let valid = run(&["--game", "Example"], 0)?;
    assert_eq!(valid["game_economy"]["coverage"]["calculated"], 1);
    assert_eq!(
        valid["game_economy"]["games"][0]["ev"]["expected_net"],
        -0.5
    );
    assert_eq!(valid["requests_attempted"], 0);
    fs::write(
        dir.join("game-economy.json"),
        json!({"games":[{"name":"Example","cost":3}]}).to_string(),
    )?;
    let conflict = run(&["--section", "game-economics"], 2)?;
    assert_eq!(conflict["game_economy"]["coverage"]["calculated"], 0);
    assert_eq!(
        conflict["game_economy"]["games"][0]["tables"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}
