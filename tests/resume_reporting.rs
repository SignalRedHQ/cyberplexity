#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn rejected_resume_does_not_publish_old_data() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("cyberplexity-rejected-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let state = dir.join("example-state.json");
    let report = dir.join("example-report.json");
    let dashboard = dir.join("new.html");
    let worker = dir.join("python3");
    let env_file = dir.join("test.env");
    fs::write(&env_file, "PERPLEXITY_API_KEY=synthetic-test-value\n")?;
    fs::write(&worker, "#!/bin/sh\nexit 2\n")?;
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o700))?;
    fs::write(&state, "{}")?;
    let saved =
        r#"{"schema_version":8,"security_review":{},"decision":"review_required","api_errors":[]}"#;
    fs::write(dir.join("example-baseline.json"), saved)?;
    fs::write(&dashboard, "previous dashboard")?;

    for previous_report in [false, true] {
        if previous_report {
            fs::write(&report, saved)?;
        }
        let result = Command::new(env!("CARGO_BIN_EXE_cyberplexity"))
            .current_dir(&dir)
            .env_clear()
            .env("PATH", &dir)
            .arg("--perplexity-env-file")
            .arg(&env_file)
            .args(["--full", "--audit-resume"])
            .arg(&state)
            .arg("--dashboard")
            .arg(&dashboard)
            .output()?;
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("Resume failed"));
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read_to_string(&dashboard)?, "previous dashboard");
        assert_eq!(fs::read_to_string(&state)?, "{}");
        assert_eq!(report.exists(), previous_report);
        if previous_report {
            assert_eq!(fs::read_to_string(&report)?, saved);
        }
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}
