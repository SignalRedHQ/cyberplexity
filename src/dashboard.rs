use serde_json::Value;
use std::{fs, io::Write, path::Path};

pub fn render(data: &Value) -> String {
    let payload = data
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    include_str!("../ui/index.html")
        .replace(
            "/*STYLE*/",
            &format!(
                "{}\n{}",
                include_str!("../ui/style.css"),
                include_str!("../ui/aws_audit.css")
            ),
        )
        .replace("/*APP*/", include_str!("../ui/app.js"))
        .replace(
            "/*MARKDOWN*/",
            include_str!("../ui/vendor/markdown-it.min.js"),
        )
        .replace("/*TRACE*/", include_str!("../ui/trace.js"))
        .replace("/*BUGS*/", include_str!("../ui/bugs.js"))
        .replace("/*QUALITY*/", include_str!("../ui/quality.js"))
        .replace("/*ECONOMY*/", include_str!("../ui/economy.js"))
        .replace("/*CONTEXT*/", include_str!("../ui/context.js"))
        .replace("/*WORKFLOW*/", include_str!("../ui/workflow.js"))
        .replace("/*AWS*/", include_str!("../ui/aws_sections.js"))
        .replacen("REPORT_JSON", &payload, 1)
}

pub fn write(path: &Path, report: &Value) -> Result<(), String> {
    if path.extension().is_none_or(|ext| ext != "html") {
        return Err("Dashboard path must end in .html".into());
    }
    if path.is_symlink() {
        return Err("Dashboard destination cannot be a symbolic link".into());
    }
    // A failed export should leave the previous dashboard available.
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let temp = path.with_extension(format!("html.{}.tmp", std::process::id()));
    let mut file = options
        .open(&temp)
        .map_err(|e| format!("Creating dashboard: {e}"))?;
    let result = (|| {
        file.write_all(render(report).as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| format!("Writing dashboard: {e}"))
}
