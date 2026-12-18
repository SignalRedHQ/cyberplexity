use serde_json::{json, Value};
use std::{fs, path::Path};

pub fn read(path: &Path, root: &Path) -> Result<Option<Value>, String> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let requirements_dir = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("requirements")
        && name.ends_with(".txt");
    if !matches!(
        name,
        "Cargo.toml"
            | "Cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pyproject.toml"
            | "requirements.txt"
            | "go.mod"
    ) && !requirements_dir
    {
        return Ok(None);
    }
    let relative = path
        .strip_prefix(root)
        .map_err(|e| e.to_string())?
        .to_string_lossy();
    if path.metadata().map_err(|e| e.to_string())?.len() > 16_000_000 {
        return Err(format!("{relative} exceeds inventory limit"));
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut library = Vec::new();
    let mut add = |n: &str, v: &str, kind: &str, license: Option<&str>| {
        if n.trim().is_empty() || n.len() > 180 || n.contains("://") || n.contains(' ') {
            return;
        }
        let version = if v.len() <= 64
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-+*^<>=~ ,|!".contains(c))
        {
            v
        } else {
            "non-registry"
        };
        library.push(json!({"name":n,"version":version,"kind":kind,"license":license.map(str::trim).filter(|s|!s.is_empty())}));
    };
    match name {
        "Cargo.toml" | "Cargo.lock" | "pyproject.toml" => {
            let doc: toml::Value =
                toml::from_str(&raw).map_err(|_| format!("Invalid TOML in {relative}"))?;
            if let Some(pkgs) = doc.get("package").and_then(|v| v.as_array()) {
                for pkg in pkgs {
                    if let (Some(n), Some(v)) = (
                        pkg.get("name").and_then(|v| v.as_str()),
                        pkg.get("version").and_then(|v| v.as_str()),
                    ) {
                        add(n, v, "locked", None)
                    }
                }
            }
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(deps) = doc.get(section).and_then(|v| v.as_table()) {
                    for (n, v) in deps {
                        add(
                            n,
                            v.as_str()
                                .or_else(|| v.get("version")?.as_str())
                                .unwrap_or("unspecified"),
                            section,
                            None,
                        )
                    }
                }
            }
            if let Some(deps) = doc
                .get("project")
                .and_then(|v| v.get("dependencies"))
                .and_then(|v| v.as_array())
            {
                for dep in deps.iter().filter_map(|v| v.as_str()) {
                    requirement(dep, &mut add)
                }
            }
        }
        "package.json" | "package-lock.json" => {
            let doc: Value =
                serde_json::from_str(&raw).map_err(|_| format!("Invalid JSON in {relative}"))?;
            for section in [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "packages",
            ] {
                if let Some(deps) = doc[section].as_object() {
                    for (n, v) in deps {
                        if n.is_empty() {
                            continue;
                        }
                        let locked = name == "package-lock.json";
                        if locked && section != "packages" && doc["packages"].is_object() {
                            continue;
                        }
                        add(
                            n.rsplit("node_modules/").next().unwrap_or(n),
                            v.as_str()
                                .or_else(|| v["version"].as_str())
                                .unwrap_or("unspecified"),
                            if locked { "locked" } else { section },
                            v["license"].as_str(),
                        )
                    }
                }
            }
        }
        "requirements.txt" => {
            for line in raw.lines() {
                requirement(line, &mut add)
            }
        }
        "go.mod" => {
            for line in raw.lines() {
                let mut parts = line
                    .trim()
                    .trim_start_matches("require ")
                    .split_whitespace();
                if let (Some(n), Some(v)) = (parts.next(), parts.next()) {
                    if v.starts_with('v') && n != "go" {
                        add(n, v, "require", None)
                    }
                }
            }
        }
        _ if requirements_dir => {
            for line in raw.lines() {
                requirement(line, &mut add)
            }
        }
        _ => {}
    }
    Ok(Some(json!({"manifest":relative,"components":library})))
}

fn requirement(line: &str, add: &mut impl FnMut(&str, &str, &str, Option<&str>)) {
    let line = line.split([';', '#']).next().unwrap_or("").trim();
    if line.starts_with('-') || line.contains("://") || line.contains('@') {
        return;
    }
    let end = line
        .find(|c: char| !c.is_ascii_alphanumeric() && !"-._".contains(c))
        .unwrap_or(line.len());
    if end > 0 {
        add(&line[..end], line[end..].trim(), "requirement", None)
    }
}

// Project paths and arbitrary package names stay local.
pub fn public_summary(stack: &Value) -> Value {
    let mut selected = Vec::new();
    for item in stack["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|m| m["components"].as_array().into_iter().flatten())
    {
        if stack["stack_hints"]
            .as_array()
            .is_some_and(|labels| labels.contains(&item["name"]))
            && item["version"].as_str().is_some_and(|s| {
                s.chars()
                    .all(|c| c.is_ascii_digit() || ".-+*^<>=~ ,|!".contains(c))
            })
            && selected.len() < 40
        {
            let public = json!({"name":item["name"],"version":item["version"],"kind":item["kind"]});
            if !selected.contains(&public) {
                selected.push(public);
            }
        }
    }
    json!({"stack_hints":stack["stack_hints"],"source_files":stack["source_files"],"languages":stack["languages"],"selected_components":selected})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_requirements_beside_dynamic_pyproject() {
        let root = std::env::temp_dir().join(format!(
            "cyberplexity-dynamic-requirements-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("requirements")).unwrap();
        fs::write(
            root.join("pyproject.toml"),
            "[project]\nname = 'example'\ndynamic = ['dependencies']\n",
        )
        .unwrap();
        fs::write(
            root.join("requirements/common.txt"),
            "fastapi>=0.100\nuvicorn==0.30\n-r optional.txt\n",
        )
        .unwrap();
        assert_eq!(
            read(&root.join("pyproject.toml"), &root).unwrap().unwrap()["components"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let items = read(&root.join("requirements/common.txt"), &root)
            .unwrap()
            .unwrap();
        let names = items["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["name"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["fastapi", "uvicorn"]);
        let (inventory, _) = crate::inventory::inventory(&root, &[]).unwrap();
        assert!(inventory["stack_hints"]
            .as_array()
            .unwrap()
            .contains(&json!("fastapi")));
        fs::remove_dir_all(root).unwrap();
    }
}
