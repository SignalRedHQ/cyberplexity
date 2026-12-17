// The bill lists locked versions and keeps unresolved requirements as properties.
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Write,
    path::Path,
};

type Labels = BTreeSet<String>;
#[derive(Default)]
struct Entry {
    manifests: Labels,
    licenses: Labels,
    requirements: Labels,
}

fn ecosystem(path: &str) -> &'static str {
    match path.rsplit('/').next().unwrap_or_default() {
        "Cargo.lock" | "Cargo.toml" => "cargo",
        "package-lock.json" | "package.json" => "npm",
        "go.mod" => "go",
        _ => "pypi",
    }
}

fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, String> {
    row[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Invalid package {key}"))
}

pub fn build(stack: &Value, metadata: Option<&Value>, allowed: &[String]) -> Result<Value, String> {
    let mut cargo = BTreeMap::<(&str, &str), Labels>::new();
    if let Some(data) = metadata {
        for package in data["packages"]
            .as_array()
            .filter(|p| !p.is_empty())
            .ok_or("Expected Cargo metadata packages")?
        {
            let key = (field(package, "name")?, field(package, "version")?);
            let set = cargo.entry(key).or_default();
            if let Some(s) = package["license"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                set.insert(s.into());
            }
        }
    }
    let mut entries = BTreeMap::<(&str, &str, &str), Entry>::new();
    let mut resolved = BTreeSet::new();
    let mut joined = 0;
    let manifests = stack["manifests"].as_array().ok_or("Missing inventory")?;
    // Prefer lock records over declarations in the same manifest directory.
    for locked in [true, false] {
        for m in manifests {
            let path = field(m, "manifest")?;
            let eco = ecosystem(path);
            let dir = Path::new(path).parent();
            for row in m["components"].as_array().into_iter().flatten() {
                if locked != matches!(row["kind"].as_str(), Some("locked" | "require")) {
                    continue;
                }
                let name = field(row, "name")?;
                let value = row["version"].as_str().unwrap_or_default();
                let version = if locked && !matches!(value, "unspecified" | "non-registry") {
                    value
                } else {
                    ""
                };
                if !version.is_empty() {
                    resolved.insert((dir, eco, name));
                }
                if !locked && resolved.contains(&(dir, eco, name)) {
                    continue;
                }
                let entry = entries.entry((eco, name, version)).or_default();
                entry.manifests.insert(path.to_owned());
                if !locked {
                    entry.requirements.insert(value.to_owned());
                }
                if let Some(s) = row["license"].as_str() {
                    entry.licenses.insert(s.into());
                }
                if eco == "cargo" {
                    if let Some(labels) = cargo.get(&(name, version)) {
                        entry.licenses.extend(labels.iter().cloned());
                        joined += 1;
                    }
                }
            }
        }
    }
    if metadata.is_some() && joined == 0 {
        return Err("Cargo metadata does not match any locked package".into());
    }
    let mut components = vec![];
    for ((eco, name, version), entry) in entries {
        let status = match entry.licenses.len() {
            0 => "missing",
            1 if allowed.is_empty() => "declared",
            1 if allowed.iter().any(|s| entry.licenses.contains(s)) => "listed",
            1 => "unlisted",
            _ => "conflicting",
        };
        let mut component = json!({"type":"library","name":name});
        if !version.is_empty() {
            component["version"] = json!(version);
        }
        if !entry.licenses.is_empty() {
            component["licenses"] = json!(entry
                .licenses
                .iter()
                .map(|s| json!({"license":{"name":s}}))
                .collect::<Vec<_>>());
        }
        let mut props = vec![
            json!({"name":"cyberplexity:ecosystem","value":eco}),
            json!({"name":"cyberplexity:license-status","value":status}),
        ];
        for (key, set) in [
            ("manifest", entry.manifests),
            ("requirement", entry.requirements),
        ] {
            for s in set {
                props.push(json!({"name":format!("cyberplexity:{key}"),"value":s}));
            }
        }
        component["properties"] = json!(props);
        components.push(component);
    }
    Ok(json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":components}))
}

pub fn write(path: &Path, bom: &Value) -> Result<(), String> {
    if path.extension().is_none_or(|s| s != "json") {
        return Err("SBOM must end in .json".into());
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("Creating SBOM: {e}"))?;
    file.write_all(bom.to_string().as_bytes())
        .map_err(|e| format!("Writing SBOM: {e}"))
}
