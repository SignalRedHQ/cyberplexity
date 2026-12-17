use serde_json::{json, Value};
use std::{fs, path::Path};

const BUNDLES: [&str; 3] = [
    include_str!("../skills/cyberplexity-plan/SKILL.md"),
    include_str!("../skills/cyberplexity-evidence/SKILL.md"),
    include_str!("../skills/cyberplexity-report/SKILL.md"),
];

pub fn load(path: Option<&Path>) -> Result<Vec<Value>, String> {
    let manifest = path
        .map(|p| -> Result<Value, String> {
            serde_json::from_slice(&fs::read(p).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())
        })
        .transpose()?;
    BUNDLES.iter().map(|bundle| {
        let normalized = bundle.replace("\r\n","\n");
        let (header, instructions) = normalized.split_once("\n---\n").ok_or("Invalid bundled skill")?;
        let field = |prefix| header.lines().find_map(|line|line.strip_prefix(prefix)).ok_or("Missing skill metadata");
        let name = field("name: ")?;
        if let Some(ref map) = manifest {
            let id = map[name]["id"].as_str().filter(|s| s.starts_with("skill_") && s.len()>6)
                .ok_or_else(||format!("Missing uploaded skill for {name}"))?;
            Ok(json!({"type":"custom","id":id}))
        } else {
            Ok(json!({"type":"inline","name":name,"description":field("description: ")?,"instructions":instructions}))
        }
    }).collect()
}
