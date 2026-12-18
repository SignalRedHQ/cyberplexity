use crate::components;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
const MANIFESTS: &[(&str, &str)] = &[
    ("Cargo.toml", "Rust"),
    ("package.json", "Node.js"),
    ("go.mod", "Go"),
    ("pom.xml", "JVM"),
    ("build.gradle", "JVM"),
    ("build.gradle.kts", "JVM"),
    ("pyproject.toml", "Python"),
    ("requirements.txt", "Python"),
    ("Gemfile", "Ruby"),
    ("composer.json", "PHP"),
    ("Package.swift", "Swift"),
    ("CMakeLists.txt", "CMake"),
    ("pubspec.yaml", "Dart"),
];

pub struct Source {
    pub path: PathBuf,
    pub language: &'static str,
}
pub fn inventory(root: &Path, extra: &[String]) -> Result<(Value, Vec<Source>), String> {
    inventory_with_tables(root, extra, &mut Vec::new())
}

pub fn inventory_with_tables(
    root: &Path,
    extra: &[String],
    tables: &mut Vec<PathBuf>,
) -> Result<(Value, Vec<Source>), String> {
    if !root.is_dir() {
        return Err("Expected a project directory".into());
    }
    let mut labels = BTreeSet::new();
    let mut manifests = Vec::new();
    let mut sources = Vec::new();
    let mut languages = BTreeMap::new();
    for e in walkdir::WalkDir::new(root)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !matches!(
                    e.file_name().to_str(),
                    Some(
                        ".git"
                            | "target"
                            | "node_modules"
                            | "vendor"
                            | "dist"
                            | "build"
                            | ".venv"
                            | ".gradle"
                            | ".next"
                            | ".nuxt"
                            | "coverage"
                            | "venv"
                            | ".build"
                            | ".tox"
                            | "__pycache__"
                            | ".ruff_cache"
                            | ".cache"
                            | ".pytest_cache"
                            | ".mypy_cache"
                            | ".venv-cache"
                            | ".gitlab-cache"
                            | "Pods"
                    )
                )
        })
    {
        let e = e.map_err(|e| e.to_string())?;
        if !e.file_type().is_file() {
            continue;
        }
        if let Some(record) = components::read(e.path(), root)? {
            for component in record["components"].as_array().into_iter().flatten() {
                if let Some(name) = component["name"].as_str() {
                    let lower = name.to_ascii_lowercase();
                    if let Some(tag) = [
                        "fastapi",
                        "starlette",
                        "uvicorn",
                        "grpcio",
                        "pytorch",
                        "torch",
                        "transformers",
                        "django",
                        "flask",
                        "pytest",
                    ]
                    .into_iter()
                    .find(|tag| *tag == lower)
                    {
                        labels.insert(tag);
                    }
                }
            }
            manifests.push(record);
        }
        let name = e.file_name().to_string_lossy();
        if crate::economy::table_file(&name) {
            tables.push(e.path().to_owned());
            continue;
        }
        if let Some(language) = crate::source::detect(e.path(), extra) {
            if language == "HTML" {
                use std::io::Read;
                let mut prefix = vec![];
                fs::File::open(e.path())
                    .and_then(|f| f.take(1024).read_to_end(&mut prefix))
                    .ok();
                if String::from_utf8_lossy(&prefix)
                    .contains("<title>Cyberplexity · Review dashboard</title>")
                    && !String::from_utf8_lossy(&prefix).contains("/*STYLE*/")
                {
                    continue;
                }
            }
            sources.push(Source {
                path: e.path().to_owned(),
                language,
            });
            labels.insert(language);
            *languages.entry(language).or_insert(0usize) += 1;
        }
        if name.ends_with(".csproj") {
            labels.insert(".NET");
        }
        if let Some((_, lang)) = MANIFESTS.iter().find(|(n, _)| *n == name) {
            labels.insert(*lang);
            if e.metadata().map_err(|e| e.to_string())?.len() <= 1_000_000 {
                let manifest = fs::read_to_string(e.path())
                    .map_err(|e| e.to_string())?
                    .to_ascii_lowercase();
                for tag in [
                    "axum",
                    "actix-web",
                    "tokio",
                    "ureq",
                    "syn",
                    "serde_json",
                    "react",
                    "express",
                    "next",
                    "vue",
                    "django",
                    "flask",
                    "fastapi",
                    "rails",
                    "spring-boot",
                    "laravel",
                    "gin",
                    "flutter",
                    "pytest",
                    "junit",
                    "jest",
                    "vitest",
                    "svelte",
                    "angular",
                    "symfony",
                    "koa",
                    "ktor",
                    "spring",
                    "nestjs",
                ] {
                    if manifest
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                        .any(|s| s == tag)
                    {
                        labels.insert(tag);
                    }
                }
            }
        }
    }
    sources.sort_by(|a, b| a.path.cmp(&b.path));
    manifests.sort_by(|a, b| a["manifest"].as_str().cmp(&b["manifest"].as_str()));
    Ok((
        json!({"stack_hints":labels,"rust_files":languages.get("Rust").copied().unwrap_or_default(),"source_files":sources.len(),"languages":languages,"manifests":manifests}),
        sources,
    ))
}
