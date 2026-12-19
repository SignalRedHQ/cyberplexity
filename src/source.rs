// Only fixed, public language names leave the machine, even for custom extensions.
use crate::policy::{self, Checks, Scan};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};
use tree_sitter::{Language, Parser};

pub fn detect(path: &Path, extra: &[String]) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    if name == ".env" || name.starts_with(".env.") {
        return None;
    }
    match name {
        "Rakefile" | "Gemfile" => return Some("Ruby"),
        "Dockerfile" | "Containerfile" => return Some("Dockerfile"),
        "Makefile" | "GNUmakefile" => return Some("Make"),
        "CMakeLists.txt" => return Some("CMake"),
        _ => {}
    }
    let ext = path.extension()?.to_str()?;
    if ext == "C" || ext == "H" {
        return Some("C++");
    }
    Some(match ext.to_ascii_lowercase().as_str() {
        "rs" => "Rust",
        "py" | "pyi" | "pyw" => "Python",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "ts" | "mts" | "cts" => "TypeScript",
        "tsx" => "TSX",
        "go" => "Go",
        "java" => "Java",
        "c" => "C",
        "cc" | "cpp" | "cxx" | "hpp" | "hxx" | "hh" | "h" => "C++",
        "cs" => "C#",
        "rb" | "rake" => "Ruby",
        "php" | "phtml" => "PHP",
        "sh" | "bash" => "Shell",
        "css" => "CSS",
        "html" | "htm" => "HTML",
        "kt" | "kts" => "Kotlin",
        "swift" => "Swift",
        "dart" => "Dart",
        "lua" => "Lua",
        "sql" => "SQL",
        "r" => "R",
        "ex" | "exs" => "Elixir",
        "erl" | "hrl" => "Erlang",
        "scala" | "sc" => "Scala",
        "vue" => "Vue",
        "svelte" => "Svelte",
        "scss" | "sass" => "Sass",
        "clj" | "cljs" | "cljc" => "Clojure",
        "pl" | "pm" => "Perl",
        "hs" => "Haskell",
        "fs" | "fsx" => "F#",
        "groovy" | "gradle" => "Groovy",
        "ps1" | "psm1" => "PowerShell",
        "zsh" => "Zsh",
        "zig" => "Zig",
        "jl" => "Julia",
        "m" => "Objective-C / MATLAB",
        "mm" => "Objective-C++",
        "ml" | "mli" => "OCaml",
        "tf" | "hcl" => "HCL",
        "sol" => "Solidity",
        "vy" => "Vyper",
        "move" => "Move",
        "cairo" => "Cairo",
        "cmake" => "CMake",
        ext if extra
            .iter()
            .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(ext)) =>
        {
            "Other"
        }
        _ => return None,
    })
}

fn grammar(language: &str) -> Option<Language> {
    Some(
        match language {
            "Python" => tree_sitter_python::LANGUAGE,
            "JavaScript" => tree_sitter_javascript::LANGUAGE,
            "TypeScript" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            "TSX" => tree_sitter_typescript::LANGUAGE_TSX,
            "Go" => tree_sitter_go::LANGUAGE,
            "C" => tree_sitter_c::LANGUAGE,
            "C++" => tree_sitter_cpp::LANGUAGE,
            "C#" => tree_sitter_c_sharp::LANGUAGE,
            "Java" => tree_sitter_java::LANGUAGE,
            "Ruby" => tree_sitter_ruby::LANGUAGE,
            "PHP" => tree_sitter_php::LANGUAGE_PHP,
            "Shell" => tree_sitter_bash::LANGUAGE,
            "CSS" => tree_sitter_css::LANGUAGE,
            "HTML" => tree_sitter_html::LANGUAGE,
            "Swift" => tree_sitter_swift::LANGUAGE,
            "Kotlin" => tree_sitter_kotlin_ng::LANGUAGE,
            _ => return None,
        }
        .into(),
    )
}

pub fn engine(language: &str) -> &'static str {
    if language == "Rust" {
        "syn"
    } else if grammar(language).is_some() {
        "tree-sitter"
    } else {
        "text"
    }
}

pub fn functions(language: &str) -> bool {
    !matches!(language, "CSS" | "HTML") && engine(language) != "text"
}

pub fn applied(language: &str, checks: &Checks) -> Vec<&'static str> {
    let mut rules = vec!["trailing_whitespace"];
    if checks.long_lines {
        rules.push("long_line")
    }
    if engine(language) != "text" {
        rules.push("syntax")
    }
    if checks.long_functions && functions(language) {
        rules.push("long_function")
    }
    if language == "Rust" {
        rules.extend(["unsafe_block", "dbg_macro", "unwrap_or_expect_method"]);
        if checks.ignored_tests {
            rules.push("ignored_test")
        }
        if checks.empty_tests {
            rules.push("empty_test")
        }
    }
    rules
}

#[derive(Default)]
pub struct Review(BTreeMap<&'static str, Parser>);

impl Review {
    pub fn scan(
        &mut self,
        language: &'static str,
        source: &str,
        checks: &Checks,
    ) -> Result<Scan, String> {
        if source.contains('\0') {
            return Err("Binary data in source file".into());
        }
        let mut scan = if language == "Rust" {
            policy::scan(source, checks)?
        } else if let Some(grammar) = grammar(language) {
            let parser = self.0.entry(language).or_default();
            if parser.language().is_none() {
                parser.set_language(&grammar).map_err(|e| e.to_string())?;
            }
            let tree = parser.parse(source, None).ok_or("Parser interrupted")?;
            inspect(&tree, checks)?
        } else {
            Scan::default()
        };
        for (i, line) in source.lines().enumerate() {
            if line.ends_with([' ', '\t']) {
                scan.observations
                    .push(json!({"rule":"trailing_whitespace","line":i+1}));
            }
            if checks.long_lines && line.len() > 120 && line.chars().count() > 120 {
                scan.observations
                    .push(json!({"rule":"long_line","line":i+1,"length":line.chars().count()}));
            }
        }
        Ok(scan)
    }
}

fn inspect(tree: &tree_sitter::Tree, checks: &Checks) -> Result<Scan, String> {
    let mut scan = Scan::default();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        if node.is_error() || node.is_missing() {
            return Err(format!(
                "Syntax error at line {}",
                node.start_position().row + 1
            ));
        }
        if node.is_named() {
            let feature = match node.kind() {
                "function_definition"
                | "function_declaration"
                | "arrow_function"
                | "function_expression"
                | "generator_function_declaration"
                | "method_declaration"
                | "method_definition"
                | "method"
                | "singleton_method"
                | "constructor_declaration"
                | "local_function_statement" => Some("function"),
                "class_declaration" | "class_definition" | "class" | "struct_specifier"
                | "class_specifier" => Some("type"),
                "for_statement" | "while_statement" | "for_in_statement" | "for" | "while"
                | "foreach_statement" => Some("loop"),
                "if_statement" | "if_expression" | "switch_statement" | "if" | "case"
                | "when_expression" => Some("branch"),
                "call_expression"
                | "call"
                | "method_invocation"
                | "function_call_expression"
                | "invocation_expression"
                | "command" => Some("call"),
                "import_statement"
                | "import_declaration"
                | "import_from_statement"
                | "preproc_include" => Some("import"),
                "comment" | "line_comment" | "block_comment" => Some("comment"),
                "rule_set" | "element" => Some("element"),
                _ => None,
            };
            if let Some(feature) = feature {
                let line = node.start_position().row + 1;
                scan.features.entry(line).or_default().push(feature);
                if feature == "function" && checks.long_functions {
                    scan.function_length(line, node.end_position().row + 1);
                }
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return if tree.root_node().has_error() {
                    Err("Incomplete syntax tree".into())
                } else {
                    Ok(scan)
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parser_matrix() -> Result<(), String> {
        let mut reviewer = Review::default();
        for (file, language, source) in [
            ("module.py", "Python", "def inc(x):\n    return x+1"),
            (
                "module.jsx",
                "JavaScript",
                "function App() { return <p />; }",
            ),
            (
                "module.ts",
                "TypeScript",
                "const inc = (x: number) => x + 1;",
            ),
            ("module.tsx", "TSX", "function App() { return <p />; }"),
            ("module.go", "Go", "package main\nfunc main() {}\n"),
            ("Module.java", "Java", "class Module { void run() {} }"),
            ("module.c", "C", "int main(void) { return 0; }"),
            ("module.cpp", "C++", "int main() { return 0; }"),
            ("Module.cs", "C#", "class Module { void Run() {} }"),
            ("module.rb", "Ruby", "def run\n  puts 2\nend"),
            ("module.php", "PHP", "<?php function run() { return 1; }"),
            ("module.sh", "Shell", "run() { echo 1; }\n"),
            ("module.css", "CSS", "body { color: blue; }"),
            ("module.html", "HTML", "<div>hello</div>"),
            ("Module.kt", "Kotlin", "fun run() { println(1) }\n"),
            ("Module.swift", "Swift", "func run() { print(1) }\n"),
            ("lib.rs", "Rust", "fn run() {}"),
        ] {
            assert_eq!(detect(Path::new(file), &[]), Some(language));
            let scan = reviewer
                .scan(language, source, &Checks::default())
                .map_err(|e| format!("{file} {e}"))?;
            let kind = if functions(language) {
                "function"
            } else {
                "element"
            };
            assert!(
                scan.features.values().flatten().any(|v| *v == kind),
                "{file}"
            );
        }
        Ok(())
    }

    #[test]
    fn structural_checks_and_text_checks_are_distinct() -> Result<(), String> {
        let code = format!("def f():\n{}", "    pass\n".repeat(100));
        let mut review = Review::default();
        let checks = Checks {
            long_functions: true,
            long_lines: true,
            ..Checks::default()
        };
        let parsed = review.scan("Python", &code, &checks)?;
        assert_eq!(
            parsed.observations,
            vec![json!({"line":1,"end_line":101,"rule":"long_function"})]
        );
        let skipped = review.scan("Python", &code, &Checks::default())?;
        assert!(skipped.observations.is_empty());
        let text = review.scan("Other", &code, &checks)?;
        assert!(text.observations.is_empty());
        assert!(review.scan("Other", "a\0b", &checks).is_err());
        assert!(review
            .scan("TypeScript", "function broken(", &checks)
            .is_err());
        assert_eq!(
            detect(Path::new(".env.private"), &["private".to_string()]),
            None
        );
        Ok(())
    }
}
