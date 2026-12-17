//! Read-only, bounded repository tools for an explicitly enabled Agent investigation.
use crate::inventory::Source;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SHARED_BYTES: usize = 128 * 1024;
const MAX_CALLS: usize = 32;

pub struct Inspector {
    root: PathBuf,
    files: BTreeMap<String, String>,
    calls: usize,
    shared_bytes: usize,
    read_paths: BTreeSet<String>,
    searches: BTreeSet<String>,
}

impl Inspector {
    pub fn new(root: &Path, sources: &[Source], specs: &Value) -> Result<Self, String> {
        let root = root.canonicalize().map_err(|e| e.to_string())?;
        let mut files = BTreeMap::new();
        for source in sources {
            if let Some(relative) = source.path.canonicalize().ok().and_then(|path| {
                path.strip_prefix(&root)
                    .ok()
                    .and_then(Path::to_str)
                    .map(str::to_owned)
            }) {
                files.insert(relative, source.language.to_owned());
            }
        }
        for spec in specs["files"].as_array().into_iter().flatten() {
            if let Some(relative) = spec["file"].as_str() {
                files
                    .entry(relative.to_owned())
                    .or_insert_with(|| "API spec".into());
            }
        }
        for name in ["README.md", "README.rst"] {
            if root.join(name).is_file() {
                files.entry(name.into()).or_insert_with(|| "README".into());
            }
        }
        files.retain(|relative, _| Self::safe_file(&root, relative).is_some());
        Ok(Self {
            root,
            files,
            calls: 0,
            shared_bytes: 0,
            read_paths: BTreeSet::new(),
            searches: BTreeSet::new(),
        })
    }

    fn safe_file(root: &Path, relative: &str) -> Option<PathBuf> {
        let path = root.join(relative).canonicalize().ok()?;
        if !path.starts_with(root)
            || !path.is_file()
            || fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES
        {
            return None;
        }
        Some(path)
    }

    fn read(&self, relative: &str) -> Option<String> {
        self.files.get(relative)?;
        fs::read_to_string(Self::safe_file(&self.root, relative)?).ok()
    }

    fn list_files(&self, args: &Value) -> Value {
        let prefix = args["prefix"].as_str().unwrap_or_default();
        if prefix.len() > 120 || prefix.contains("..") || prefix.chars().any(char::is_control) {
            return json!({"error":"Invalid prefix"});
        }
        let mut candidates = self
            .files
            .iter()
            .filter(|(path, _)| path.starts_with(prefix))
            .collect::<Vec<_>>();
        candidates.sort_by(|(a, _), (b, _)| {
            crate::code_context::file_priority(b)
                .cmp(&crate::code_context::file_priority(a))
                .then_with(|| a.cmp(b))
        });
        let count = candidates.len();
        let rows = candidates
            .into_iter()
            .take(160)
            .map(|(path, kind)| json!({"path":path,"kind":kind}))
            .collect::<Vec<_>>();
        json!({"files":rows,"total_matching":count,"truncated":count>rows.len()})
    }

    fn search_code(&mut self, args: &Value) -> Value {
        let Some(needle) = args["query"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 100 && !s.chars().any(char::is_control))
        else {
            return json!({"error":"Invalid literal query"});
        };
        let case_sensitive = args["case_sensitive"].as_bool().unwrap_or(false);
        let prefix = args["prefix"].as_str().unwrap_or_default();
        if prefix.len() > 160 || prefix.contains("..") || prefix.chars().any(char::is_control) {
            return json!({"error":"Invalid search prefix"});
        }
        let match_needle = if case_sensitive {
            needle.to_owned()
        } else {
            needle.to_ascii_lowercase()
        };
        let mut matches = vec![];
        let mut scanned = 0usize;
        let mut truncated = false;
        let mut candidates = self
            .files
            .keys()
            .filter(|path| path.starts_with(prefix))
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| {
            crate::code_context::file_priority(b)
                .cmp(&crate::code_context::file_priority(a))
                .then_with(|| a.cmp(b))
        });
        for relative in candidates {
            let Some(body) = self.read(relative) else {
                continue;
            };
            scanned += body.len();
            if scanned > 20 * 1024 * 1024 {
                truncated = true;
                break;
            }
            let mut matches_in_file = 0usize;
            for (i, line) in body.lines().enumerate() {
                let haystack = if case_sensitive {
                    line.to_owned()
                } else {
                    line.to_ascii_lowercase()
                };
                if haystack.contains(&match_needle) {
                    if matches_in_file >= 3 {
                        truncated = true;
                        continue;
                    }
                    if matches.len() >= 24 {
                        truncated = true;
                        break;
                    }
                    matches.push(json!({"path":relative,"line":i+1,"snippet":line.chars().take(240).collect::<String>()}));
                    matches_in_file += 1;
                }
            }
            if matches.len() >= 24 {
                truncated = true;
                break;
            }
        }
        self.searches.insert(needle.to_owned());
        json!({"matches":matches,"scanned_bytes":scanned,"truncated":truncated})
    }

    fn read_code(&mut self, args: &Value) -> Value {
        let Some(relative) = args["path"].as_str() else {
            return json!({"error":"Missing path"});
        };
        let Some(body) = self.read(relative) else {
            return json!({"error":"Path is outside the selected source and API-spec inventory"});
        };
        let first = args["start_line"].as_u64().unwrap_or(1) as usize;
        let count = args["line_count"].as_u64().unwrap_or(40) as usize;
        if first == 0 || count == 0 || count > 80 {
            return json!({"error":"Invalid line range"});
        }
        let lines = body.lines().collect::<Vec<_>>();
        if first > lines.len() {
            return json!({"error":"Start line exceeds file length"});
        }
        let mut content = String::new();
        let mut last = first;
        for number in first..first.saturating_add(count).min(lines.len() + 1) {
            let item = format!(
                "{number}: {}\n",
                lines[number - 1].chars().take(350).collect::<String>()
            );
            if content.len() + item.len() > 6000 {
                break;
            }
            content.push_str(&item);
            last = number;
        }
        self.read_paths.insert(relative.to_owned());
        json!({"path":relative,"first_line":first,"last_line":last,"total_lines":lines.len(),"content":content})
    }

    pub fn call(&mut self, name: &str, args: &Value) -> Value {
        if self.calls >= MAX_CALLS {
            return json!({"error":"Repository tool call budget exhausted"});
        }
        self.calls += 1;
        let result = match name {
            "list_project_files" => self.list_files(args),
            "search_project_code" => self.search_code(args),
            "read_project_code" => self.read_code(args),
            _ => json!({"error":"Unknown repository tool"}),
        };
        let bytes = result.to_string().len();
        if self.shared_bytes + bytes > MAX_SHARED_BYTES {
            return json!({"error":"Repository context byte budget exhausted"});
        }
        self.shared_bytes += bytes;
        result
    }

    pub fn summary(&self) -> Value {
        json!({"state":"agent_read_only_investigation","available_files":self.files.len(),
            "tool_calls":self.calls,"shared_bytes":self.shared_bytes,
            "read_paths":self.read_paths,"search_queries":self.searches,
            "max_calls":MAX_CALLS,"max_shared_bytes":MAX_SHARED_BYTES})
    }

    pub fn contains(&self, relative: &str) -> bool {
        self.files.contains_key(relative)
    }

    pub fn fresh(&self) -> Self {
        Self {
            root: self.root.clone(),
            files: self.files.clone(),
            calls: 0,
            shared_bytes: 0,
            read_paths: BTreeSet::new(),
            searches: BTreeSet::new(),
        }
    }

    pub fn checked_reference(&self, relative: &str, line: usize, quote: &str) -> Option<Value> {
        if line == 0
            || quote.trim().len() < 4
            || quote.len() > 160
            || quote.chars().any(char::is_control)
        {
            return None;
        }
        let body = self.read(relative)?;
        let source = body.lines().nth(line - 1)?;
        if !source.contains(quote.trim()) {
            return None;
        }
        Some(json!({"path":relative,"line":line,
            "source_line":source.chars().take(240).collect::<String>()}))
    }

    pub fn assignment_leads(&self, relative: &str, property: &str) -> Vec<Value> {
        if property.len() < 3
            || property.len() > 80
            || !property
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return vec![];
        }
        let Some(body) = self.read(relative) else {
            return vec![];
        };
        let lines = body.lines().collect::<Vec<_>>();
        let patterns = [format!("{property}:"), format!("{property} =")];
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| patterns.iter().any(|p| line.contains(p)))
            .take(2)
            .map(|(index, _)| {
                let first = index.saturating_sub(2);
                let last = (index + 6).min(lines.len());
                let text = (first..last)
                    .map(|i| {
                        format!(
                            "{}: {}\n",
                            i + 1,
                            lines[i].chars().take(350).collect::<String>()
                        )
                    })
                    .collect::<String>();
                json!({"path":relative,"first_line":first+1,"last_line":last,"text":text})
            })
            .collect()
    }

    pub fn nearby_quoted_guard(
        &self,
        relative: &str,
        line: usize,
        description: &str,
    ) -> Option<Value> {
        if line == 0 || description.len() > 600 {
            return None;
        }
        let body = self.read(relative)?;
        let lines = body.lines().collect::<Vec<_>>();
        let first = line.saturating_sub(4);
        let last = (line + 3).min(lines.len());
        for (number, line) in lines.iter().enumerate().take(last).skip(first) {
            let source = line.trim();
            let quote = source.trim_end_matches(';');
            if quote.len() >= 12
                && (quote.starts_with("if ") || quote.starts_with("if("))
                && ["validate", "assert", "authorize", "check"]
                    .iter()
                    .any(|word| quote.to_ascii_lowercase().contains(word))
                && description.contains(quote)
            {
                let mut reference = self.checked_reference(relative, number + 1, quote)?;
                reference["origin"] = json!("local_nearby_guard_match");
                return Some(reference);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspector_reads_only_inventory_files_and_enforces_ranges() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-inspector-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("app.js"),
            "const token = req.headers.authorization;\napp.get('/x', handler);\n",
        )
        .unwrap();
        fs::write(dir.join(".env"), "SECRET_VALUE").unwrap();
        let sources = vec![Source {
            path: dir.join("app.js"),
            language: "JavaScript",
        }];
        let mut inspector = Inspector::new(&dir, &sources, &json!({"files":[]})).unwrap();
        assert!(inspector.call("list_project_files", &json!({}))["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["path"] == "app.js"));
        assert!(inspector.call("read_project_code", &json!({"path":".env"}))["error"].is_string());
        assert!(
            inspector.call("read_project_code", &json!({"path":"../app.js"}))["error"].is_string()
        );
        assert!(inspector.call(
            "read_project_code",
            &json!({"path":"app.js","start_line":1,"line_count":81})
        )["error"]
            .is_string());
        let found = inspector.call("search_project_code", &json!({"query":"REQ.HEADERS"}));
        assert_eq!(found["matches"][0]["line"], 1);
        assert!(inspector
            .checked_reference("app.js", 1, "req.headers.authorization")
            .is_some());
        assert!(inspector
            .checked_reference("app.js", 1, "req.body.password")
            .is_none());
        assert!(inspector
            .checked_reference(".env", 1, "SECRET_VALUE")
            .is_none());
        assert!(!found.to_string().contains("SECRET_VALUE"));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn repository_search_prioritizes_runtime_code_without_hiding_benchmarks() {
        let dir = std::env::temp_dir().join(format!(
            "cyberplexity-inspector-rank-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("platform/backend/src/routes")).unwrap();
        fs::create_dir_all(dir.join("ai-labs/tasks/expected")).unwrap();
        let runtime = dir.join("platform/backend/src/routes/auth.ts");
        let benchmark = dir.join("ai-labs/tasks/expected/check.ts");
        fs::write(&runtime, "token\ntoken\ntoken\ntoken\n").unwrap();
        fs::write(&benchmark, "token\n").unwrap();
        let sources = vec![
            Source {
                path: benchmark,
                language: "TypeScript",
            },
            Source {
                path: runtime,
                language: "TypeScript",
            },
        ];
        let mut inspector = Inspector::new(&dir, &sources, &json!({"files":[]})).unwrap();
        let listed = inspector.call("list_project_files", &json!({"prefix":""}));
        assert_eq!(
            listed["files"][0]["path"],
            "platform/backend/src/routes/auth.ts"
        );
        assert!(listed["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["path"] == "ai-labs/tasks/expected/check.ts"));
        let found = inspector.call(
            "search_project_code",
            &json!({"query":"token","case_sensitive":true}),
        );
        let matches = found["matches"].as_array().unwrap();
        assert_eq!(matches[0]["path"], "platform/backend/src/routes/auth.ts");
        assert_eq!(
            matches
                .iter()
                .filter(|r| r["path"] == "platform/backend/src/routes/auth.ts")
                .count(),
            3
        );
        assert!(matches
            .iter()
            .any(|r| r["path"] == "ai-labs/tasks/expected/check.ts"));
        let scoped = inspector.call(
            "search_project_code",
            &json!({"query":"token","case_sensitive":true,
            "prefix":"ai-labs/"}),
        );
        assert_eq!(scoped["matches"].as_array().unwrap().len(), 1);
        assert_eq!(
            scoped["matches"][0]["path"],
            "ai-labs/tasks/expected/check.ts"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
