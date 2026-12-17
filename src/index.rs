use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MODEL: &str = "pplx-embed-v2-context-0.6b";
const LIMIT: usize = 128;
const MAX_PER_FILE: usize = 4;

struct Window {
    language: &'static str,
    file: String,
    first: usize,
    last: usize,
    features: String,
    input: String,
    priority: i32,
}
#[derive(Default)]
pub struct Index {
    windows: Vec<Window>,
    counts: BTreeMap<&'static str, usize>,
    omitted: usize,
    bytes: usize,
    raw: bool,
}
impl Index {
    pub fn new(raw: bool) -> Self {
        Self {
            raw,
            ..Self::default()
        }
    }

    pub fn add(
        &mut self,
        language: &'static str,
        file: &str,
        source: &str,
        scan: &crate::policy::Scan,
    ) {
        let mut lines = source.lines().enumerate().peekable();
        while let Some(&(n, _)) = lines.peek() {
            let first = n + 1;
            let mut last = first;
            let mut code = String::new();
            for (i, line) in lines.by_ref().take(32) {
                last = i + 1;
                code.push_str(line);
                code.push('\n');
            }
            if code.trim().is_empty() {
                continue;
            }
            let mut counts = BTreeMap::new();
            for feature in scan.features.range(first..=last).flat_map(|(_, f)| f) {
                *counts.entry(feature).or_insert(0usize) += 1;
            }
            let mut features = format!(
                "{language} nonblank lines x{}",
                code.lines().filter(|s| !s.trim().is_empty()).count()
            );
            for (name, n) in counts {
                features.push_str(&format!(" {name} x{n}"));
            }
            let input = if self.raw { code } else { features.clone() };
            let priority = security_priority(file, &input);
            if input.len() > 24000 {
                self.omitted += 1;
                continue;
            }
            let same_file = self.windows.iter().filter(|w| w.file == file).count();
            if same_file >= MAX_PER_FILE
                || self.windows.len() >= LIMIT
                || self.bytes + input.len() > 96000
            {
                self.omitted += 1;
                let current = self.counts.get(language).copied().unwrap_or_default();
                let new_language = current == 0;
                let victim = self
                    .windows
                    .iter()
                    .enumerate()
                    .filter(|(_, w)| self.bytes - w.input.len() + input.len() <= 96000)
                    .filter(|(_, w)| {
                        if same_file >= MAX_PER_FILE {
                            w.file == file
                        } else if new_language {
                            self.counts.get(w.language).copied().unwrap_or(0) > 1
                        } else {
                            self.counts.get(w.language).copied().unwrap_or(0) > 1
                                || w.language == language
                        }
                    })
                    .min_by_key(|(_, w)| w.priority)
                    .map(|(i, w)| (i, w.priority));
                let Some((i, old_priority)) = victim else {
                    continue;
                };
                if !new_language && priority <= old_priority {
                    continue;
                }
                let old = self.windows.remove(i);
                self.bytes -= old.input.len();
                if let Some(count) = self.counts.get_mut(old.language) {
                    *count -= 1;
                }
            }
            self.bytes += input.len();
            *self.counts.entry(language).or_default() += 1;
            self.windows.push(Window {
                language,
                file: file.to_owned(),
                first,
                last,
                features,
                input,
                priority,
            });
        }
    }

    pub fn retrieve(
        &self,
        queries: &[String],
        mut post: impl FnMut(Value) -> Value,
    ) -> Result<Value, String> {
        let mut report = json!({"model":MODEL,"mode":if self.raw {"source"} else {"structure"},
            "languages":self.counts,"omitted":self.omitted,"indexed":0,"matches":[]});
        if self.windows.is_empty() || queries.is_empty() {
            return Ok(report);
        }
        let mut embed = |kind: &str, input: Vec<&str>| {
            let response = post(
                json!({"model":MODEL,"input_type":kind,"input":input,"encoding_format":"base64_int8"}),
            );
            vectors(&response, input.len()).ok_or_else(|| format!("Invalid {kind} embeddings"))
        };
        let docs = embed(
            "document",
            self.windows.iter().map(|w| w.input.as_str()).collect(),
        )?;
        let questions = embed("query", queries.iter().map(String::as_str).collect())?;
        let mut matches = vec![];
        for (query, q) in questions.iter().enumerate() {
            let mut scores: Vec<_> = docs
                .iter()
                .enumerate()
                .map(|(i, v)| (i, v.iter().zip(q).map(|(a, b)| a * b).sum::<f64>()))
                .collect();
            scores.sort_by(|a, b| b.1.total_cmp(&a.1));
            for (i, score) in scores.into_iter().take(3) {
                let w = &self.windows[i];
                matches.push(json!({"id":i+1,"query":query+1,"language":w.language,"file":w.file,"first":w.first,"last":w.last,"features":w.features,"cosine":score.clamp(-1.,1.)}));
            }
        }
        report["indexed"] = json!(docs.len());
        report["matches"] = json!(matches);
        Ok(report)
    }
}

fn security_priority(file: &str, input: &str) -> i32 {
    let path = file.to_ascii_lowercase();
    let mut score = 0;
    for (segment, weight) in [
        ("/routes/", 8),
        ("/auth/", 8),
        ("/proxy/", 8),
        ("/services/", 5),
        ("/middleware/", 6),
        ("/api/", 5),
        ("mcp", 5),
        ("credential", 5),
        ("workspace", 5),
        ("agent", 3),
        ("key", 3),
        ("secret", 4),
    ] {
        if path.contains(segment) {
            score += weight;
        }
    }
    if path.contains("test") || path.contains("fixture") || path.contains("generated") {
        score -= 12;
    }
    let content = input.to_ascii_lowercase();
    score
        + [
            "auth",
            "permission",
            "request",
            "route",
            "secret",
            "fetch",
            "organization",
        ]
        .iter()
        .filter(|word| content.contains(**word))
        .count() as i32
}

fn vectors(data: &Value, n: usize) -> Option<Vec<Vec<f64>>> {
    let rows = data["data"].as_array()?;
    if rows.len() != n {
        return None;
    }
    let mut out = vec![None; n];
    for row in rows {
        let slot = out.get_mut(usize::try_from(row["index"].as_u64()?).ok()?)?;
        let bytes = STANDARD.decode(row["embedding"].as_str()?).ok()?;
        if bytes.len() != 1024 || slot.is_some() {
            return None;
        }
        let mut v: Vec<_> = bytes.into_iter().map(|b| f64::from(b as i8)).collect();
        let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
        if norm == 0. {
            return None;
        }
        for x in &mut v {
            *x /= norm;
        }
        *slot = Some(v);
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: usize, byte: u8) -> Value {
        json!({"index":i,"embedding":STANDARD.encode([byte;1024])})
    }

    #[test]
    fn mixed_index_keeps_late_languages_and_redacts_identifiers() {
        let mut index = Index::new(false);
        index.add(
            "JavaScript",
            "private.js",
            &"private()\n".repeat(32 * LIMIT),
            &Default::default(),
        );
        index.add("SQL", "private.sql", "select private", &Default::default());
        assert_eq!(index.windows.len(), MAX_PER_FILE + 1);
        assert_eq!(index.omitted, LIMIT - MAX_PER_FILE);
        assert_eq!(index.counts["SQL"], 1);
        assert!(!index.windows.iter().any(|w| w.input.contains("private")));
    }

    #[test]
    fn security_files_replace_early_low_priority_windows() {
        let mut index = Index::new(false);
        for i in 0..LIMIT {
            index.add(
                "TypeScript",
                &format!("misc/file{i}.ts"),
                "const x = 1;",
                &Default::default(),
            );
        }
        index.add(
            "TypeScript",
            "backend/src/auth/session.ts",
            "function authenticate(request) { return request.user; }",
            &Default::default(),
        );
        assert_eq!(index.windows.len(), LIMIT);
        assert!(index
            .windows
            .iter()
            .any(|w| w.file == "backend/src/auth/session.ts"));
    }

    #[test]
    fn rejects_invalid_embedding_sets() {
        for rows in [
            json!([]),
            json!([row(0, 1), row(0, 1)]),
            json!([row(1, 1), row(2, 1)]),
            json!([row(0, 0), row(1, 1)]),
            json!([row(0,1),{"index":1,"embedding":"AA=="}]),
        ] {
            assert!(vectors(&json!({"data":rows}), 2).is_none());
        }
    }

    #[test]
    fn retrieval_handles_signed_vectors_and_out_of_order_results() -> Result<(), String> {
        let mut index = Index::new(false);
        for name in ["a.rs", "b.rs"] {
            let code = "fn confidential() { let x = 10; }";
            index.add(
                "Rust",
                name,
                code,
                &crate::policy::scan(code, &Default::default())?,
            );
        }
        let report = index.retrieve(&["Rust functions".into()], |body| {
            assert!(!body.to_string().contains("confidential"));
            assert!(!body.to_string().contains(".rs"));
            if body["input_type"] == "document" {
                json!({"data":[row(1,2),row(0,255)]})
            } else {
                json!({"data":[row(0,1)]})
            }
        })?;
        assert_eq!(report["matches"][0]["file"], "b.rs");
        assert_eq!(report["matches"][1]["cosine"], -1.);
        Ok(())
    }

    #[test]
    fn raw_source_is_opt_in_and_not_recorded() -> Result<(), String> {
        let mut index = Index::new(true);
        index.add(
            "Rust",
            "lib.rs",
            "fn private_data() {}",
            &Default::default(),
        );
        let report = index.retrieve(&["function".into()], |body| {
            let data = json!({"data":[row(0,2)]});
            let trace = crate::trace::event("v1/embeddings", &body, &data, Some(200), 5);
            if body["input_type"] == "document" {
                assert!(body.to_string().contains("private_data"));
            }
            assert!(!trace.to_string().contains("private_data"));
            assert!(trace["request"].get("input").is_none());
            assert!(trace["response"].get("data").is_none());
            data
        })?;
        assert!(!report.to_string().contains("private_data"));
        Ok(())
    }
}
