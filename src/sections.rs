//! Specialist reviews are selected independently of the core audit. New
//! sections register here and use the same Agent selection and result shape.
use crate::{inventory::Source, online::Session};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

pub struct Definition {
    pub id: String,
    pub title: String,
    pub description: String,
    pub kind: String,
    pub signal_terms: Vec<String>,
    /// Sites where this field publishes findings and documentation, offered to audit-wave research.
    pub research_sites: Vec<String>,
    pub skill: String,
}

/// The skill's instructions without its front matter, bounded for use in an audit-wave prompt.
fn guidance(skill: &str) -> String {
    let body = skill
        .strip_prefix("---")
        .and_then(|rest| rest.split_once("\n---"))
        .map_or(skill, |(_, body)| body);
    body.trim().chars().take(7000).collect()
}

pub fn load() -> Result<Vec<Definition>, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
    load_from(&root)
}

fn load_from(root: &Path) -> Result<Vec<Definition>, String> {
    let mut definitions = vec![];
    for entry in fs::read_dir(root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let dir = entry.path();
        if !dir.is_dir() || !dir.join("section.json").is_file() {
            continue;
        }
        let bytes = fs::read(dir.join("section.json")).map_err(|e| e.to_string())?;
        if bytes.len() > 16 * 1024 {
            return Err("Specialist section manifest exceeds 16 KB".into());
        }
        let manifest: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Specialist section manifest: {e}"))?;
        let field = |key: &str| {
            manifest[key]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 120)
                .map(str::to_owned)
                .ok_or_else(|| format!("Invalid specialist section {key}"))
        };
        let id = field("id")?;
        if !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !id.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        {
            return Err(format!("Invalid specialist section id: {id}"));
        }
        let kind = field("kind")?;
        if kind != "agent_source_signals" {
            return Err(format!("Unsupported specialist section kind: {kind}"));
        }
        let terms = manifest["signal_terms"]
            .as_array()
            .filter(|items| items.len() <= 32)
            .ok_or("Invalid specialist signal terms")?
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|term| !term.is_empty() && term.len() <= 60)
                    .map(|term| term.to_ascii_lowercase())
                    .ok_or("Invalid specialist signal term")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let research_sites = match &manifest["research_sites"] {
            Value::Null => vec![],
            Value::Array(items) if items.len() <= 20 => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|site| {
                            site.len() <= 120
                                && site.contains('.')
                                && !site.starts_with(['.', '-'])
                                && site.bytes().all(|b| {
                                    b.is_ascii_lowercase()
                                        || b.is_ascii_digit()
                                        || matches!(b, b'.' | b'-')
                                })
                        })
                        .map(str::to_owned)
                        .ok_or("Invalid specialist research site")
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("Invalid specialist research sites".into()),
        };
        let skill = fs::read_to_string(dir.join("SKILL.md")).map_err(|e| e.to_string())?;
        if skill.len() > 16 * 1024 {
            return Err("Specialist skill exceeds 16 KB".into());
        }
        definitions.push(Definition {
            id,
            title: field("title")?,
            description: field("description")?,
            kind,
            signal_terms: terms,
            research_sites,
            skill,
        });
    }
    definitions.sort_by(|a, b| a.id.cmp(&b.id));
    if definitions.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err("Duplicate specialist section id".into());
    }
    Ok(definitions)
}

const SIGNAL_LIMIT: usize = 24;
/// When the selection Agent gives no decision for a section, activate it anyway if its signals
/// cover at least this many distinct real-source files — a strong footprint the decider missed.
const FALLBACK_SIGNAL_FILES: usize = 3;

pub fn signals(root: &Path, files: &[Source], definitions: &[Definition]) -> Value {
    let mut rows = vec![];
    let mut per_file = BTreeMap::<String, usize>::new();
    let aws_manifests = if definitions
        .iter()
        .any(|definition| definition.id == "aws-configuration-audit")
    {
        aws_manifest_sources(root)
    } else {
        vec![]
    };
    for file in aws_manifests.iter().chain(files.iter()) {
        let Some(relative) = file.path.strip_prefix(root).ok().and_then(Path::to_str) else {
            continue;
        };
        // Keep the SIGNAL_LIMIT budget on real source: test scaffolding, fixtures, scenario
        // generators and data files otherwise crowd out the code a specialist needs to see.
        if relative.contains("/test/")
            || relative.contains("/tests/")
            || relative.contains("/testing/")
            || relative.contains("/fixtures/")
            || relative.contains("/fixture/")
            || relative.contains("/integration_tests/")
            || relative.contains("/mocks/")
            || relative.contains("/examples/")
            || relative.contains("_test.")
            || [".sql", ".html", ".md", ".txt", ".csv"]
                .iter()
                .any(|suffix| relative.ends_with(suffix))
        {
            continue;
        }
        let Ok(metadata) = fs::metadata(&file.path) else {
            continue;
        };
        if metadata.len() > 1024 * 1024 {
            continue;
        }
        let Ok(body) = fs::read_to_string(&file.path) else {
            continue;
        };
        for (number, line) in body.lines().enumerate() {
            if ["//", "#", "*", "--"]
                .iter()
                .any(|prefix| line.trim_start().starts_with(prefix))
            {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            for definition in definitions {
                if rows
                    .iter()
                    .filter(|row: &&Value| row["section"] == definition.id)
                    .count()
                    >= SIGNAL_LIMIT
                {
                    continue;
                }
                let key = format!("{}:{relative}", definition.id);
                if per_file.get(&key).copied().unwrap_or(0) >= 2 {
                    continue;
                }
                if let Some(term) = definition
                    .signal_terms
                    .iter()
                    .find(|term| lower.contains(term.as_str()))
                {
                    let index = rows.len() + 1;
                    rows.push(json!({"id":format!("S-{index}"),"section":definition.id,
                        "path":relative,"line":number+1,"matched_term":term,"language":file.language}));
                    *per_file.entry(key).or_default() += 1;
                }
            }
            if rows.len() >= SIGNAL_LIMIT * definitions.len() {
                break;
            }
        }
        if rows.len() >= SIGNAL_LIMIT * definitions.len() {
            break;
        }
    }
    json!(rows)
}

fn aws_manifest_sources(root: &Path) -> Vec<Source> {
    let mut sources = vec![];
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0
                || !matches!(
                    entry.file_name().to_str(),
                    Some(
                        ".git"
                            | "target"
                            | "node_modules"
                            | "vendor"
                            | "dist"
                            | "build"
                            | ".terraform"
                            | ".venv"
                    )
                )
        })
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() || sources.len() >= 1000 {
            continue;
        }
        let path = entry.path();
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if !matches!(extension, "yaml" | "yml" | "json")
            || entry
                .metadata()
                .map_or(true, |metadata| metadata.len() > 1024 * 1024)
        {
            continue;
        }
        let Ok(body) = fs::read_to_string(path) else {
            continue;
        };
        let lower = body.to_ascii_lowercase();
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if lower.contains("aws::")
            || lower.contains("aws-actions/configure-aws-credentials")
            || name.ends_with(".tf.json")
            || (name.starts_with("serverless.")
                && (lower.contains("provider: aws") || lower.contains("name: aws")))
        {
            sources.push(Source {
                path: path.to_owned(),
                language: "AWS configuration",
            });
        }
    }
    sources
}

#[allow(clippy::too_many_arguments)]
pub fn select(
    api: &mut Session,
    root: &Path,
    files: &[Source],
    stack: &Value,
    brief: Option<&str>,
    forced: &[String],
    skipped: &[String],
    definitions: &[Definition],
) -> Result<Value, String> {
    for id in forced.iter().chain(skipped) {
        if !definitions.iter().any(|definition| definition.id == *id) {
            return Err(format!("Unknown specialist section: {id}"));
        }
    }
    let forced = forced.iter().cloned().collect::<BTreeSet<_>>();
    let skipped = skipped.iter().cloned().collect::<BTreeSet<_>>();
    if let Some(id) = forced.intersection(&skipped).next() {
        return Err(format!(
            "Specialist section is both forced and skipped: {id}"
        ));
    }
    let signals = if api.active() || !forced.is_empty() {
        signals(root, files, definitions)
    } else {
        json!([])
    };
    let automatic = api.automatic_selection_requested();
    let attempted = api.active();
    let choices =
        automatic.then(|| api.select_special_sections(stack, brief, &signals, definitions));
    let failure = choices
        .as_ref()
        .and_then(|result| result.as_ref().err())
        .copied();
    let decisions = choices
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .and_then(|value| value["decisions"].as_array());
    let sections = definitions.iter().map(|definition| {
        let decision = decisions.into_iter().flatten().find(|row|row["id"] == definition.id)
            .filter(|row| row["activate"].is_boolean());
        let valid_signals = signals.as_array().into_iter().flatten()
            .filter(|row|row["section"] == definition.id)
            .filter_map(|row|row["id"].as_str()).collect::<BTreeSet<_>>();
        let signal_files = signals.as_array().into_iter().flatten()
            .filter(|row|row["section"] == definition.id)
            .filter_map(|row|row["path"].as_str()).collect::<BTreeSet<_>>();
        let agent_active = decision.is_some_and(|row|row["activate"] == true
            && row["evidence_ids"].as_array().is_some_and(|ids|!ids.is_empty()
                && ids.iter().all(|id|id.as_str().is_some_and(|id|valid_signals.contains(id)))));
        // The decider gave no decision for this section, but its signals span several real-source
        // files: activate rather than drop a specialist to a silent selection failure.
        let signal_fallback = automatic && decision.is_none()
            && signal_files.len() >= FALLBACK_SIGNAL_FILES;
        let (active, activation) = if skipped.contains(definition.id.as_str()) {(false,"skipped")}
            else if forced.contains(definition.id.as_str()) {(true,"forced")}
            else if agent_active {(true,"agent_selected")}
            else if signal_fallback {(true,"signal_fallback")}
            else if automatic && decision.is_none() {(false,"decision_unavailable")}
            else if decision.is_some_and(|row|row["activate"] == true) {(false,"unsupported_decision")}
            else {(false,"not_selected")};
        // An active pack carries its guidance and sources into the source-audit waves.
        let carried = if active {
            json!(guidance(&definition.skill))
        } else {
            Value::Null
        };
        json!({"id":definition.id,"title":definition.title,"description":definition.description,
            "kind":definition.kind,"guidance":carried,
            "research_sites":if active {json!(definition.research_sites)} else {json!([])},
            "active":active,"activation":activation,"signal_count":valid_signals.len(),
            "sample_limit_reached":valid_signals.len() >= SIGNAL_LIMIT,
            "reason":if activation == "forced" {"Forced by CLI input"} else if activation == "skipped" {"Skipped by CLI option"}
                else if activation == "signal_fallback" {"Selection decision was unavailable; activated from a strong source-signal footprint"}
                else if activation == "decision_unavailable" {failure.unwrap_or("No valid decision for this section.")}
                else if !automatic {"Automatic selection was off."}
                else if decision.is_some_and(|row|row["activate"] == true) && !agent_active {
                    "Agent selection lacked matching source signal IDs"
                } else {decision.and_then(|row|row["reason"].as_str()).unwrap_or("No supporting decision returned")},
            "evidence_ids":decision.map(|row|row["evidence_ids"].clone()).unwrap_or_else(||json!([]))})
    }).collect::<Vec<_>>();
    let missing = sections
        .iter()
        .filter(|row| {
            matches!(
                row["activation"].as_str(),
                Some("decision_unavailable" | "unsupported_decision")
            )
        })
        .count();
    let state = if !automatic {
        "explicit_only"
    } else if failure.is_some() {
        "agent_unavailable"
    } else if missing > 0 {
        "agent_incomplete"
    } else {
        "agent_decided"
    };
    let warning = (missing > 0).then(|| {
        format!(
            "Specialist sections missing a usable decision: {missing}. {}",
            failure.unwrap_or("See the section rows for details.")
        )
    });
    if let Some(message) = &warning {
        eprintln!("[sections] {message}");
        api.errors.push(message.clone());
    }
    Ok(json!({"schema_version":"special-sections-v1",
        "state":state,"selection_attempted":attempted,"warning":warning,
        "signal_limit":SIGNAL_LIMIT,"signals_collected":attempted || !forced.is_empty(),
        "signals":signals,"sections":sections}))
}

pub fn active(selection: &Value, id: &str) -> bool {
    selection["sections"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|row| row["id"] == id && row["active"] == true)
}

fn ground_review(raw: Value, evidence: &[Value]) -> Value {
    let ids = evidence
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect::<BTreeSet<_>>();
    let checks = raw["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .take(12)
        .filter(|check| {
            check["question"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 400)
                && check["validation_step"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 400)
                && check["evidence_ids"].as_array().is_some_and(|refs| {
                    !refs.is_empty()
                        && refs
                            .iter()
                            .all(|id| id.as_str().is_some_and(|id| ids.contains(id)))
                })
        })
        .cloned()
        .collect::<Vec<_>>();
    json!({"summary":raw["summary"].as_str().unwrap_or("").chars().take(800).collect::<String>(),
        "checks":checks,"gaps":raw["gaps"].as_array().into_iter().flatten()
            .filter_map(Value::as_str).take(12).map(|s|s.chars().take(300).collect::<String>())
            .collect::<Vec<_>>()})
}

pub fn source_review(api: &mut Session, selection: &Value, definition: &Definition) -> Value {
    let evidence = selection["signals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["section"] == definition.id)
        .cloned()
        .collect::<Vec<_>>();
    let agent_review = if api.active() && !evidence.is_empty() {
        api.review_special_section(&definition.id, &definition.skill, &json!(evidence))
            .map(|raw| ground_review(raw, &evidence))
    } else {
        None
    };
    json!({"id":definition.id,"title":definition.title,
        "state":if evidence.is_empty() {"no_source_signals"} else if agent_review.is_some() {"agent_reviewed_source_signals"} else {"source_signals_only"},
        "summary":agent_review.as_ref().and_then(|row|row["summary"].as_str())
            .unwrap_or("Source signals require specialist implementation review."),
        "evidence":evidence,"checks":agent_review.as_ref().map(|row|row["checks"].clone()).unwrap_or_else(||json!([])),
        "gaps":agent_review.as_ref().map(|row|row["gaps"].clone()).unwrap_or_else(||json!(["No specialist Agent interpretation was available."]))})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_selector_is_not_a_negative_decision() {
        let definitions = load().unwrap();
        let mut api = Session::new("full", 1, 0.);
        let result = select(
            &mut api,
            Path::new("."),
            &[],
            &json!({}),
            None,
            &[],
            &[definitions[0].id.clone()],
            &definitions,
        )
        .unwrap();
        assert_eq!(api.calls, 0);
        assert_eq!(result["state"], "agent_unavailable");
        assert_eq!(result["selection_attempted"], false);
        assert_eq!(result["signals_collected"], false);
        assert_eq!(result["sections"][0]["activation"], "skipped");
        assert_eq!(result["sections"][1]["activation"], "decision_unavailable");
        assert!(!active(&result, &definitions[1].id));
        assert!(api
            .errors
            .iter()
            .any(|message| result["warning"] == *message));
    }
    #[test]
    fn synthetic_pack_activates_from_signals_when_the_decider_is_silent() {
        let temp = std::env::temp_dir().join(format!(
            "cyberplexity-sample-fallback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sample = "demo/fixtures/sample.rs";
        let mut files = Vec::new();
        for name in (0..FALLBACK_SIGNAL_FILES)
            .map(|index| format!("demo/src/unit_{index}.rs"))
            .chain(std::iter::once(sample.to_owned()))
        {
            let path = temp.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "fn example_marker() {}\n").unwrap();
            files.push(Source {
                path,
                language: "Rust",
            });
        }
        let pack = |id: &str, term: &str| Definition {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            kind: "agent_source_signals".into(),
            signal_terms: vec![term.into()],
            research_sites: vec![],
            skill: String::new(),
        };
        let definitions = [pack("sample", "example_marker"), pack("other", "unrelated")];
        // A zero budget and an explicit selection exercise local collection without API calls.
        let mut api = Session::new("full", 1, 0.);
        let result = select(
            &mut api,
            &temp,
            &files,
            &json!({}),
            None,
            &["other".to_string()],
            &[],
            &definitions,
        )
        .unwrap();
        assert_eq!(api.calls, 0);
        // Pollution fix: the fixture file is never a signal.
        assert!(result["signals"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["path"] != sample));
        let selected = result["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "sample")
            .unwrap();
        assert_eq!(selected["activation"], "signal_fallback");
        assert_eq!(selected["active"], true);
        assert_eq!(selected["signal_count"], FALLBACK_SIGNAL_FILES);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn specialist_packs_load_from_manifests() {
        let definitions = load().unwrap();
        assert!(definitions
            .iter()
            .all(|definition| definition.kind == "agent_source_signals"));
        assert!(definitions
            .iter()
            .any(|definition| definition.id == "cryptography"));
        assert!(definitions
            .iter()
            .any(|definition| definition.id == "aws-configuration-audit"));
        let web3 = definitions
            .iter()
            .find(|definition| definition.id == "web3-security")
            .unwrap();
        assert!(web3
            .research_sites
            .iter()
            .any(|site| site == "docs.soliditylang.org"));
        let carried = guidance(&web3.skill);
        assert!(carried.starts_with("# Web3"));
        assert!(!carried.contains("description:"));
        let ai = definitions
            .iter()
            .find(|definition| definition.id == "ai-ml-security")
            .unwrap();
        assert!(ai
            .research_sites
            .iter()
            .any(|site| site == "genai.owasp.org"));
        assert!(ai
            .signal_terms
            .iter()
            .any(|term| term == "trust_remote_code"));
        assert!(guidance(&ai.skill).starts_with("# AI, LLM and agent security"));
    }

    #[test]
    fn ai_ml_pack_activates_from_model_loading_signals_without_api() {
        let temp = std::env::temp_dir().join(format!(
            "cyberplexity-aiml-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let snippets = [
            "trust_remote_code=True",
            "model = AutoModel.from_pretrained(name)",
            "weights = torch.load(path)",
            "store = vectorstore.as_retriever()",
        ];
        let mut files = Vec::new();
        for index in 0..FALLBACK_SIGNAL_FILES {
            let path = temp.join(format!("svc/src/loader_{index}.py"));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                &path,
                format!(
                    "def load_{index}():\n    {}\n",
                    snippets[index % snippets.len()]
                ),
            )
            .unwrap();
            files.push(Source {
                path,
                language: "Python",
            });
        }
        let definitions = load().unwrap();
        // Zero budget means no decider call; forcing an unrelated pack triggers local signal collection,
        // so ai-ml-security must still activate from its own source-signal footprint alone.
        let mut api = Session::new("full", 1, 0.);
        let forced = ["cryptography".to_string()];
        let result = select(
            &mut api,
            &temp,
            &files,
            &json!({}),
            None,
            &forced,
            &[],
            &definitions,
        )
        .unwrap();
        assert_eq!(api.calls, 0);
        let selected = result["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "ai-ml-security")
            .unwrap();
        assert_eq!(selected["activation"], "signal_fallback");
        assert_eq!(selected["active"], true);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn aws_pack_discovers_cloudformation_without_general_yaml_inventory() {
        let temp = std::env::temp_dir().join(format!(
            "cyberplexity-aws-section-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        fs::write(
            temp.join("stack.yaml"),
            "Resources:\n  Data:\n    Type: AWS::S3::Bucket\n",
        )
        .unwrap();
        let definitions = load().unwrap();
        let found = signals(&temp, &[], &definitions);
        assert!(found
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["section"] == "aws-configuration-audit"
                && row["path"] == "stack.yaml"
                && row["matched_term"] == "aws::"));
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn arbitrary_source_signal_pack_loads_without_core_changes() {
        let temp = std::env::temp_dir().join(format!(
            "cyberplexity-pack-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pack = temp.join("example-review");
        fs::create_dir(&temp).unwrap();
        fs::create_dir(&pack).unwrap();
        fs::write(pack.join("section.json"),
            r#"{"id":"example-review","title":"Example review","description":"Example boundary","kind":"agent_source_signals","signal_terms":["example_api("],"research_sites":["advisories.example.com"]}"#).unwrap();
        fs::write(
            pack.join("SKILL.md"),
            "Review the observed example boundary.",
        )
        .unwrap();
        let definitions = load_from(&temp).unwrap();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].id, "example-review");
        assert_eq!(definitions[0].signal_terms, ["example_api("]);
        assert_eq!(definitions[0].research_sites, ["advisories.example.com"]);
        // A site is a bare host name: a URL or a path is refused.
        fs::write(pack.join("section.json"),
            r#"{"id":"example-review","title":"Example review","description":"Example boundary","kind":"agent_source_signals","signal_terms":["example_api("],"research_sites":["https://advisories.example.com/x"]}"#).unwrap();
        assert!(load_from(&temp).is_err());
        fs::remove_dir_all(temp).unwrap();
    }
}
