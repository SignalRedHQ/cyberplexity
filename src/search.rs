use serde_json::{json, Value};
use std::collections::HashSet;
const COMMON: &[&str] = &["docs.github.com", "github.com"];
const SECURITY: &[&str] = &[
    "nvd.nist.gov",
    "cve.org",
    "cwe.mitre.org",
    "owasp.org",
    "www.cisa.gov",
    "osv.dev",
];
const FIELD_REPORTS: &[&str] = &["hackerone.com", "bugcrowd.com", "book.hacktricks.wiki"];
const DOCUMENTATION: &[(&str, &[&str])] = &[
    (
        "Rust",
        &["doc.rust-lang.org", "rust-lang.github.io", "docs.rs"],
    ),
    ("Python", &["docs.python.org", "packaging.python.org"]),
    ("pytest", &["docs.pytest.org"]),
    ("vitest", &["vitest.dev"]),
    ("jest", &["jestjs.io"]),
    (
        "TypeScript",
        &["www.typescriptlang.org", "developer.mozilla.org"],
    ),
    ("TSX", &["www.typescriptlang.org", "react.dev"]),
    ("JavaScript", &["developer.mozilla.org", "nodejs.org"]),
    ("Node.js", &["nodejs.org", "docs.npmjs.com"]),
    ("HTML", &["developer.mozilla.org"]),
    ("CSS", &["developer.mozilla.org"]),
    ("Go", &["go.dev", "pkg.go.dev"]),
    ("Java", &["docs.oracle.com", "dev.java"]),
    ("Kotlin", &["kotlinlang.org"]),
    ("Swift", &["docs.swift.org", "developer.apple.com"]),
    ("PHP", &["www.php.net"]),
    ("Ruby", &["ruby-doc.org", "docs.ruby-lang.org"]),
    ("C++", &["en.cppreference.com"]),
    ("C", &["en.cppreference.com"]),
    ("C#", &["learn.microsoft.com"]),
    (".NET", &["learn.microsoft.com"]),
    ("Shell", &["www.gnu.org"]),
    (
        "SQL",
        &["www.postgresql.org", "www.sqlite.org", "dev.mysql.com"],
    ),
    ("react", &["react.dev"]),
    ("next", &["nextjs.org"]),
    ("express", &["expressjs.com"]),
    ("vue", &["vuejs.org"]),
    ("django", &["docs.djangoproject.com"]),
    ("flask", &["flask.palletsprojects.com"]),
    ("fastapi", &["fastapi.tiangolo.com"]),
    ("spring", &["docs.spring.io"]),
    ("rails", &["guides.rubyonrails.org"]),
    ("Dart", &["dart.dev"]),
    ("flutter", &["docs.flutter.dev"]),
    ("Lua", &["www.lua.org"]),
    ("Elixir", &["hexdocs.pm"]),
    ("Scala", &["docs.scala-lang.org"]),
    ("Dockerfile", &["docs.docker.com"]),
    (
        "Solidity",
        &[
            "docs.soliditylang.org",
            "solodit.cyfrin.io",
            "rareskills.io",
            "updraft.cyfrin.io",
        ],
    ),
    ("Vyper", &["docs.vyperlang.org", "solodit.cyfrin.io"]),
    ("Solana", &["solana.com", "solodit.cyfrin.io"]),
    ("Anchor", &["solana.com", "www.anchor-lang.com"]),
];

fn named_source_domains(query: &str) -> Vec<&'static str> {
    let lower = query.to_ascii_lowercase();
    let mut chosen = Vec::new();
    for (word, domain) in [
        ("hackerone", "hackerone.com"),
        ("bugcrowd", "bugcrowd.com"),
        ("hacktricks", "book.hacktricks.wiki"),
    ] {
        if lower.contains(word) {
            chosen.push(domain)
        }
    }
    if chosen.is_empty()
        && (lower.contains("github issue") || lower.contains("github pull request"))
    {
        chosen.push("github.com");
    }
    chosen
}
fn github_repo_hint(query: &str) -> Option<String> {
    query.split_ascii_whitespace().find_map(|word| {
        let (prefix, value) = word.split_once(':')?;
        if !prefix.eq_ignore_ascii_case("repo") {
            return None;
        }
        let (owner, repo) = value.split_once('/')?;
        if owner.is_empty()
            || repo.is_empty()
            || repo.contains('/')
            || ![owner, repo].iter().all(|part| {
                part.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
            })
        {
            return None;
        }
        Some(format!("{owner}/{repo}").to_ascii_lowercase())
    })
}
fn named_source_result(query: &str, domains: &[&str], url: &str) -> bool {
    let repo = github_repo_hint(query);
    domains.iter().any(|domain| {
        url.starts_with(&format!("https://{domain}/"))
            && match *domain {
                "hackerone.com" | "bugcrowd.com" => source_kind(url) == "disclosed_case",
                "book.hacktricks.wiki" => source_kind(url) == "technique",
                "github.com" => {
                    source_kind(url) == "project_history"
                        && repo.as_ref().is_none_or(|name| {
                            url.to_ascii_lowercase()
                                .starts_with(&format!("https://github.com/{name}/"))
                        })
                }
                _ => false,
            }
    })
}
fn domains(labels: &Value, query: &str) -> Vec<&'static str> {
    let named = named_source_domains(query);
    if !named.is_empty() {
        return named;
    }
    let mut chosen = COMMON.to_vec();
    let lower = query.to_ascii_lowercase();
    if [
        "CVE-",
        "CWE-",
        "GHSA-",
        "NVD",
        "OSV",
        "CISA",
        "vulnerability",
        "security",
        "OWASP",
        "advisory",
    ]
    .iter()
    .any(|word| lower.contains(&word.to_ascii_lowercase()))
    {
        chosen.extend_from_slice(SECURITY);
    }
    let words = query.split_ascii_whitespace().collect::<Vec<_>>();
    for query_first in [true, false] {
        for &(tag, sites) in DOCUMENTATION {
            let matched = if query_first {
                words.iter().any(|word| word.eq_ignore_ascii_case(tag))
            } else {
                labels
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|label| label == tag)
            };
            if matched {
                for &site in sites {
                    if chosen.len() < 20 && !chosen.contains(&site) {
                        chosen.push(site)
                    }
                }
            }
        }
    }
    chosen
}
pub fn approved(url: &str) -> bool {
    url.len() <= 2048
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        && COMMON
            .iter()
            .chain(SECURITY.iter())
            .chain(FIELD_REPORTS.iter())
            .chain(DOCUMENTATION.iter().flat_map(|(_, sites)| sites.iter()))
            .any(|domain| url.starts_with(&format!("https://{domain}/")))
}
pub fn source_kind(url: &str) -> &'static str {
    if url.starts_with("https://nvd.nist.gov/")
        || url.starts_with("https://cve.org/")
        || url.starts_with("https://www.cisa.gov/")
        || url.starts_with("https://osv.dev/")
        || url.starts_with("https://github.com/advisories/")
        || (url.starts_with("https://github.com/") && url.contains("/security/advisories/"))
    {
        "advisory"
    } else if url.starts_with("https://cwe.mitre.org/") || url.starts_with("https://owasp.org/") {
        "standard"
    } else if url.starts_with("https://hackerone.com/reports/")
        || url.starts_with("https://bugcrowd.com/disclosures/")
    {
        "disclosed_case"
    } else if url.starts_with("https://book.hacktricks.wiki/")
        || url.starts_with("https://github.com/HackTricks-wiki/hacktricks/")
    {
        "technique"
    } else if url.starts_with("https://github.com/")
        && (url.contains("/issues/") || url.contains("/pull/"))
    {
        "project_history"
    } else {
        "documentation"
    }
}
pub fn references(data: &Value) -> Result<Vec<Value>, String> {
    let mut refs = vec![];
    for row in data["results"].as_array().ok_or("Missing results")? {
        if let Some(url) = row["url"].as_str() {
            if approved(url) && !refs.iter().any(|r: &Value| r["url"] == url) {
                refs.push(json!({"snippet":row["snippet"].as_str().unwrap_or_default().chars().take(350).collect::<String>(),"url":url.split('#').next().unwrap_or(url),"title":row["title"].as_str().unwrap_or("").chars().take(140).collect::<String>(),"source_kind":source_kind(url)}));
            }
        }
    }
    Ok(refs)
}

const TOPICS: [&str; 8] = [
    "security trust boundary validation guidance",
    "dependency vulnerability affected versions official advisory",
    "untrusted input deserialization resource exhaustion advisory",
    "authentication authorization bypass disclosed case",
    "state transition race condition idempotency advisory",
    "file and network input validation security guidance",
    "secrets credentials privilege boundary advisory",
    "safe regression and property testing security guidance",
];
pub struct Research {
    pub queries: Vec<String>,
    pub batches: Vec<Value>,
    pub sources: Vec<Value>,
    pub errors: Vec<String>,
}
pub fn collect(
    labels: &Value,
    queries: Vec<String>,
    limit: u8,
    fetch: impl FnMut(Value) -> Value,
) -> Research {
    collect_with_fallback(labels, queries, limit, fetch, true)
}
pub fn collect_exact(
    labels: &Value,
    queries: Vec<String>,
    limit: u8,
    fetch: impl FnMut(Value) -> Value,
) -> Research {
    collect_with_fallback(labels, queries, limit, fetch, false)
}
fn collect_with_fallback(
    labels: &Value,
    queries: Vec<String>,
    limit: u8,
    mut fetch: impl FnMut(Value) -> Value,
    fallback_topics: bool,
) -> Research {
    let mut seen = HashSet::new();
    let mut result = Research {
        queries: vec![],
        batches: vec![],
        sources: vec![],
        errors: vec![],
    };
    let keywords = labels
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|label| *label != "Other")
        .collect::<Vec<_>>();
    let topics = TOPICS.iter().enumerate().map(|(i, topic)| {
        let keyword = keywords
            .get(i % keywords.len().max(1))
            .copied()
            .unwrap_or("software");
        format!("{keyword} {topic}")
    });
    let candidates =
        queries
            .into_iter()
            .chain(topics.take(if fallback_topics { TOPICS.len() } else { 0 }));
    for q in candidates {
        if result.queries.len() >= usize::from(limit) {
            break;
        }
        if result.queries.contains(&q) {
            continue;
        }
        let named = named_source_domains(&q);
        let search_domains = domains(labels, &q);
        let data = fetch(json!({"query":q,"max_results":20,"search_domain_filter":search_domains}));
        let count = data["results"].as_array().map_or(0, Vec::len);
        result.queries.push(q.clone());
        let batch = result.queries.len();
        let before = result.sources.len();
        let failed = match references(&data) {
            Ok(rows) => {
                for mut row in rows.into_iter().take(20) {
                    let Some(url) = row["url"].as_str() else {
                        continue;
                    };
                    if !named.is_empty() && !named_source_result(&q, &named, url) {
                        continue;
                    }
                    if seen.insert(url.trim_end_matches('/').to_owned()) {
                        row["batch"] = json!(batch);
                        result.sources.push(row);
                    }
                }
                false
            }
            Err(_) => {
                result
                    .errors
                    .push(format!("Invalid search response for batch {batch}"));
                true
            }
        };
        let added = result.sources.len() - before;
        if !named.is_empty() && added == 0 && !failed {
            result.errors.push(format!(
                "No approved results from the named source for batch {batch}"
            ));
        }
        result.batches.push(
            json!({"query":q,"received":count,"added":added,"failed":failed,
                "named_source_domains":named}),
        );
        if failed {
            break;
        }
    }
    if result.sources.is_empty() {
        result.errors.push("No approved search results".into())
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn match_documentation_to_stack() {
        let sources = domains(&json!(["TypeScript", "pytest"]), "vitest assertions");
        for site in ["www.typescriptlang.org", "docs.pytest.org", "vitest.dev"] {
            assert!(sources.contains(&site));
            assert!(approved(&format!("https://{site}/docs/")));
        }
        assert!(!sources.contains(&"docs.rs"));
        assert!(
            domains(
                &json!(DOCUMENTATION.iter().map(|(k, _)| k).collect::<Vec<_>>()),
                ""
            )
            .len()
                <= 20
        );
    }
    #[test]
    fn deliberate_writeup_search_routes_and_labels() {
        let names = domains(
            &json!(["Rust"]),
            "HackerOne IDOR public writeups validation",
        );
        assert_eq!(names, vec!["hackerone.com"]);
        assert_eq!(
            domains(&json!([]), "Bugcrowd CrowdStream auth bypass"),
            vec!["bugcrowd.com"]
        );
        assert_eq!(
            domains(&json!([]), "HackTricks SSRF bypass"),
            vec!["book.hacktricks.wiki"]
        );
        assert_eq!(
            domains(&json!([]), "GitHub issues oauth bypass"),
            vec!["github.com"]
        );
        assert!(domains(&json!([]), "OSV affected versions").contains(&"osv.dev"));
        assert_eq!(
            source_kind("https://hackerone.com/reports/123"),
            "disclosed_case"
        );
        assert_eq!(
            source_kind("https://bugcrowd.com/disclosures/123/example"),
            "disclosed_case"
        );
        assert_eq!(
            source_kind("https://github.com/example/project/issues/7"),
            "project_history"
        );
        assert_eq!(
            source_kind(
                "https://github.com/example/project/security/advisories/GHSA-xxxx-yyyy-zzzz"
            ),
            "advisory"
        );
        assert_eq!(
            source_kind("https://book.hacktricks.wiki/en/pentesting-web/"),
            "technique"
        );
        assert!(!approved("https://hackerone.com.attacker.test/reports/123"));
    }
    #[test]
    fn named_source_search_rejects_other_approved_domains() {
        let run = collect(
            &json!([]),
            vec!["HackerOne IDOR report".into()],
            1,
            |request| {
                assert_eq!(request["search_domain_filter"], json!(["hackerone.com"]));
                json!({"results":[
                {"url":"https://github.com/example/repo/issues/1","title":"Other source"},
                {"url":"https://hackerone.com/hacktivity/overview","title":"Index, not a report"},
                {"url":"https://hackerone.com/reports/123","title":"Named source"}]})
            },
        );
        assert_eq!(run.sources.len(), 1);
        assert_eq!(run.sources[0]["url"], "https://hackerone.com/reports/123");
        assert_eq!(
            run.batches[0]["named_source_domains"],
            json!(["hackerone.com"])
        );
    }
    #[test]
    fn focused_refresh_does_not_add_generic_topics() {
        let mut calls = 0;
        let run = collect_exact(
            &json!(["TypeScript"]),
            vec!["GitHub issues request forgery regression".into()],
            3,
            |request| {
                calls += 1;
                assert_eq!(request["search_domain_filter"], json!(["github.com"]));
                json!({"results":[]})
            },
        );
        assert_eq!(calls, 1);
        assert_eq!(
            run.queries,
            vec!["GitHub issues request forgery regression"]
        );
        assert_eq!(run.batches.len(), 1);
    }
    #[test]
    fn repo_qualified_history_search_keeps_only_that_repository() {
        let q = "GitHub issues repo:ExampleOrg/gateway SSRF";
        let run = collect_exact(&json!([]), vec![q.into()], 1, |_| {
            json!({"results":[
            {"url":"https://github.com/ExampleOrg/gateway/issues/123","title":"Matching issue"},
            {"url":"https://github.com/other/thing/issues/7","title":"Other repository"},
            {"url":"https://github.com/ExampleOrg/gateway/security/advisories/GHSA-aaaa-bbbb-cccc","title":"Advisory"}]})
        });
        assert_eq!(run.sources.len(), 1);
        assert_eq!(
            run.sources[0]["url"],
            "https://github.com/ExampleOrg/gateway/issues/123"
        );
    }
}
