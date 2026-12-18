use serde_json::Value;
use std::collections::BTreeSet;

/// Group routes and source paths by an observed feature segment, without a
/// fixed list of product domains to favor.
pub(crate) fn group_key(value: &str) -> String {
    let path = value.split_whitespace().last().unwrap_or(value);
    let generic = [
        "api",
        "v1",
        "v2",
        "v3",
        "src",
        "app",
        "apps",
        "backend",
        "server",
        "platform",
        "internal",
        "routes",
        "handlers",
        "controllers",
        "services",
    ];
    path.split(['/', '\\', ':'])
        .map(|part| part.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_'))
        .filter(|part| !part.is_empty())
        .find(|part| !generic.contains(&part.to_ascii_lowercase().as_str()))
        .map(|part| part.split('.').next().unwrap_or(part).to_ascii_lowercase())
        .unwrap_or_else(|| "other".into())
}

pub(crate) fn representative<'a>(
    rows: Option<&'a Vec<Value>>,
    field: &str,
    limit: usize,
) -> Vec<&'a Value> {
    let Some(rows) = rows else { return vec![] };
    let mut selected = Vec::new();
    let mut seen_indices = BTreeSet::new();
    let mut seen_groups = BTreeSet::new();
    for (index, row) in rows.iter().enumerate().take(limit.min(2)) {
        selected.push(row);
        seen_indices.insert(index);
        seen_groups.insert(group_key(row[field].as_str().unwrap_or_default()));
    }
    for (index, row) in rows.iter().enumerate() {
        if selected.len() >= limit {
            break;
        }
        let group = group_key(row[field].as_str().unwrap_or_default());
        if !seen_indices.contains(&index) && seen_groups.insert(group) {
            selected.push(row);
            seen_indices.insert(index);
        }
    }
    for (index, row) in rows.iter().enumerate() {
        if selected.len() >= limit {
            break;
        }
        if seen_indices.insert(index) {
            selected.push(row)
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn samples_distinct_observed_route_families() {
        let rows = (0..40)
            .map(|i| json!({"path":format!("/api/orders/{i}")}))
            .chain([
                json!({"path":"/api/accounts/session"}),
                json!({"path":"/api/invoices/pay"}),
                json!({"path":"/api/uploads/file"}),
            ])
            .collect::<Vec<_>>();
        let sample = representative(Some(&rows), "path", 8);
        assert_eq!(sample.len(), 8);
        for feature in ["accounts", "invoices", "uploads"] {
            assert!(sample
                .iter()
                .any(|row| row["path"].as_str().unwrap().contains(feature)));
        }
    }

    #[test]
    fn groups_source_paths_by_feature_not_language_or_product() {
        assert_eq!(
            group_key("platform/backend/src/routes/accounts.ts"),
            "accounts"
        );
        assert_eq!(
            group_key("backend/internal/settlement/service.go"),
            "settlement"
        );
    }
}
