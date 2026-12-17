// Local one-play arithmetic. Never infer probabilities from code names or product descriptions.
use crate::inventory::Source;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const LIMIT: u64 = 1_000_000_000;
const MAX_BYTES: u64 = 2_000_000;
const MAX_OUTCOMES: usize = 10_000;

pub fn table_file(name: &str) -> bool {
    matches!(
        name,
        "game-economy.json"
            | "game-economy.yaml"
            | "game-economy.yml"
            | "game_economy.json"
            | "game_economy.yaml"
            | "game_economy.yml"
    )
}

fn units(n: &Value) -> Option<u64> {
    n.as_u64().filter(|n| *n <= LIMIT)
}

// Fixed precision avoids treating a rounded or incomplete probability table as exhaustive.
fn probability(n: &Value) -> Option<u64> {
    let value = n.as_f64()?;
    let scaled = (value * 1_000_000.).round();
    ((0.0..=1.0).contains(&value) && value == scaled / 1_000_000.).then_some(scaled as u64)
}

fn calculate(game: &Value) -> Result<Value, &'static str> {
    let allowed = ["name", "unit", "cost", "outcomes"];
    if game
        .as_object()
        .is_none_or(|o| o.keys().any(|k| !allowed.contains(&k.as_str())))
    {
        return Err("Unsupported game fields. Supply a single, unconditional play.");
    }
    let cost = units(&game["cost"]).ok_or("Expected a nonnegative whole-unit cost.")?;
    let unit = game["unit"]
        .as_str()
        .map(str::trim)
        .filter(|u| !u.is_empty() && u.len() <= 80)
        .ok_or("Declare one common unit for entry cost and all payouts.")?;
    let rows = game["outcomes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_OUTCOMES)
        .ok_or("Expected 1 to 10,000 outcomes including zero payouts.")?;
    let weighted = rows[0].get("weight").is_some();
    let mut mass = 0u64;
    let mut gross = 0u128;
    for row in rows {
        let key = if weighted { "weight" } else { "probability" };
        if row.as_object().is_none_or(|o| {
            o.keys()
                .any(|k| !["label", key, "payout"].contains(&k.as_str()))
        }) {
            return Err("Use either weights or probabilities throughout. Conditional payouts are unsupported.");
        }
        let payout =
            units(&row["payout"]).ok_or("Each outcome needs a gross payout in whole units.")?;
        let weight = if weighted {
            units(&row[key]).ok_or("Expected a nonnegative integer weight.")?
        } else {
            probability(&row[key])
                .ok_or("Expected a probability from 0 to 1 with at most six decimal places.")?
        };
        mass += weight;
        gross += u128::from(payout) * u128::from(weight);
    }
    if mass == 0 || (!weighted && mass != 1_000_000) {
        return Err("Weights must have positive total mass. Explicit probabilities must sum to 1.");
    }
    let net = gross as i128 - i128::from(cost) * i128::from(mass);
    Ok(json!({"unit":unit,"cost":cost,"outcomes":rows.len(),
        "basis":if weighted {"weight"} else {"probability"},
        "expected_gross":gross as f64/mass as f64,
        "expected_net":net as f64/mass as f64,
        "return_ratio":(cost>0).then(||gross as f64/(mass as f64 *cost as f64)),
        "net_fraction":{"numerator":net.to_string(),"denominator":mass.to_string()}}))
}

fn read(path: &Path) -> Result<Value, String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path).map_err(|_| "Cannot read game economy table")?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err("Expected a regular game economy file up to 2 MB".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| "Cannot read game economy table")?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("Game economy table exceeds 2 MB".into());
    }
    let document: Value = if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml")
    ) {
        serde_yaml::from_slice(&bytes).map_err(|_| "Invalid game economy YAML")?
    } else {
        serde_json::from_slice(&bytes).map_err(|_| "Invalid game economy JSON")?
    };
    if document.as_object().is_none_or(|o| o.len() != 1)
        || document["games"].as_array().is_none_or(Vec::is_empty)
    {
        return Err("Expected a single nonempty games array".into());
    }
    Ok(document)
}

fn key(name: &str) -> String {
    name.trim().to_lowercase()
}

fn game_folder(path: &Path) -> Option<String> {
    let mut components = path.parent()?.iter().filter_map(|s| s.to_str());
    components.find(|s| s.eq_ignore_ascii_case("games"))?;
    let game = components.next()?;
    (!matches!(
        game,
        "common"
            | "shared"
            | "utils"
            | "tests"
            | "test"
            | "internal"
            | "models"
            | "services"
            | "api"
            | "handlers"
            | "src"
            | "lib"
    ))
    .then(|| game.to_owned())
}

#[derive(Default)]
struct Game {
    name: String,
    sources: usize,
    requested: bool,
    tables: Vec<(String, Value)>,
}

pub fn review(root: &Path, files: &[Source], paths: &[PathBuf], requested: &[String]) -> Value {
    // A directory named games is only a navigation hint. It must not opt a
    // general project into a game-economics report on its own.
    if requested.is_empty() && paths.is_empty() {
        return Value::Null;
    }
    let mut games = BTreeMap::<String, Game>::new();
    let mut errors = vec![];
    for name in requested {
        if name.trim().is_empty() {
            errors.push(json!({"reason":"Empty game name"}));
            continue;
        }
        let game = games.entry(key(name)).or_default();
        game.name = name.trim().into();
        game.requested = true;
    }
    for file in files {
        if let Some(name) = file.path.strip_prefix(root).ok().and_then(game_folder) {
            let game = games.entry(key(&name)).or_default();
            if game.name.is_empty() {
                game.name = name;
            }
            game.sources += 1;
        }
    }
    let mut seen = BTreeSet::new();
    for path in paths {
        let label = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        let doc = match read(path) {
            Ok(v) => v,
            Err(reason) => {
                errors.push(json!({"file":label,"reason":reason}));
                continue;
            }
        };
        if !seen.insert(path.canonicalize().unwrap_or_else(|_| path.clone())) {
            continue;
        }
        for (idx, row) in doc["games"].as_array().into_iter().flatten().enumerate() {
            let Some(name) = row["name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                errors.push(json!({"file":label,"index":idx,"reason":"Missing game name"}));
                continue;
            };
            let game = games.entry(key(name)).or_default();
            game.name = name.into();
            game.tables
                .push((format!("{label}#/games/{idx}"), row.clone()));
        }
    }
    if games.is_empty() && errors.is_empty() {
        return Value::Null;
    }
    let mut computed = 0;
    let source_analyzed = 0;
    let mut rows = vec![];
    for game in games.into_values() {
        let result=match game.tables.as_slice(){
            []=>Err("No distribution supplied. Need a common unit, entry cost and exhaustive gross payout table."),
            [(_,table)]=>calculate(table),
            _=>Err("Multiple tables share a game name. Give distinct variants separate names."),
        };
        let mut row = json!({"name":game.name,"requested":game.requested,"candidate_source_files":game.sources,
            "tables":game.tables.iter().map(|(source,_)|source).collect::<Vec<_>>(),"ev":null});
        match result {
            Ok(value) => {
                row["ev"] = value;
                row["status"] = json!("calculated");
                computed += 1;
            }
            Err(reason) => {
                row["status"] = json!("gap");
                row["gap_kind"] = json!(match game.tables.len() {
                    0 => "missing_table",
                    1 => "invalid_table",
                    _ => "ambiguous_table",
                });
                row["reason"] = json!(reason);
            }
        }
        rows.push(row);
    }
    let missing_required = rows.iter().any(|r| {
        r["status"] == "gap"
            && (r["requested"] == true || r["tables"].as_array().is_some_and(|a| !a.is_empty()))
    });
    let requested = rows.iter().filter(|row| row["requested"] == true).count();
    let requested_calculated = rows
        .iter()
        .filter(|row| row["requested"] == true && row["status"] == "calculated")
        .count();
    let status = if computed == 0 && source_analyzed > 0 {
        "source_scenarios_only"
    } else if computed == 0 {
        "unknown"
    } else if computed < rows.len() || !errors.is_empty() {
        "partial"
    } else {
        "declared_tables_only"
    };
    json!({"games":rows,"errors":errors,"incomplete":missing_required || !errors.is_empty(),
        "coverage":{"status":status,"listed":rows.len(),"calculated":computed,"source_analyzed":source_analyzed,"missing":rows.len()-computed,
            "requested":requested,"requested_calculated":requested_calculated,
            "invalid_inputs":errors.len()},
        "scope":"One play per declared table. Gross includes returned entry units. Net subtracts the entry cost once. Folder names are candidates only. Runtime behavior and table completeness are unverified."})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_requested_games_without_distributions_have_unknown_ev() {
        let names: Vec<_> = (1..=19).map(|id| format!("Example {id}")).collect();
        let report = review(Path::new("."), &[], &[], &names);
        let coverage = &report["coverage"];
        assert_eq!(coverage["status"], "unknown");
        assert_eq!(coverage["listed"], 19);
        assert_eq!(coverage["requested"], 19);
        assert_eq!(coverage["requested_calculated"], 0);
        assert_eq!(coverage["calculated"], 0);
        assert_eq!(coverage["missing"], 19);
        assert_eq!(report["incomplete"], true);
        assert!(report["games"].as_array().is_some_and(|rows| rows
            .iter()
            .all(|r| r["ev"].is_null() && r["gap_kind"] == "missing_table")));
    }

    #[test]
    fn weights_and_probabilities_agree() -> Result<(), &'static str> {
        let game = json!({"cost":10,"unit":"coins","outcomes":[
            {"weight":3,"payout":0},{"weight":1,"payout":32}]});
        let weighted = calculate(&game)?;
        assert_eq!(weighted["expected_gross"], 8.0);
        assert_eq!(weighted["expected_net"], -2.0);
        assert_eq!(weighted["return_ratio"], 0.8);
        let mut game = game;
        game["outcomes"] =
            json!([{"probability":0.75,"payout":0},{"probability":0.25,"payout":32}]);
        assert_eq!(calculate(&game)?["expected_net"], weighted["expected_net"]);
        game["cost"] = json!(0);
        let free = calculate(&game)?;
        assert!(free["return_ratio"].is_null());
        assert_eq!(free["expected_net"], 8.0);
        Ok(())
    }

    #[test]
    fn rejects_partial_or_conditional_distributions() {
        for outcomes in [
            json!([]),
            json!([{"weight":0,"payout":0}]),
            json!([{"weight":1,"payout":-1}]),
            json!([{"weight":1,"payout":100,"unit":"gems"}]),
            json!([{"probability":0.99,"payout":1}]),
            json!([{"probability":0.8,"payout":1},{"probability":0.3,"payout":0}]),
            json!([{"weight":1,"payout":1},{"probability":0.5,"payout":2}]),
            json!([{"weight":1,"payout":2,"condition":"bonus"}]),
        ] {
            assert!(calculate(&json!({"cost":1,"unit":"points","outcomes":outcomes})).is_err());
        }
    }
}
