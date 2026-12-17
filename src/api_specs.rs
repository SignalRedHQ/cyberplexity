//! Bounded, read-only API contract discovery. A declaration is not an implementation.
use serde_json::{json, Value};
use std::{fs, io::Read, path::Path};

const MAX_SPEC_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILES: usize = 100;
const MAX_OPERATIONS: usize = 2000;
const METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn plausible_contract(path: &Path, name: &str, extension: &str) -> bool {
    if ["openapi", "swagger", "asyncapi", "postman", "openrpc"]
        .iter()
        .any(|word| name.contains(word))
        || matches!(
            extension,
            "graphql"
                | "graphqls"
                | "gql"
                | "proto"
                | "raml"
                | "wsdl"
                | "smithy"
                | "tsp"
                | "apib"
                | "thrift"
        )
    {
        return true;
    }
    let mut prefix = vec![];
    if fs::File::open(path)
        .and_then(|file| file.take(16 * 1024).read_to_end(&mut prefix))
        .is_err()
    {
        return false;
    }
    let text = String::from_utf8_lossy(&prefix).to_ascii_lowercase();
    if extension == "xml" {
        text.contains("schemas.xmlsoap.org/wsdl")
            || text.contains("<definitions")
            || text.contains(":definitions")
    } else {
        text.contains("\"openapi\"")
            || text.contains("openapi:")
            || text.contains("\"swagger\"")
            || text.contains("swagger:")
            || text.contains("\"asyncapi\"")
            || text.contains("asyncapi:")
            || text.contains("\"openrpc\"")
            || text.contains("openrpc:")
            || (text.contains("\"schema\"") && text.contains("\"item\""))
    }
}
fn names(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .flat_map(|o| o.keys().cloned())
        .take(20)
        .collect()
}
fn operation(
    file: &str,
    format: &str,
    method: &str,
    path: &str,
    row: &Value,
    global_security: &Value,
) -> Value {
    let security = row.get("security").unwrap_or(global_security);
    let inputs = row["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .take(30)
        .map(|p| json!({"name":p["name"],"in":p["in"],"required":p["required"]}))
        .collect::<Vec<_>>();
    let responses = row["responses"]
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys().take(20).cloned())
        .collect::<Vec<_>>();
    json!({"format":format,"file":file,"method":method.to_ascii_uppercase(),"path":path,
        "operation_id":row["operationId"],"security":names(security),
        "auth_declaration":if security.is_null(){"unspecified"}else if security.as_array().is_some_and(Vec::is_empty){"none_declared"}else{"declared"},
        "inputs":inputs,"request_body_declared":row.get("requestBody").is_some(),"responses":responses,
        "match_state":"uncompared"})
}
fn openapi_inputs(row: &Value, path_item: &Value) -> Vec<Value> {
    let mut out = vec![];
    for parameter in path_item["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(row["parameters"].as_array().into_iter().flatten())
        .take(40)
    {
        out.push(
            json!({"name":parameter["name"],"in":parameter["in"],"required":parameter["required"]}),
        );
    }
    for (media, body) in row["requestBody"]["content"]
        .as_object()
        .into_iter()
        .flat_map(|o| o.iter())
        .take(5)
    {
        let schema = &body["schema"];
        if let Some(reference) = schema["$ref"].as_str() {
            out.push(json!({"in":"body","media_type":media,"schema_ref":reference}));
        } else {
            for name in schema["properties"]
                .as_object()
                .into_iter()
                .flat_map(|o| o.keys())
                .take(40 - out.len().min(40))
            {
                out.push(json!({"name":name,"in":"body","media_type":media}));
            }
        }
    }
    out
}

fn document(file: &str, data: &Value) -> Option<(String, Vec<Value>, Vec<String>)> {
    let format = if data.get("openapi").is_some() {
        "openapi"
    } else if data.get("swagger").is_some() {
        "swagger"
    } else if data.get("asyncapi").is_some() {
        "asyncapi"
    } else if data.get("openrpc").is_some() {
        "openrpc"
    } else if data.get("info").and_then(|i| i.get("schema")).is_some() && data.get("item").is_some()
    {
        "postman"
    } else {
        return None;
    };
    let mut out = vec![];
    let mut schemes = vec![];
    if matches!(format, "openapi" | "swagger") {
        for key in data["components"]["securitySchemes"]
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
        {
            schemes.push(key.clone());
        }
        for key in data["securityDefinitions"]
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
        {
            schemes.push(key.clone());
        }
        for (path, methods) in data["paths"].as_object().into_iter().flat_map(|o| o.iter()) {
            for (method, row) in methods.as_object().into_iter().flat_map(|o| o.iter()) {
                if METHODS.contains(&method.as_str()) && out.len() < MAX_OPERATIONS {
                    let mut op = operation(file, format, method, path, row, &data["security"]);
                    op["inputs"] = json!(openapi_inputs(row, methods));
                    out.push(op);
                }
            }
        }
    } else if format == "asyncapi" {
        if let Some(operations) = data["operations"].as_object() {
            for (name, row) in operations {
                let channel_ref = text(&row["channel"]["$ref"]);
                let channel_name = channel_ref.rsplit('/').next().unwrap_or(channel_ref);
                let address = data["channels"][channel_name]["address"]
                    .as_str()
                    .unwrap_or(channel_name);
                if out.len() < MAX_OPERATIONS {
                    out.push(operation(
                        file,
                        format,
                        text(&row["action"]),
                        address,
                        row,
                        &data["security"],
                    ));
                    if let Some(last) = out.last_mut() {
                        last["operation_id"] = json!(name);
                    }
                }
            }
        } else {
            for (path, channel) in data["channels"]
                .as_object()
                .into_iter()
                .flat_map(|o| o.iter())
            {
                for method in ["publish", "subscribe"] {
                    if let Some(row) = channel.get(method) {
                        if out.len() < MAX_OPERATIONS {
                            out.push(operation(
                                file,
                                format,
                                method,
                                path,
                                row,
                                &data["security"],
                            ));
                        }
                    }
                }
            }
        }
    } else if format == "openrpc" {
        for row in data["methods"].as_array().into_iter().flatten() {
            if out.len() >= MAX_OPERATIONS {
                break;
            }
            let method = text(&row["name"]);
            if method.is_empty() {
                continue;
            }
            out.push(operation(
                file,
                format,
                "rpc",
                method,
                row,
                &data["security"],
            ));
            if let Some(last) = out.last_mut() {
                last["operation_id"] = json!(method);
                last["inputs"] = json!(row["params"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(30)
                    .map(|p| json!({"name":p["name"],"required":p["required"]}))
                    .collect::<Vec<_>>());
            }
        }
    } else {
        fn items(file: &str, value: &Value, inherited_auth: &Value, out: &mut Vec<Value>) {
            for item in value.as_array().into_iter().flatten() {
                let folder_auth = item.get("auth").unwrap_or(inherited_auth);
                if let Some(request) = item.get("request") {
                    let path = request["url"]["raw"]
                        .as_str()
                        .or_else(|| request["url"].as_str())
                        .unwrap_or_default();
                    if out.len() < MAX_OPERATIONS && !path.is_empty() {
                        let auth = request.get("auth").unwrap_or(folder_auth);
                        let auth_type = auth["type"].as_str().unwrap_or_default();
                        out.push(json!({"format":"postman","file":file,"method":request["method"],"path":path,
                            "operation_id":item["name"],"security":if auth_type.is_empty(){vec![]}else{vec![auth_type]},
                            "auth_declaration":if auth_type=="noauth"{"none_declared"}else if auth_type.is_empty(){"unspecified"}else if request.get("auth").is_some(){"declared"}else{"inherited"},
                            "inputs":[],"request_body_declared":request.get("body").is_some(),"responses":[],"match_state":"uncompared"}));
                    }
                }
                items(file, &item["item"], folder_auth, out);
            }
        }
        items(file, &data["item"], &data["auth"], &mut out);
    }
    Some((format.into(), out, schemes))
}

fn text_spec(file: &str, body: &str, format: &str) -> Vec<Value> {
    let mut out = vec![];
    let mut scope = String::new();
    let mut graphql_roots = [
        "Query".to_owned(),
        "Mutation".to_owned(),
        "Subscription".to_owned(),
    ];
    if format == "graphql" {
        let mut in_schema = false;
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("schema") && trimmed.contains('{') {
                in_schema = true;
            } else if in_schema && trimmed.starts_with('}') {
                in_schema = false;
            } else if in_schema {
                if let Some((kind, name)) = trimmed.split_once(':') {
                    let index = match kind.trim() {
                        "query" => Some(0),
                        "mutation" => Some(1),
                        "subscription" => Some(2),
                        _ => None,
                    };
                    if let Some(index) = index {
                        graphql_roots[index] = name.trim().trim_end_matches(',').to_owned();
                    }
                }
            }
        }
    }
    for (i, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        if format == "graphql" {
            if let Some(name) = trimmed
                .strip_prefix("type ")
                .or_else(|| trimmed.strip_prefix("extend type "))
                .and_then(|s| s.split_whitespace().next())
            {
                scope = graphql_roots
                    .iter()
                    .position(|root| root == name)
                    .map(|index| ["Query", "Mutation", "Subscription"][index].to_owned())
                    .unwrap_or_default();
            } else if trimmed.starts_with('}') {
                scope.clear();
            } else if !scope.is_empty() && !trimmed.starts_with('#') && trimmed.contains(':') {
                let field = trimmed.split(['(', ':', ' ']).next().unwrap_or_default();
                if !field.is_empty() && out.len() < MAX_OPERATIONS {
                    let inputs=trimmed.split_once('(').and_then(|(_,rest)|rest.split_once(')'))
                        .map(|(args,_)|args.split(',').filter_map(|arg|{
                            let (name,kind)=arg.trim().split_once(':')?;
                            Some(json!({"name":name.trim(),"type":kind.trim(),"required":kind.trim().ends_with('!')}))
                        }).take(20).collect::<Vec<_>>()).unwrap_or_default();
                    out.push(json!({"format":format,"file":file,"method":scope.to_ascii_uppercase(),"path":field,
                        "line":i+1,"security":[],"auth_declaration":if trimmed.contains("@auth")||trimmed.contains("@requiresRole"){"directive_present"}else{"unspecified"},
                        "inputs":inputs,"match_state":"not_comparable"}));
                }
            }
            continue;
        }
        if let Some(name) = trimmed
            .strip_prefix("service ")
            .and_then(|s| s.split_whitespace().next())
        {
            scope = name.into();
        } else if trimmed.starts_with('}') {
            scope.clear();
        } else if !scope.is_empty() && trimmed.starts_with("rpc ") {
            let method = trimmed
                .trim_start_matches("rpc ")
                .split('(')
                .next()
                .unwrap_or_default()
                .trim();
            if !method.is_empty() && out.len() < MAX_OPERATIONS {
                let request_type = trimmed
                    .split_once('(')
                    .and_then(|(_, rest)| rest.split_once(')'))
                    .map(|(name, _)| name.trim())
                    .unwrap_or_default();
                out.push(json!({"format":format,"file":file,"method":"RPC","path":format!("{scope}/{method}"),
                    "line":i+1,"security":[],"auth_declaration":"unspecified","inputs":[{"message_type":request_type}],"match_state":"not_comparable"}));
            }
        }
    }
    out
}

pub fn discover(root: &Path) -> Value {
    let mut files = vec![];
    let mut operations = vec![];
    let mut errors = vec![];
    let mut limited = false;
    let mut examined = 0usize;
    let mut candidates = vec![];
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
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
                            | "venv"
                            | "coverage"
                            | "__pycache__"
                    )
                )
        })
    {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let extension = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(
            extension.as_str(),
            "json"
                | "yaml"
                | "yml"
                | "graphql"
                | "graphqls"
                | "gql"
                | "proto"
                | "raml"
                | "wsdl"
                | "smithy"
                | "xml"
                | "tsp"
                | "apib"
                | "thrift"
        ) {
            continue;
        }
        candidates.push(entry.path().to_owned());
    }
    candidates.sort_by_key(|path| {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let priority = if ["openapi", "swagger", "asyncapi", "postman", "openrpc"]
            .iter()
            .any(|word| name.contains(word))
        {
            0
        } else if matches!(
            extension.as_str(),
            "graphql"
                | "graphqls"
                | "gql"
                | "proto"
                | "raml"
                | "wsdl"
                | "smithy"
                | "tsp"
                | "apib"
                | "thrift"
        ) {
            1
        } else {
            2
        };
        (priority, path.clone())
    });
    for path in candidates {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !plausible_contract(&path, &name, &extension) {
            continue;
        }
        examined += 1;
        if examined > 2000 {
            limited = true;
            break;
        }
        if files.len() >= MAX_FILES {
            limited = true;
            break;
        }
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if metadata.len() > MAX_SPEC_BYTES {
            if name.contains("openapi") || name.contains("swagger") || name.contains("asyncapi") {
                errors.push(format!("{}: exceeds 32 MB", path.display()));
            }
            continue;
        }
        let Ok(body) = fs::read_to_string(&path) else {
            continue;
        };
        let file = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let format = match extension.as_str() {
            "graphql" | "graphqls" | "gql" => Some("graphql"),
            "proto" => Some("protobuf"),
            "raml" => Some("raml"),
            "wsdl" => Some("wsdl"),
            "smithy" => Some("smithy"),
            "tsp" => Some("typespec"),
            "apib" => Some("api_blueprint"),
            "thrift" => Some("thrift"),
            "xml"
                if body.contains("<definitions")
                    || body.contains(":definitions")
                    || body.contains("<description")
                    || body.contains(":description") =>
            {
                if body.contains("wsdl") || body.contains("http://schemas.xmlsoap.org/wsdl/") {
                    Some("wsdl")
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(format) = format {
            let found = if matches!(format, "graphql" | "protobuf") {
                text_spec(&file, &body, format)
            } else {
                vec![]
            };
            files.push(json!({"file":file,"format":format,"operations":found.len(),"parse_state":if matches!(format,"raml"|"wsdl"|"smithy"|"typespec"|"api_blueprint"|"thrift"){"detected_only"}else{"best_effort"}}));
            operations.extend(found);
            if operations.len() >= MAX_OPERATIONS {
                limited = true;
                operations.truncate(MAX_OPERATIONS);
                break;
            }
            continue;
        }
        let parsed = if extension == "json" {
            serde_json::from_str::<Value>(&body)
        } else {
            serde_yaml::from_str::<Value>(&body)
                .map_err(|e| serde_json::Error::io(std::io::Error::other(e)))
        };
        match parsed {
            Ok(data) => {
                if let Some((format, found, schemes)) = document(&file, &data) {
                    files.push(json!({"file":file,"format":format,"operations":found.len(),"security_schemes":schemes,"parse_state":"parsed"}));
                    operations.extend(found);
                }
            }
            Err(e) => {
                if name.contains("openapi")
                    || name.contains("swagger")
                    || name.contains("asyncapi")
                    || name.contains("postman")
                {
                    files.push(json!({"file":file,"format":"unknown","operations":0,"parse_state":"error"}));
                    errors.push(format!("{file}: {e}"));
                }
            }
        }
        if operations.len() >= MAX_OPERATIONS {
            limited = true;
            operations.truncate(MAX_OPERATIONS);
            break;
        }
    }
    for op in &mut operations {
        let key = format!(
            "{}\0{}\0{}",
            text(&op["file"]),
            text(&op["method"]),
            text(&op["path"])
        );
        let hash = key.bytes().fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
        });
        op["id"] = json!(format!("A-{hash:016x}"));
    }
    json!({"schema_version":"api-specs-v1","files":files,"operations":operations,"errors":errors,
        "limited":limited,"limitations":["API declarations may be stale or generated; matched paths do not prove implementation behavior.",
            "GraphQL and protobuf extraction is best effort; RAML, WSDL, Smithy, TypeSpec, API Blueprint and Thrift are detected but not parsed."]})
}

fn route_key(path: &str) -> String {
    path.trim_matches(['\"', '\''])
        .split('/')
        .map(|part| {
            if part.starts_with('{') || part.starts_with(':') || part.starts_with('<') {
                "{}".to_owned()
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}
pub fn compare(specs: &mut Value, threat: &Value) {
    if threat.is_null() {
        return;
    }
    let routes = threat["entry_points"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    for op in specs["operations"].as_array_mut().into_iter().flatten() {
        if !matches!(text(&op["format"]), "openapi" | "swagger") {
            continue;
        }
        let key = route_key(text(&op["path"]));
        let path_matches = routes
            .iter()
            .filter(|r| route_key(text(&r["route"])) == key)
            .collect::<Vec<_>>();
        let method = text(&op["method"]).to_owned();
        let compatible = path_matches
            .iter()
            .copied()
            .filter(|route| {
                let observed = route["http_methods"].as_array();
                observed.is_none_or(Vec::is_empty)
                    || observed.is_some_and(|methods| {
                        methods.iter().any(|m| m.as_str() == Some(method.as_str()))
                    })
            })
            .collect::<Vec<_>>();
        let matched = compatible
            .iter()
            .map(|r| r["id"].clone())
            .collect::<Vec<_>>();
        op["matched_code_entries"] = json!(matched);
        op["method_assessment"] = json!(if compatible.is_empty() {
            if path_matches.is_empty() {
                "no_route"
            } else {
                "observed_method_mismatch"
            }
        } else if compatible.iter().all(|r| r["http_methods"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m.as_str() == Some(method.as_str()))))
        {
            "route_syntax_match"
        } else {
            "method_unknown_for_some_routes"
        });
        let count = compatible.len();
        op["match_state"] = json!(match count {
            0 if path_matches.is_empty() => "not_matched_by_current_rules",
            0 => "observed_method_mismatch",
            1 => "route_shape_match",
            _ => "ambiguous_route_shape_match",
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_named_openapi_is_parsed_ahead_of_generic_json() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-large-openapi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        for i in 0..20 {
            fs::write(dir.join(format!("data-{i}.json")), "{\"unrelated\":true}").unwrap();
        }
        let body = json!({"openapi":"3.0.0","info":{"title":"Fixture","version":"1","description":"x".repeat(2_200_000)},
            "paths":{"/api/users":{"get":{"responses":{"200":{"description":"ok"}}}}}});
        fs::write(dir.join("openapi.json"), body.to_string()).unwrap();
        let found = discover(&dir);
        assert_eq!(found["operations"].as_array().unwrap().len(), 1);
        assert_eq!(found["files"][0]["file"], "openapi.json");
        assert_eq!(found["limited"], false);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn openapi_auth_and_paths_are_retained() {
        let doc = json!({"openapi":"3.0.3","components":{"securitySchemes":{"BearerAuth":{"type":"http"}}},
            "security":[{"BearerAuth":[]}],"paths":{"/users/{id}":{"get":{"operationId":"getUser","parameters":[{"name":"id","in":"path","required":true}],"responses":{"200":{}}}}}});
        let (format, ops, schemes) = document("api.yml", &doc).unwrap();
        assert_eq!(format, "openapi");
        assert_eq!(schemes, vec!["BearerAuth"]);
        assert_eq!(ops[0]["security"][0], "BearerAuth");
        assert_eq!(ops[0]["inputs"][0]["name"], "id");
        assert_eq!(route_key("/users/<user_id>"), route_key("/users/{id}"));
    }
    #[test]
    fn graphql_and_proto_operations_are_discovered() {
        assert_eq!(
            text_spec(
                "schema.graphql",
                "type Query {\n  user(id: ID!): User\n}\n",
                "graphql"
            )
            .len(),
            1
        );
        assert_eq!(
            text_spec(
                "svc.proto",
                "service Users {\n rpc GetUser(GetUserRequest) returns (User);\n}\n",
                "protobuf"
            )
            .len(),
            1
        );
    }
    #[test]
    fn graphql_custom_roots_and_extensions_are_discovered() {
        let body = "schema {\n query: RootQuery\n mutation: RootMutation\n}\ntype RootQuery {\n user(id: ID!): User\n}\nextend type RootMutation {\n update(id: ID!): User\n}\n";
        let ops = text_spec("schema.graphql", body, "graphql");
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0]["method"], "QUERY");
        assert_eq!(ops[1]["method"], "MUTATION");
    }
    #[test]
    fn asyncapi_three_operations_use_channel_addresses() {
        let doc = json!({"asyncapi":"3.0.0","channels":{"userEvents":{"address":"users/{id}/events"}},
            "operations":{"sendUserEvent":{"action":"send","channel":{"$ref":"#/channels/userEvents"}}}});
        let (_, ops, _) = document("asyncapi.yaml", &doc).unwrap();
        assert_eq!(ops[0]["method"], "SEND");
        assert_eq!(ops[0]["path"], "users/{id}/events");
        assert_eq!(ops[0]["operation_id"], "sendUserEvent");
    }
    #[test]
    fn postman_auth_inherits_from_collection() {
        let doc = json!({"info":{"schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "auth":{"type":"bearer"},"item":[{"name":"Get user","request":{"method":"GET","url":{"raw":"https://api.example/users"}}} ]});
        let (_, ops, _) = document("collection.json", &doc).unwrap();
        assert_eq!(ops[0]["auth_declaration"], "inherited");
        assert_eq!(ops[0]["security"][0], "bearer");
    }
    #[test]
    fn openrpc_methods_are_discovered() {
        let doc = json!({"openrpc":"1.3.2","methods":[{"name":"getUser","params":[{"name":"id","required":true}]}]});
        let (_, ops, _) = document("api.json", &doc).unwrap();
        assert_eq!(ops[0]["method"], "RPC");
        assert_eq!(ops[0]["path"], "getUser");
    }
    #[test]
    fn multiple_code_routes_are_marked_ambiguous() {
        let mut specs =
            json!({"operations":[{"format":"openapi","method":"GET","path":"/users/{id}"}]});
        let threat = json!({"entry_points":[{"id":"T-1","route":"/users/:id"},{"id":"T-2","route":"/users/<id>"}]});
        compare(&mut specs, &threat);
        assert_eq!(
            specs["operations"][0]["match_state"],
            "ambiguous_route_shape_match"
        );
    }
    #[test]
    fn observed_method_disambiguates_routes_without_claiming_unknown_methods() {
        let mut specs = json!({"operations":[{"format":"openapi","method":"GET","path":"/Users/{id}"},
            {"format":"openapi","method":"DELETE","path":"/Users/{id}"}]});
        let threat = json!({"entry_points":[
            {"id":"T-get","route":"/Users/:id","http_methods":["GET"]},
            {"id":"T-post","route":"/Users/:id","http_methods":["POST"]},
            {"id":"T-other-case","route":"/users/:id","http_methods":["DELETE"]}]});
        compare(&mut specs, &threat);
        assert_eq!(
            specs["operations"][0]["matched_code_entries"],
            json!(["T-get"])
        );
        assert_eq!(
            specs["operations"][0]["method_assessment"],
            "route_syntax_match"
        );
        assert_eq!(
            specs["operations"][1]["match_state"],
            "observed_method_mismatch"
        );
        assert_eq!(specs["operations"][1]["matched_code_entries"], json!([]));
    }
    #[test]
    fn discovers_additional_contract_formats_without_treating_any_xml_as_wsdl() {
        let dir =
            std::env::temp_dir().join(format!("cyberplexity-api-spec-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("service.xml"),
            "<wsdl:definitions xmlns:wsdl=\"http://schemas.xmlsoap.org/wsdl/\"/>",
        )
        .unwrap();
        fs::write(
            dir.join("unrelated.xml"),
            "<configuration><name>test</name></configuration>",
        )
        .unwrap();
        fs::write(dir.join("main.tsp"), "@service namespace Example;").unwrap();
        fs::write(dir.join("api.apib"), "FORMAT: 1A\n# Example API").unwrap();
        fs::write(
            dir.join("service.thrift"),
            "service Example { void ping() }",
        )
        .unwrap();
        let result = discover(&dir);
        let files = result["files"].as_array().unwrap();
        assert_eq!(files.len(), 4);
        for format in ["wsdl", "typespec", "api_blueprint", "thrift"] {
            assert!(files
                .iter()
                .any(|file| file["format"] == format && file["parse_state"] == "detected_only"));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
