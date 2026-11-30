//! Manifest → command generation. The CLI holds ZERO per-route
//! knowledge: it fetches `/api/_manifest` (OpenAPI 3.1) and builds its command
//! tree at runtime, so a newly-registered route becomes a command with no CLI
//! code change.
//!
//! The manifest is DATA. We read only its declared structure (paths, operations,
//! parameters, schemas) to shape commands and coerce flag values; nothing in it
//! is ever executed, and requests only ever go to the configured AuthProxy origin.

use crate::error::AppError;
use crate::json::{num_from_f64, Json};
use crate::urlenc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagType {
    String,
    Number,
    Integer,
    Boolean,
    Array,
}

impl FlagType {
    pub fn label(&self) -> &'static str {
        match self {
            FlagType::String => "string",
            FlagType::Number => "number",
            FlagType::Integer => "integer",
            FlagType::Boolean => "boolean",
            FlagType::Array => "array",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    Path,
    Query,
    Body,
}

#[derive(Debug, Clone)]
pub struct Flag {
    /// CLI flag name (kebab-case), e.g. `backend-url`.
    pub name: String,
    /// Where the value goes in the request.
    pub location: Location,
    /// Original schema property name, e.g. `backendUrl`.
    pub property: String,
    pub flag_type: FlagType,
    /// Element type when `flag_type == Array`.
    pub items_type: Option<FlagType>,
    pub required: bool,
    pub description: Option<String>,
    pub enum_values: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct Command {
    pub operation_id: String,
    pub group: String,
    pub action: String,
    /// `"<group> <action>"`, the invocation name.
    pub name: String,
    pub method: String,
    /// OpenAPI path template, e.g. `/api/{org}/sites/{slug}/backend`.
    pub path_template: String,
    pub summary: String,
    #[allow(dead_code)]
    pub description: Option<String>,
    /// OAuth scope the operation requires (e.g. `dashboard:write`).
    pub scope: Option<String>,
    pub flags: Vec<Flag>,
}

/// camelCase / snake_case → kebab-case flag name.
pub fn to_kebab(s: &str) -> String {
    // Pass 1: '_' → '-'.
    let p1: String = s.chars().map(|c| if c == '_' { '-' } else { c }).collect();
    // Pass 2: insert '-' between [a-z0-9] and [A-Z] (non-overlapping).
    let b2: Vec<char> = p1.chars().collect();
    let mut p2 = String::new();
    let mut i = 0;
    while i < b2.len() {
        let c = b2[i];
        if i + 1 < b2.len()
            && (c.is_ascii_lowercase() || c.is_ascii_digit())
            && b2[i + 1].is_ascii_uppercase()
        {
            p2.push(c);
            p2.push('-');
            p2.push(b2[i + 1]);
            i += 2;
        } else {
            p2.push(c);
            i += 1;
        }
    }
    // Pass 3: insert '-' inside [A-Z][A-Z][a-z] (keep all three), non-overlapping.
    let b3: Vec<char> = p2.chars().collect();
    let mut p3 = String::new();
    let mut i = 0;
    while i < b3.len() {
        if i + 2 < b3.len()
            && b3[i].is_ascii_uppercase()
            && b3[i + 1].is_ascii_uppercase()
            && b3[i + 2].is_ascii_lowercase()
        {
            p3.push(b3[i]);
            p3.push('-');
            p3.push(b3[i + 1]);
            p3.push(b3[i + 2]);
            i += 3;
        } else {
            p3.push(b3[i]);
            i += 1;
        }
    }
    p3.to_ascii_lowercase()
}

/// `sites_update_backend` → ("sites", "update-backend").
pub fn split_operation_id(operation_id: &str) -> (String, String) {
    match operation_id.find('_') {
        None => (operation_id.to_string(), String::new()),
        Some(idx) => {
            let group = operation_id[..idx].to_string();
            let action = operation_id[idx + 1..].replace('_', "-");
            (group, action)
        }
    }
}

fn schema_type(schema: &Json) -> FlagType {
    let raw = match schema.get("type") {
        Some(Json::Arr(a)) => a.iter().find_map(|x| x.as_str().filter(|&s| s != "null")),
        Some(Json::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    match raw {
        Some("number") => FlagType::Number,
        Some("integer") => FlagType::Integer,
        Some("boolean") => FlagType::Boolean,
        Some("array") => FlagType::Array,
        _ => FlagType::String,
    }
}

fn enum_of(schema: &Json) -> Option<Vec<String>> {
    match schema.get("enum") {
        Some(Json::Arr(a)) => {
            let v: Vec<String> = a
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            Some(v)
        }
        _ => None,
    }
}

fn flag_from_schema(property: &str, schema: &Json, location: Location, required: bool) -> Flag {
    let flag_type = schema_type(schema);
    let mut flag = Flag {
        name: to_kebab(property),
        location,
        property: property.to_string(),
        flag_type,
        items_type: None,
        required,
        description: None,
        enum_values: None,
    };
    if flag_type == FlagType::Array {
        if let Some(items) = schema.get("items") {
            if items.is_object() {
                flag.items_type = Some(schema_type(items));
                if let Some(e) = enum_of(items) {
                    flag.enum_values = Some(e);
                }
            }
        }
    }
    if let Some(e) = enum_of(schema) {
        flag.enum_values = Some(e);
    }
    if let Some(d) = schema.get_str("description") {
        flag.description = Some(d.to_string());
    }
    flag
}

/// A server-relative OpenAPI path of safe characters (incl. `{param}` segments):
/// `^/[A-Za-z0-9._~{}\-/]*$`, and not starting with `//`.
fn is_safe_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    path.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '{' | '}' | '-' | '/'))
}

fn request_body_schema(op: &Json) -> Option<&Json> {
    let rb = op.get("requestBody")?;
    let content = rb.get("content")?;
    let json = content.get("application/json")?;
    let schema = json.get("schema")?;
    if schema.is_object() {
        Some(schema)
    } else {
        None
    }
}

fn scope_of(op: &Json) -> Option<String> {
    let security = op.get("security")?.as_array()?;
    for req in security {
        if let Json::Obj(o) = req {
            for (_, scopes) in o {
                if let Json::Arr(a) = scopes {
                    if let Some(first) = a.first().and_then(Json::as_str) {
                        return Some(first.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Parse an OpenAPI document into a flat, sorted list of commands.
pub fn build_commands(doc: &Json) -> Result<Vec<Command>, AppError> {
    let paths = match doc.get("paths") {
        Some(p) if p.is_object() => p,
        _ => {
            return Err(AppError::Generic(
                "Manifest is not a valid OpenAPI document (no `paths`).".into(),
            ))
        }
    };
    let mut commands: Vec<Command> = Vec::new();

    for (path_template, path_item) in paths.as_object().unwrap() {
        if !path_item.is_object() {
            continue;
        }
        // SECURITY (review M2): the path comes from the manifest (data). Only
        // accept a single-leading-slash, server-relative path of safe characters.
        if !is_safe_path(path_template) {
            continue;
        }
        for method in ["get", "post", "patch", "put", "delete"] {
            let op = match path_item.get(method) {
                Some(o) if o.is_object() => o,
                _ => continue,
            };
            let operation_id = match op.get_str("operationId") {
                Some(id) => id.to_string(),
                None => continue,
            };

            let mut flags: Vec<Flag> = Vec::new();
            let mut seen: Vec<String> = Vec::new();

            // Path + query parameters.
            if let Some(Json::Arr(params)) = op.get("parameters") {
                for p in params {
                    let name = match p.get_str("name") {
                        Some(n) => n,
                        None => continue,
                    };
                    let loc = match p.get_str("in") {
                        Some("path") => Location::Path,
                        Some("query") => Location::Query,
                        _ => continue,
                    };
                    let empty = Json::Obj(vec![]);
                    let schema = match p.get("schema") {
                        Some(s) if s.is_object() => s,
                        _ => &empty,
                    };
                    let required = p.get("required").and_then(Json::as_bool).unwrap_or(false)
                        || loc == Location::Path;
                    let flag = flag_from_schema(name, schema, loc, required);
                    if !seen.iter().any(|s| s == &flag.name) {
                        seen.push(flag.name.clone());
                        flags.push(flag);
                    }
                }
            }

            // Request body (application/json object).
            if let Some(body_schema) = request_body_schema(op) {
                if let Some(Json::Obj(props)) = body_schema.get("properties") {
                    let required_set: Vec<String> = match body_schema.get("required") {
                        Some(Json::Arr(a)) => a
                            .iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect(),
                        _ => Vec::new(),
                    };
                    for (prop, s_raw) in props {
                        let empty = Json::Obj(vec![]);
                        let s = if s_raw.is_object() { s_raw } else { &empty };
                        let flag = flag_from_schema(
                            prop,
                            s,
                            Location::Body,
                            required_set.iter().any(|r| r == prop),
                        );
                        if !seen.iter().any(|x| x == &flag.name) {
                            seen.push(flag.name.clone());
                            flags.push(flag);
                        }
                    }
                }
            }

            let (group, action) = split_operation_id(&operation_id);
            let name = if action.is_empty() {
                group.clone()
            } else {
                format!("{} {}", group, action)
            };
            commands.push(Command {
                operation_id: operation_id.clone(),
                group,
                action,
                name,
                method: method.to_ascii_uppercase(),
                path_template: path_template.clone(),
                summary: op.get_str("summary").unwrap_or(&operation_id).to_string(),
                description: op.get_str("description").map(|s| s.to_string()),
                scope: scope_of(op),
                flags,
            });
        }
    }

    commands.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(commands)
}

// -- coercion + request building -------------------------------------------

fn coerce_scalar(flag: &Flag, ty: FlagType, raw: &str) -> Result<Json, AppError> {
    match ty {
        FlagType::Number | FlagType::Integer => {
            let trimmed = raw.trim();
            let n = trimmed.parse::<f64>().ok().filter(|f| f.is_finite());
            match n {
                Some(n) if ty != FlagType::Integer || n.fract() == 0.0 => Ok(num_from_f64(n)),
                _ => Err(AppError::Usage(format!(
                    "--{} must be {} (got \"{}\")",
                    flag.name,
                    if ty == FlagType::Integer {
                        "an integer"
                    } else {
                        "a number"
                    },
                    raw
                ))),
            }
        }
        FlagType::Boolean => match raw {
            "true" => Ok(Json::Bool(true)),
            "false" => Ok(Json::Bool(false)),
            _ => Err(AppError::Usage(format!(
                "--{} must be true or false (got \"{}\")",
                flag.name, raw
            ))),
        },
        _ => {
            if let Some(allowed) = &flag.enum_values {
                if !allowed.iter().any(|a| a == raw) {
                    return Err(AppError::Usage(format!(
                        "--{} must be one of: {} (got \"{}\")",
                        flag.name,
                        allowed.join(", "),
                        raw
                    )));
                }
            }
            Ok(Json::Str(raw.to_string()))
        }
    }
}

/// Coerce a flag's raw string occurrences into the typed JSON value it expects.
pub fn coerce_flag(flag: &Flag, occurrences: &[String]) -> Result<Json, AppError> {
    if flag.flag_type == FlagType::Array {
        // Accept repeated flags and/or comma-separated values.
        let mut parts: Vec<Json> = Vec::new();
        for o in occurrences {
            for piece in o.split(',') {
                let t = piece.trim();
                if !t.is_empty() {
                    parts.push(coerce_scalar(
                        flag,
                        flag.items_type.unwrap_or(FlagType::String),
                        t,
                    )?);
                }
            }
        }
        return Ok(Json::Arr(parts));
    }
    let last = occurrences
        .last()
        .ok_or_else(|| AppError::Usage(format!("--{} requires a value", flag.name)))?;
    coerce_scalar(flag, flag.flag_type, last)
}

#[derive(Debug, Clone, PartialEq)]
pub struct BuiltRequest {
    pub url: String,
    pub method: String,
    pub body: Option<Json>,
}

/// Build the concrete HTTP request for a command from parsed flag occurrences.
/// Pure (no network): splits values into path / query / body per the manifest,
/// substitutes path params, sends the body as JSON. Reports missing required
/// flags and unknown ones as `Usage` errors.
pub fn build_request(
    command: &Command,
    api_base: &str,
    values: &[(String, Vec<String>)],
) -> Result<BuiltRequest, AppError> {
    let known: Vec<&str> = command.flags.iter().map(|f| f.name.as_str()).collect();
    for (name, _) in values {
        if !known.iter().any(|k| k == name) {
            return Err(AppError::Usage(format!(
                "Unknown flag --{} for `{}`",
                name, command.name
            )));
        }
    }

    // SECURITY: the path is manifest data. It MUST be server-relative; an absolute
    // URL or `//host`/`@host` form could redirect the bearer to another origin.
    if !command.path_template.starts_with('/') || command.path_template.starts_with("//") {
        return Err(AppError::Usage(format!(
            "Manifest route path is not server-relative: {}",
            command.path_template
        )));
    }

    let value_of = |name: &str| -> Option<&Vec<String>> {
        values.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    };

    let mut path = command.path_template.clone();
    let mut query: Vec<(String, String)> = Vec::new();
    let mut body: Vec<(String, Json)> = Vec::new();

    for flag in &command.flags {
        let occ = value_of(&flag.name);
        let occ = match occ {
            Some(o) if !o.is_empty() => o,
            _ => {
                if flag.required {
                    return Err(AppError::Usage(format!(
                        "Missing required flag --{} for `{}`",
                        flag.name, command.name
                    )));
                }
                continue;
            }
        };
        let value = coerce_flag(flag, occ)?;

        match flag.location {
            Location::Path => {
                let sv = json_scalar_string(&value);
                if sv == "." || sv == ".." {
                    return Err(AppError::Usage(format!(
                        "--{} must not be \".\" or \"..\"",
                        flag.name
                    )));
                }
                path = path.replace(
                    &format!("{{{}}}", flag.property),
                    &urlenc::encode_uri_component(&sv),
                );
            }
            Location::Query => match value {
                Json::Arr(items) => {
                    for v in items {
                        query.push((flag.property.clone(), json_scalar_string(&v)));
                    }
                }
                other => query.push((flag.property.clone(), json_scalar_string(&other))),
            },
            Location::Body => {
                body.push((flag.property.clone(), value));
            }
        }
    }

    // Guard: every path placeholder must have been filled.
    if let Some(leftover) = find_placeholder(&path) {
        return Err(AppError::Usage(format!(
            "Missing required path parameter {{{}}} for `{}`",
            leftover, command.name
        )));
    }

    // Build the final URL from the FIXED configured origin (never a host from the
    // manifest) — defence in depth against host injection through `path`.
    let api_origin = urlenc::origin_of(api_base)
        .ok_or_else(|| AppError::Usage(format!("Invalid API base: {api_base}")))?;
    let mut url = format!("{}{}", api_origin, path);
    if !query.is_empty() {
        url.push('?');
        url.push_str(&urlenc::form_encode(&query));
    }
    // Re-assert the origin is unchanged.
    if urlenc::origin_of(&url).as_deref() != Some(api_origin.as_str()) {
        return Err(AppError::Usage(
            "Refusing to send a request to a non-AuthProxy origin.".to_string(),
        ));
    }

    Ok(BuiltRequest {
        url,
        method: command.method.clone(),
        body: if body.is_empty() {
            None
        } else {
            Some(Json::Obj(body))
        },
    })
}

fn json_scalar_string(v: &Json) -> String {
    match v {
        Json::Str(s) => s.clone(),
        Json::Num(n) => n.clone(),
        Json::Bool(b) => b.to_string(),
        Json::Null => "null".to_string(),
        other => other.to_compact(),
    }
}

fn find_placeholder(path: &str) -> Option<String> {
    let start = path.find('{')?;
    let rest = &path[start + 1..];
    let end = rest.find('}')?;
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::sample_manifest;

    const API: &str = "https://dash.authproxy.app";

    fn by_name<'a>(cmds: &'a [Command], name: &str) -> &'a Command {
        cmds.iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no command {name}"))
    }

    fn vals(pairs: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
        pairs
            .iter()
            .map(|(k, vs)| (k.to_string(), vs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    #[test]
    fn kebab_and_split() {
        assert_eq!(to_kebab("backendUrl"), "backend-url");
        assert_eq!(to_kebab("allowedProviders"), "allowed-providers");
        assert_eq!(to_kebab("startTime"), "start-time");
        assert_eq!(to_kebab("org"), "org");
        assert_eq!(
            split_operation_id("sites_update_backend"),
            ("sites".into(), "update-backend".into())
        );
        assert_eq!(
            split_operation_id("orgs_list"),
            ("orgs".into(), "list".into())
        );
        assert_eq!(
            split_operation_id("manifest_get"),
            ("manifest".into(), "get".into())
        );
    }

    #[test]
    fn derives_one_command_per_operation() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        let mut names: Vec<&str> = cmds.iter().map(|c| c.name.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "manifest get",
                "orgs list",
                "site access-logs",
                "sites create",
                "sites list",
                "sites update-backend",
            ]
        );
    }

    #[test]
    fn path_params_are_required_flags() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        let list = by_name(&cmds, "sites list");
        let org = list.flags.iter().find(|f| f.name == "org").unwrap();
        assert_eq!(org.location, Location::Path);
        assert!(org.required);
        assert_eq!(org.flag_type, FlagType::String);
        assert_eq!(list.method, "GET");
    }

    #[test]
    fn body_fields_become_flags_with_required_set() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        let create = by_name(&cmds, "sites create");
        let mut names: Vec<&str> = create.flags.iter().map(|f| f.name.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "allowed-providers",
                "backend-url",
                "name",
                "org",
                "site-type",
                "slug"
            ]
        );
        assert!(
            create
                .flags
                .iter()
                .find(|f| f.name == "name")
                .unwrap()
                .required
        );
        assert!(
            create
                .flags
                .iter()
                .find(|f| f.name == "backend-url")
                .unwrap()
                .required
        );
        assert!(
            !create
                .flags
                .iter()
                .find(|f| f.name == "site-type")
                .unwrap()
                .required
        );
        let providers = create
            .flags
            .iter()
            .find(|f| f.name == "allowed-providers")
            .unwrap();
        assert_eq!(providers.flag_type, FlagType::Array);
        assert_eq!(providers.items_type, Some(FlagType::String));
        assert_eq!(
            providers.enum_values.as_ref().unwrap(),
            &vec!["google", "github", "microsoft"]
        );
    }

    #[test]
    fn captures_scope() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        assert_eq!(
            by_name(&cmds, "sites list").scope.as_deref(),
            Some("dashboard:read")
        );
        assert_eq!(
            by_name(&cmds, "sites create").scope.as_deref(),
            Some("dashboard:write")
        );
    }

    #[test]
    fn query_params_optional() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        let logs = by_name(&cmds, "site access-logs");
        let limit = logs.flags.iter().find(|f| f.name == "limit").unwrap();
        assert_eq!(limit.location, Location::Query);
        assert!(!limit.required);
        assert_eq!(limit.flag_type, FlagType::Integer);
        let status = logs.flags.iter().find(|f| f.name == "status").unwrap();
        assert_eq!(
            status.enum_values.as_ref().unwrap(),
            &vec!["allowed", "blocked"]
        );
    }

    #[test]
    fn rejects_non_openapi() {
        let err = build_commands(&Json::Obj(vec![])).unwrap_err();
        assert!(format!("{err}").contains("not a valid OpenAPI"));
    }

    #[test]
    fn coerce_integers_and_arrays_and_enums() {
        let int = Flag {
            name: "limit".into(),
            location: Location::Query,
            property: "limit".into(),
            flag_type: FlagType::Integer,
            items_type: None,
            required: false,
            description: None,
            enum_values: None,
        };
        assert_eq!(
            coerce_flag(&int, &["25".into()]).unwrap(),
            Json::Num("25".into())
        );
        assert!(coerce_flag(&int, &["x".into()]).is_err());
        assert!(coerce_flag(&int, &["2.5".into()]).is_err());

        let arr = Flag {
            name: "allowed-emails".into(),
            location: Location::Body,
            property: "allowedEmails".into(),
            flag_type: FlagType::Array,
            items_type: Some(FlagType::String),
            required: false,
            description: None,
            enum_values: None,
        };
        let got = coerce_flag(&arr, &["a@x.com,b@x.com".into(), "c@x.com".into()]).unwrap();
        assert_eq!(
            got,
            Json::Arr(vec![
                Json::Str("a@x.com".into()),
                Json::Str("b@x.com".into()),
                Json::Str("c@x.com".into())
            ])
        );

        let en = Flag {
            name: "status".into(),
            location: Location::Query,
            property: "status".into(),
            flag_type: FlagType::String,
            items_type: None,
            required: false,
            description: None,
            enum_values: Some(vec!["allowed".into(), "blocked".into()]),
        };
        assert_eq!(
            coerce_flag(&en, &["allowed".into()]).unwrap(),
            Json::Str("allowed".into())
        );
        assert!(coerce_flag(&en, &["nope".into()]).is_err());
    }

    #[test]
    fn builds_requests() {
        let cmds = build_commands(&sample_manifest()).unwrap();

        let req = build_request(
            by_name(&cmds, "sites list"),
            API,
            &vals(&[("org", &["acme"])]),
        )
        .unwrap();
        assert_eq!(req.url, format!("{API}/api/acme/sites"));
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, None);

        let req = build_request(
            by_name(&cmds, "sites create"),
            API,
            &vals(&[
                ("org", &["acme"]),
                ("name", &["Blog"]),
                ("slug", &["blog"]),
                ("backend-url", &["https://blog.internal"]),
            ]),
        )
        .unwrap();
        assert_eq!(req.url, format!("{API}/api/acme/sites"));
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.body.unwrap(),
            Json::Obj(vec![
                ("name".into(), Json::Str("Blog".into())),
                ("slug".into(), Json::Str("blog".into())),
                (
                    "backendUrl".into(),
                    Json::Str("https://blog.internal".into())
                ),
            ])
        );

        let req = build_request(
            by_name(&cmds, "site access-logs"),
            API,
            &vals(&[
                ("org", &["acme"]),
                ("slug", &["blog"]),
                ("limit", &["10"]),
                ("status", &["blocked"]),
            ]),
        )
        .unwrap();
        assert_eq!(
            req.url,
            format!("{API}/api/acme/sites/blog/access-logs?limit=10&status=blocked")
        );
    }

    #[test]
    fn request_errors_and_guards() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        assert!(build_request(by_name(&cmds, "sites list"), API, &vals(&[]))
            .unwrap_err()
            .to_string()
            .contains("--org"));
        assert!(build_request(
            by_name(&cmds, "sites list"),
            API,
            &vals(&[("org", &["acme"]), ("bogus", &["x"])])
        )
        .unwrap_err()
        .to_string()
        .contains("Unknown flag --bogus"));

        // URL-encodes path params.
        let req = build_request(
            by_name(&cmds, "sites list"),
            API,
            &vals(&[("org", &["a/b"])]),
        )
        .unwrap();
        assert_eq!(req.url, format!("{API}/api/a%2Fb/sites"));

        // Rejects non-server-relative manifest paths.
        let mut evil = by_name(&cmds, "orgs list").clone();
        evil.path_template = "//evil.com/api/orgs".into();
        evil.flags = vec![];
        assert!(build_request(&evil, API, &vals(&[]))
            .unwrap_err()
            .to_string()
            .contains("not server-relative"));

        let mut evil2 = by_name(&cmds, "orgs list").clone();
        evil2.path_template = "https://evil.com/x".into();
        evil2.flags = vec![];
        assert!(build_request(&evil2, API, &vals(&[]))
            .unwrap_err()
            .to_string()
            .contains("not server-relative"));
    }
}
