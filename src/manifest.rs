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
    /// An object or a list of objects, given as JSON text ([`json_flag`]).
    Json,
}

impl FlagType {
    pub fn label(&self) -> &'static str {
        match self {
            FlagType::String => "string",
            FlagType::Number => "number",
            FlagType::Integer => "integer",
            FlagType::Boolean => "boolean",
            FlagType::Array => "array",
            FlagType::Json => "json",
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
    /// The API takes `null` here: no value at all (no limit, any host, the default…).
    pub nullable: bool,
    /// What the API takes when the flag is left out, when its document says so (one plain value, or a list of texts).
    pub default: Option<String>,
    /// `Json` flags: what the JSON has to be.
    pub shape: Option<JsonShape>,
    /// A value for the help's example, as typed (before quoting): the API document's own, else one made from the schema of
    /// a `Json` flag.
    pub example: Option<String>,
    /// The example shows this flag: it is required, or the API document gives it a value.
    pub in_example: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonShape {
    /// A list of objects, else one object.
    pub list: bool,
    /// The keys of the object, the required ones first.
    pub keys: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Command {
    pub operation_id: String,
    /// The resource group, one kebab-case token: `sites`, `access-policies`.
    pub group: String,
    /// The subcommand inside the group, one kebab-case token: `list`, `update-backend`.
    pub action: String,
    /// `"<group> <action>"`, the invocation name.
    pub name: String,
    /// The pre-0.3 invocation name (`"identity providers-list"`), still accepted as a hidden,
    /// deprecated alias. Equal to `name` when the naming did not change.
    pub legacy_name: String,
    pub method: String,
    /// OpenAPI path template, e.g. `/api/{org}/sites/{slug}/backend`.
    pub path_template: String,
    pub summary: String,
    pub description: Option<String>,
    /// OAuth scope the operation requires (e.g. `dashboard:write`).
    pub scope: Option<String>,
    /// The operation's `externalDocs.url`, when it is an https URL.
    pub docs_url: Option<String>,
    /// The API wants a body, even an empty one.
    pub needs_body: bool,
    /// `x-output`: the parts of the answer the command is about, as dotted paths (`output::View`).
    pub about: Vec<String>,
    pub flags: Vec<Flag>,
}

impl Command {
    /// The longest of `summary` / `description`: the full prose for `<cmd> --help`.
    /// (The AuthProxy manifest puts the full text in `summary` and a short title in
    /// `description`; other OpenAPI documents do the opposite, so pick by length.)
    pub fn long_text(&self) -> &str {
        match &self.description {
            Some(d) if d.trim().len() > self.summary.trim().len() => d.trim(),
            _ => self.summary.trim(),
        }
    }

    /// The short title (`"List sites"`), when the operation has one besides its full text.
    pub fn title(&self) -> Option<&str> {
        let d = self.description.as_deref()?.trim();
        let s = self.summary.trim();
        let short = if d.len() <= s.len() { d } else { s };
        if short.is_empty() || short == self.long_text() {
            None
        } else {
            Some(short)
        }
    }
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

/// The pre-0.3 split, kept to recognise the deprecated command names:
/// `sites_update_backend` → ("sites", "update-backend"),
/// `identity_providers_list` → ("identity", "providers-list").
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

/// A token that reads as a plural noun: `sites`, `providers`, `policies`, `docs` (but not
/// `access` or `address`).
fn is_plural(token: &str) -> bool {
    token.len() > 1 && token.ends_with('s') && !token.ends_with("ss")
}

/// Derive the `(group, action)` of an operation from its operationId, generically (no table):
///
/// 1. A singular first token folds into its plural when the manifest has that plural group
///    (`site_stats` → `sites`, `org_audit_log_list` → `orgs`), so a resource has one group.
/// 2. The group runs up to the first plural noun, which names the resource:
///    `identity_providers_list` → `identity-providers` + `list`,
///    `rate_limit_policies_get` → `rate-limit-policies` + `get`.
///    The last token is always left for the action.
/// 3. With no plural noun the group is the first token: `manifest_get` → `manifest` + `get`.
///
/// `first_tokens` holds the first `_` token of every operationId in the manifest (for rule 1).
/// The result depends only on the operation itself and the set of group names, so adding an
/// unrelated route never renames an existing command.
pub fn derive_group_action(operation_id: &str, first_tokens: &[&str]) -> (String, String) {
    let mut tokens: Vec<String> = operation_id
        .split('_')
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    if tokens.is_empty() {
        return (operation_id.to_string(), String::new());
    }
    if tokens.len() == 1 {
        return (tokens.remove(0), String::new());
    }
    let plural = format!("{}s", tokens[0]);
    if !is_plural(&tokens[0]) && first_tokens.contains(&plural.as_str()) {
        tokens[0] = plural;
    }
    let last_group_token = tokens[..tokens.len() - 1]
        .iter()
        .position(|t| is_plural(t))
        .unwrap_or(0);
    (
        tokens[..=last_group_token].join("-"),
        tokens[last_group_token + 1..].join("-"),
    )
}

/// The group and action when the operation carries an OpenAPI tag: the first tag names the
/// group (`"Access policies"` → `access-policies`), and the action is the operationId without
/// that group's prefix. Returns `None` when there is no usable tag.
fn tagged_group_action(op: &Json, operation_id: &str) -> Option<(String, String)> {
    let tag = op.get("tags")?.as_array()?.first()?.as_str()?;
    let group: String = tag
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if group.is_empty() {
        return None;
    }
    let id = operation_id.replace('_', "-");
    let action = id
        .strip_prefix(&format!("{group}-"))
        .unwrap_or(&id)
        .to_string();
    Some((group, action))
}

fn join_name(group: &str, action: &str) -> String {
    if action.is_empty() {
        group.to_string()
    } else {
        format!("{group} {action}")
    }
}

/// What a value looks like when it isn't `null`, and whether it may be. A field that may be null, or that has several
/// forms, is written `anyOf` / `oneOf`: the first form that isn't null shapes the flag.
fn unwrap_schema(schema: &Json) -> (&Json, bool) {
    let mut nullable = matches!(schema.get("type"), Some(Json::Arr(a)) if a.iter().any(|t| t.as_str() == Some("null")));
    if schema.get("type").is_some() {
        return (schema, nullable);
    }
    let Some(forms) = ["anyOf", "oneOf"]
        .iter()
        .find_map(|k| schema.get(k).and_then(Json::as_array))
    else {
        return (schema, false);
    };
    let is_null = |f: &Json| f.get_str("type") == Some("null");
    nullable |= forms.iter().any(is_null);
    match forms.iter().find(|f| !is_null(f)) {
        Some(form) => {
            let (inner, inner_nullable) = unwrap_schema(form);
            (inner, nullable || inner_nullable)
        }
        None => (schema, nullable),
    }
}

/// Every form a value can take, except null.
fn forms(schema: &Json) -> Vec<&Json> {
    if schema.get("type").is_none() {
        for k in ["anyOf", "oneOf"] {
            if let Some(list) = schema.get(k).and_then(Json::as_array) {
                return list
                    .iter()
                    .filter(|f| f.get_str("type") != Some("null"))
                    .flat_map(forms)
                    .collect();
            }
        }
    }
    vec![schema]
}

fn is_type(schema: &Json, name: &str) -> bool {
    match schema.get("type") {
        Some(Json::Str(s)) => s == name,
        Some(Json::Arr(a)) => a.iter().any(|t| t.as_str() == Some(name)),
        _ => false,
    }
}

fn strings<'a>(schema: &'a Json, key: &str) -> Vec<&'a str> {
    let list = schema.get(key).and_then(Json::as_array).unwrap_or(&[]);
    list.iter().filter_map(Json::as_str).collect()
}

/// The shape of a value that only JSON text can give: an object, or a list whose items are always objects. A list whose
/// items can also be texts stays a list of texts.
fn json_shape(schema: &Json) -> Option<JsonShape> {
    let all = forms(schema);
    let list = all.iter().any(|f| is_type(f, "array"));
    let objects: Vec<&Json> = if list {
        all.iter()
            .filter_map(|f| f.get("items"))
            .flat_map(forms)
            .collect()
    } else {
        all
    };
    if objects.is_empty() || !objects.iter().all(|o| is_type(o, "object")) {
        return None;
    }
    let mut keys: Vec<String> = Vec::new();
    let required = objects.iter().flat_map(|o| strings(o, "required"));
    let others = objects.iter().flat_map(|o| match o.get("properties") {
        Some(Json::Obj(p)) => p.iter().map(|(k, _)| k.as_str()).collect(),
        _ => Vec::new(),
    });
    for k in required.chain(others) {
        if !keys.iter().any(|x| x == k) {
            keys.push(k.to_string());
        }
    }
    Some(JsonShape { list, keys })
}

/// A small value of this shape: the required keys, else the first one.
fn sample(schema: &Json) -> Json {
    let all = forms(schema);
    let s = all.first().copied().unwrap_or(schema);
    if let Some(v) = s.get("const") {
        return v.clone();
    }
    if let Some(v) = strings(s, "enum").first() {
        return Json::Str(v.to_string());
    }
    if is_type(s, "object") {
        let required = strings(s, "required");
        let Some(Json::Obj(props)) = s.get("properties") else {
            return Json::Obj(Vec::new());
        };
        return Json::Obj(
            props
                .iter()
                .enumerate()
                .filter(|(i, (k, _))| {
                    required.contains(&k.as_str()) || (required.is_empty() && *i == 0)
                })
                .map(|(_, (k, v))| (k.clone(), sample(v)))
                .collect(),
        );
    }
    if is_type(s, "array") {
        return Json::Arr(s.get("items").map(sample).into_iter().collect());
    }
    if is_type(s, "integer") || is_type(s, "number") {
        return s.get("minimum").cloned().unwrap_or(num_from_f64(1.0));
    }
    if is_type(s, "boolean") {
        return Json::Bool(true);
    }
    Json::Str("…".to_string())
}

/// The properties of a request body, with which are required. A body that has several forms (`{method: "none"}`, or
/// `{method: "shared_secret", rotate, config}`) gives the flags of all of them: a flag is required when every form
/// requires it, and the values that tell the forms apart become its choices.
fn body_properties(schema: &Json) -> Vec<(String, Json, bool)> {
    let bodies = forms(schema);
    let mut out: Vec<(String, Json, bool)> = Vec::new();
    for body in &bodies {
        let Some(Json::Obj(props)) = body.get("properties") else {
            continue;
        };
        for (name, _) in props {
            if out.iter().any(|(n, _, _)| n == name) {
                continue;
            }
            let found: Vec<&Json> = bodies
                .iter()
                .filter_map(|b| b.get("properties")?.get(name))
                .collect();
            let required = bodies
                .iter()
                .all(|b| strings(b, "required").contains(&name.as_str()));
            let choices: Vec<&Json> = found.iter().filter_map(|p| p.get("const")).collect();
            let schema = match found.as_slice() {
                [one] => (*one).clone(),
                _ if choices.len() == found.len() => Json::Obj(vec![
                    ("type".into(), Json::Str("string".into())),
                    (
                        "enum".into(),
                        Json::Arr(choices.into_iter().cloned().collect()),
                    ),
                ]),
                several => Json::Obj(vec![(
                    "anyOf".into(),
                    Json::Arr(several.iter().map(|s| (*s).clone()).collect()),
                )]),
            };
            out.push((name.clone(), schema, required));
        }
    }
    out
}

/// A value of the API document's example, as a person types it.
fn typed(value: &Json) -> String {
    match value {
        Json::Arr(items) if items.iter().all(|i| i.as_str().is_some()) => {
            let texts: Vec<&str> = items.iter().filter_map(Json::as_str).collect();
            texts.join(",")
        }
        Json::Arr(_) | Json::Obj(_) => value.to_compact(),
        other => json_scalar_string(other),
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

/// A schema's `default`, when it is one plain value or a list of texts, as typed.
fn default_of(schema: &Json) -> Option<String> {
    match schema.get("default")? {
        Json::Str(s) if !s.is_empty() => Some(s.clone()),
        v @ (Json::Bool(_) | Json::Num(_)) => Some(v.to_compact()),
        Json::Arr(items) if !items.is_empty() => {
            let texts: Option<Vec<&str>> = items.iter().map(Json::as_str).collect();
            texts.map(|t| t.join(","))
        }
        _ => None,
    }
}

fn flag_from_schema(property: &str, schema: &Json, location: Location, required: bool) -> Flag {
    let outer = schema;
    let (schema, nullable) = unwrap_schema(outer);
    let shape = json_shape(outer);
    let flag_type = match shape {
        Some(_) => FlagType::Json,
        None => schema_type(schema),
    };
    let mut flag = Flag {
        name: to_kebab(property),
        location,
        property: property.to_string(),
        flag_type,
        items_type: None,
        required,
        description: None,
        enum_values: None,
        // Only a JSON body can hold a null.
        nullable: nullable && location == Location::Body,
        default: default_of(outer).or_else(|| default_of(schema)),
        example: shape.is_some().then(|| sample(outer).to_compact()),
        in_example: required,
        shape,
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
    if let Some(d) = outer
        .get_str("description")
        .or_else(|| schema.get_str("description"))
    {
        flag.description = Some(d.to_string());
    } else if let Some(items) = schema.get("items") {
        // A list of texts that says how to write one (`<hash>:<tool>`).
        let text = forms(items).into_iter().find(|f| is_type(f, "string"));
        flag.description = text
            .and_then(|t| t.get_str("description"))
            .map(str::to_string);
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

fn request_body(op: &Json) -> Option<&Json> {
    op.get("requestBody")?
        .get("content")?
        .get("application/json")
}

fn request_body_schema(op: &Json) -> Option<&Json> {
    let json = request_body(op)?;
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

    // Every operationId's first `_` token (for the singular → plural group fold).
    let mut first_tokens: Vec<String> = Vec::new();
    for (_, path_item) in paths.as_object().unwrap() {
        for method in ["get", "post", "patch", "put", "delete"] {
            if let Some(id) = path_item
                .get(method)
                .and_then(|op| op.get_str("operationId"))
            {
                let first = id.split('_').next().unwrap_or(id).to_string();
                if !first_tokens.contains(&first) {
                    first_tokens.push(first);
                }
            }
        }
    }
    let first_tokens: Vec<&str> = first_tokens.iter().map(String::as_str).collect();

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
                let example = request_body(op).and_then(|b| b.get("example"));
                for (prop, schema, required) in body_properties(body_schema) {
                    let mut flag = flag_from_schema(&prop, &schema, Location::Body, required);
                    if let Some(v) = example.and_then(|e| e.get(&prop)) {
                        flag.example = Some(typed(v));
                        flag.in_example = true;
                    }
                    if !seen.iter().any(|x| x == &flag.name) {
                        seen.push(flag.name.clone());
                        flags.push(flag);
                    }
                }
            }

            let (group, action) = tagged_group_action(op, &operation_id)
                .unwrap_or_else(|| derive_group_action(&operation_id, &first_tokens));
            let (legacy_group, legacy_action) = split_operation_id(&operation_id);
            let docs_url = op
                .get("externalDocs")
                .and_then(|d| d.get_str("url"))
                .filter(|u| u.starts_with("https://"))
                .map(str::to_string);
            commands.push(Command {
                operation_id: operation_id.clone(),
                name: join_name(&group, &action),
                group,
                action,
                legacy_name: join_name(&legacy_group, &legacy_action),
                method: method.to_ascii_uppercase(),
                path_template: path_template.clone(),
                summary: op.get_str("summary").unwrap_or(&operation_id).to_string(),
                description: op.get_str("description").map(|s| s.to_string()),
                scope: scope_of(op),
                docs_url,
                needs_body: op
                    .get("requestBody")
                    .and_then(|b| b.get("required"))
                    .and_then(Json::as_bool)
                    == Some(true),
                about: op
                    .get("x-output")
                    .and_then(Json::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Json::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                flags,
            });
        }
    }

    commands.sort_by(|a, b| a.name.cmp(&b.name));
    // Two operations must never share a name: a later duplicate keeps its pre-0.3 name.
    let mut seen: Vec<String> = Vec::new();
    for c in commands.iter_mut() {
        if seen.contains(&c.name) {
            let (g, a) = split_operation_id(&c.operation_id);
            c.name = join_name(&g, &a);
            c.group = g;
            c.action = a;
        }
        seen.push(c.name.clone());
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
        FlagType::Json => json_value(flag, raw),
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

/// Where a `Json` flag's text comes from, when it isn't the argument itself.
#[derive(Debug, PartialEq)]
pub enum Source<'a> {
    /// `@rules.json`
    File(&'a str),
    /// `-`
    Stdin,
}

/// `@file` and `-`, for `Json` flags only: `@` starts an ordinary value elsewhere (`--domains @acme.com`). Called on the
/// command line's own arguments, never on anything the API sent.
pub fn json_source<'a>(flag: &Flag, raw: &'a str) -> Option<Source<'a>> {
    if flag.flag_type != FlagType::Json {
        return None;
    }
    match raw.strip_prefix('@') {
        Some(path) => Some(Source::File(path)),
        None => (raw == "-").then_some(Source::Stdin),
    }
}

/// JSON text, checked for its syntax and its outer shape. The API checks the rest.
fn json_value(flag: &Flag, raw: &str) -> Result<Json, AppError> {
    // Some Windows editors start a file with a byte order mark.
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let value = crate::json::parse_or_position(text).map_err(|at| {
        AppError::Usage(format!(
            "--{} is not valid JSON: {}\nNames and texts need double quotes. If your shell removes them, put the JSON in a file: --{} @file.json",
            flag.name,
            json_place(text, at),
            flag.name
        ))
    })?;
    let list = flag.shape.as_ref().is_some_and(|s| s.list);
    let ok = match &value {
        Json::Arr(items) => list && items.iter().all(Json::is_object),
        other => !list && other.is_object(),
    };
    if !ok {
        return Err(AppError::Usage(format!(
            "--{} takes {}, for example {}",
            flag.name,
            if list {
                "a JSON list of objects"
            } else {
                "a JSON object"
            },
            flag.example.as_deref().unwrap_or("{}")
        )));
    }
    Ok(value)
}

/// `line 2, column 9, near `emails: […``
fn json_place(text: &str, at: usize) -> String {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    if text[at..].trim().is_empty() {
        return "it ends too early (a missing quote, bracket or brace?)".to_string();
    }
    let before = &text[..at];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    let near: String = text[at..]
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(20)
        .collect();
    format!(
        "line {line}, column {column}, near `{}`",
        crate::output::sanitize(&near)
    )
}

/// Coerce a flag's raw string occurrences into the typed JSON value it expects.
///
/// Emptying a field: `--description ""` is the empty text and `--emails ""` the empty list. A number has no empty form, so
/// `""` is null there. Where the API takes null, the word `null` says it for every type: for texts and lists it isn't the
/// same as empty (a scope that is `null` is inherited, an empty one is none).
pub fn coerce_flag(flag: &Flag, occurrences: &[String]) -> Result<Json, AppError> {
    if flag.nullable {
        if let [only] = occurrences {
            let word = only.trim();
            let no_empty_form = matches!(
                flag.flag_type,
                FlagType::Number | FlagType::Integer | FlagType::Boolean
            );
            if word == "null" || (word.is_empty() && no_empty_form) {
                return Ok(Json::Null);
            }
        }
    }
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
    if flag.flag_type == FlagType::Json && occurrences.len() > 1 {
        return Err(AppError::Usage(format!(
            "--{} was given {} times: put everything in one JSON value",
            flag.name,
            occurrences.len()
        )));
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
        body: if body.is_empty() && !command.needs_body {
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
    fn derives_groups_from_operation_ids() {
        let firsts = [
            "orgs", "org", "sites", "site", "identity", "access", "mcp", "rate", "service",
            "account", "docs", "manifest",
        ];
        let d = |id: &str| derive_group_action(id, &firsts);
        let s = |g: &str, a: &str| (g.to_string(), a.to_string());
        assert_eq!(d("sites_list"), s("sites", "list"));
        assert_eq!(d("sites_update_backend"), s("sites", "update-backend"));
        assert_eq!(d("sites_tunnel_keys_list"), s("sites", "tunnel-keys-list"));
        assert_eq!(d("site_stats"), s("sites", "stats"));
        assert_eq!(d("site_access_logs"), s("sites", "access-logs"));
        assert_eq!(d("site_templates_list"), s("sites", "templates-list"));
        assert_eq!(d("orgs_list"), s("orgs", "list"));
        assert_eq!(d("org_audit_log_list"), s("orgs", "audit-log-list"));
        assert_eq!(
            d("identity_providers_list"),
            s("identity-providers", "list")
        );
        assert_eq!(d("access_policies_get"), s("access-policies", "get"));
        assert_eq!(d("mcp_servers_create"), s("mcp-servers", "create"));
        assert_eq!(
            d("rate_limit_policies_update"),
            s("rate-limit-policies", "update")
        );
        assert_eq!(d("service_accounts_get"), s("service-accounts", "get"));
        assert_eq!(
            d("account_email_preferences_get"),
            s("account-email-preferences", "get")
        );
        assert_eq!(d("docs_get"), s("docs", "get"));
        assert_eq!(d("manifest_get"), s("manifest", "get"));
        // The last token is always the action, even when it reads as a plural.
        assert_eq!(d("user_stats"), s("user", "stats"));
        assert_eq!(d("ping"), s("ping", ""));
    }

    #[test]
    fn tags_override_the_derivation() {
        let op = crate::json::parse(r#"{"tags":["Access policies"]}"#).unwrap();
        assert_eq!(
            tagged_group_action(&op, "access_policies_list"),
            Some(("access-policies".into(), "list".into()))
        );
        let op = crate::json::parse(r#"{"tags":["Billing"]}"#).unwrap();
        assert_eq!(
            tagged_group_action(&op, "invoices_list"),
            Some(("billing".into(), "invoices-list".into()))
        );
        let op = crate::json::parse(r#"{"tags":[]}"#).unwrap();
        assert_eq!(tagged_group_action(&op, "x_list"), None);
    }

    #[test]
    fn keeps_legacy_names_and_texts() {
        let cmds = build_commands(&sample_manifest()).unwrap();
        let logs = by_name(&cmds, "sites access-logs");
        assert_eq!(logs.legacy_name, "site access-logs");
        let orgs = by_name(&cmds, "orgs list");
        assert_eq!(orgs.legacy_name, "orgs list");
        assert_eq!(orgs.title(), Some("List organizations"));
        assert_eq!(
            orgs.long_text(),
            "List the organizations you are a member of."
        );
        // No separate title: the summary is both.
        assert_eq!(by_name(&cmds, "sites list").title(), None);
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
                "sites access-logs",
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
        let logs = by_name(&cmds, "sites access-logs");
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

    /// The published document writes a field that may be null, or has two forms, as `anyOf`.
    #[test]
    fn nullable_fields_keep_their_type_and_can_be_emptied() {
        let doc = crate::json::parse(
            r#"{"paths":{"/api/{org}/limits":{"patch":{"operationId":"limits_update",
            "parameters":[{"name":"org","in":"path","schema":{"type":"string"}},{"name":"since","in":"query","schema":{"anyOf":[{"type":"integer"},{"type":"null"}]}}],
            "requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
              "perMinute":{"anyOf":[{"type":"integer","minimum":1},{"type":"null"}],"description":"A limit."},
              "ratio":{"type":["number","null"]},
              "hosts":{"anyOf":[{"type":"array","items":{"type":"string"}},{"type":"null"}]},
              "scope":{"anyOf":[{"anyOf":[{"type":"string"},{"type":"string","const":""}]},{"type":"null"}]},
              "mode":{"anyOf":[{"type":"string","enum":["a","b"]},{"type":"null"}]},
              "slug":{"anyOf":[{"type":"string"},{"type":"string","const":""}]},
              "emails":{"type":"array","items":{"type":"string"}},
              "count":{"type":"integer"}
            }}}}}}}}}"#,
        )
        .unwrap();
        let c = &build_commands(&doc).unwrap()[0];
        let sent = |flag: &str, value: &str| -> Result<String, AppError> {
            let values = [("org", "acme"), (flag, value)].map(|(k, v)| (k.into(), vec![v.into()]));
            let r = build_request(c, "https://dash.authproxy.app", &values)?;
            Ok(r.body.map(|b| b.to_compact()).unwrap_or(r.url))
        };
        for (flag, value, want) in [
            // Sent as the text "60" before, which the API refuses.
            ("per-minute", "60", r#"{"perMinute":60}"#),
            ("per-minute", "", r#"{"perMinute":null}"#),
            ("per-minute", "null", r#"{"perMinute":null}"#),
            ("ratio", "0.5", r#"{"ratio":0.5}"#),
            ("ratio", "null", r#"{"ratio":null}"#),
            ("hosts", "a.com,b.com", r#"{"hosts":["a.com","b.com"]}"#),
            ("hosts", "null", r#"{"hosts":null}"#),
            ("hosts", "", r#"{"hosts":[]}"#),
            ("scope", "x", r#"{"scope":"x"}"#),
            ("scope", "null", r#"{"scope":null}"#),
            ("scope", "", r#"{"scope":""}"#),
            ("mode", "null", r#"{"mode":null}"#),
            // Not nullable: `null` is a text like any other.
            ("slug", "null", r#"{"slug":"null"}"#),
            ("slug", "", r#"{"slug":""}"#),
            ("emails", "", r#"{"emails":[]}"#),
        ] {
            assert_eq!(sent(flag, value).unwrap(), want, "--{flag} {value:?}");
        }
        for (flag, value) in [
            ("per-minute", "x"),
            ("per-minute", "1.5"),
            ("mode", "c"),
            ("count", ""),
            ("count", "null"),
            // A URL has no null.
            ("since", "null"),
        ] {
            assert!(sent(flag, value).is_err(), "--{flag} {value:?}");
        }
        let f = c.flags.iter().find(|f| f.name == "per-minute").unwrap();
        assert_eq!(f.description.as_deref(), Some("A limit."));
    }

    fn json_commands() -> Vec<Command> {
        let doc = crate::json::parse(
            r#"{"paths":{
            "/api/policies":{"post":{"operationId":"policies_create","requestBody":{"content":{"application/json":{
              "example":{"name":"Team","rules":{"domains":["acme.com"]},"emails":["a@x.com","b@x.com"]},
              "schema":{"type":"object","required":["name","rules"],"properties":{
                "name":{"type":"string"},"emails":{"type":"array","items":{"type":"string"}},
                "rules":{"type":"object","properties":{"emails":{"type":"array","items":{"type":"string"}},"domains":{"type":"array"}}},
                "filter":{"anyOf":[{"type":"object","properties":{"x":{"type":"integer","minimum":3}}},{"type":"null"}]},
                "paths":{"type":"array","items":{"type":"object","required":["path","action"],"properties":{"methods":{"type":"array"},"path":{"type":"string"},"action":{"type":"string","enum":["public","restrict"]}}}},
                "changes":{"type":"array","items":{"anyOf":[{"type":"object"},{"type":"string","description":"Written <hash>:<tool>."}]}}
              }}}}}}},
            "/api/auth":{"patch":{"operationId":"auths_update","requestBody":{"content":{"application/json":{"schema":{"oneOf":[
              {"type":"object","required":["method"],"properties":{"method":{"type":"string","const":"none"}}},
              {"type":"object","required":["method"],"properties":{"method":{"type":"string","const":"secret"},"rotate":{"type":"boolean"},"config":{"type":"object","properties":{"headerName":{"type":"string"}}}}},
              {"type":"object","required":["method","config"],"properties":{"method":{"type":"string","const":"exchange"},"config":{"type":"object","required":["provider"],"properties":{"provider":{"type":"string"}}}}}
            ]}}}}}}}}"#,
        )
        .unwrap();
        build_commands(&doc).unwrap()
    }

    fn body(c: &Command, values: &[(&str, &str)]) -> Result<String, AppError> {
        let values: Vec<_> = values
            .iter()
            .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
            .collect();
        let r = build_request(c, "https://dash.authproxy.app", &values)?;
        Ok(r.body.unwrap().to_compact())
    }

    fn message(r: Result<String, AppError>) -> String {
        match r {
            Err(AppError::Usage(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn objects_are_given_as_json() {
        let all = json_commands();
        let c = all.iter().find(|c| c.name == "policies create").unwrap();
        let with = |flag: &str, v: &str| match flag {
            "rules" => body(c, &[("name", "T"), ("rules", v)]),
            _ => body(c, &[("name", "T"), ("rules", "{}"), (flag, v)]),
        };
        assert_eq!(
            with("rules", r#" {"emails": ["a@x.com"], "n": 1.50} "#).unwrap(),
            r#"{"name":"T","rules":{"emails":["a@x.com"],"n":1.50}}"#
        );
        assert_eq!(
            with("paths", r#"[{"path":"/health","action":"public"}]"#).unwrap(),
            r#"{"name":"T","rules":{},"paths":[{"path":"/health","action":"public"}]}"#
        );
        assert_eq!(
            with("paths", "[]").unwrap(),
            r#"{"name":"T","rules":{},"paths":[]}"#
        );
        assert_eq!(
            with("filter", "null").unwrap(),
            r#"{"name":"T","rules":{},"filter":null}"#
        );
        // A list that takes texts is still a list of texts.
        assert_eq!(
            with("changes", "ab:x,cd:y").unwrap(),
            r#"{"name":"T","rules":{},"changes":["ab:x","cd:y"]}"#
        );
        for (flag, v, want) in [
            ("rules", "[]", "--rules takes a JSON object, for example {"),
            ("rules", "null", "--rules takes a JSON object"),
            (
                "paths",
                "{}",
                "--paths takes a JSON list of objects, for example [{",
            ),
            (
                "paths",
                r#"["/health"]"#,
                "--paths takes a JSON list of objects",
            ),
        ] {
            let m = message(with(flag, v));
            assert!(m.contains(want), "{m}");
        }
        let twice = [
            ("name".into(), vec!["T".into()]),
            ("rules".into(), vec!["{}".into(), "{}".into()]),
        ];
        assert!(build_request(c, "https://dash.authproxy.app", &twice).is_err());
    }

    #[test]
    fn json_mistakes_say_where_they_are() {
        let all = json_commands();
        let c = all.iter().find(|c| c.name == "policies create").unwrap();
        for (v, want) in [
            // What is left of {"emails":["a"]} when a shell removed the quotes.
            ("{emails:[a]}", "line 1, column 2, near `emails:[a]}`"),
            (
                "{\n  \"emails\": [\"é\",]\n}",
                "line 2, column 18, near `]`",
            ),
            ("{\"a\": 1} x", "line 1, column 10, near `x`"),
            ("{\"a\": [1, 2", "it ends too early"),
            ("{\"a", "it ends too early"),
            ("", "it ends too early"),
        ] {
            let m = message(body(c, &[("name", "T"), ("rules", v)]));
            assert!(m.starts_with("--rules is not valid JSON: "), "{m}");
            assert!(m.contains(want), "{v:?}: {m}");
            assert!(m.contains("--rules @file.json"));
        }
        let m = message(body(c, &[("name", "T"), ("rules", "{\u{1b}]52;x")]));
        assert!(!m.contains('\u{1b}'));
    }

    #[test]
    fn only_json_flags_read_files() {
        let all = json_commands();
        let c = all.iter().find(|c| c.name == "policies create").unwrap();
        let f = |n: &str| c.flags.iter().find(|f| f.name == n).unwrap();
        assert_eq!(
            json_source(f("rules"), "@r.json"),
            Some(Source::File("r.json"))
        );
        assert_eq!(json_source(f("paths"), "-"), Some(Source::Stdin));
        assert_eq!(json_source(f("rules"), "{}"), None);
        assert_eq!(json_source(f("emails"), "@acme.com"), None);
        assert_eq!(json_source(f("name"), "@x"), None);
        assert_eq!(json_source(f("changes"), "-"), None);
    }

    #[test]
    fn a_body_with_several_forms_has_the_flags_of_all() {
        let all = json_commands();
        let c = all.iter().find(|c| c.name == "auths update").unwrap();
        let method = c.flags.iter().find(|f| f.name == "method").unwrap();
        assert!(method.required);
        let choices = method.enum_values.clone().unwrap();
        assert_eq!(choices, ["none", "secret", "exchange"]);
        let config = c.flags.iter().find(|f| f.name == "config").unwrap();
        assert!(!config.required);
        assert_eq!(
            config.shape.as_ref().unwrap().keys,
            ["provider", "headerName"]
        );
        assert_eq!(
            body(c, &[("method", "none")]).unwrap(),
            r#"{"method":"none"}"#
        );
        assert_eq!(
            body(
                c,
                &[
                    ("method", "secret"),
                    ("rotate", "true"),
                    ("config", r#"{"headerName":"X-A"}"#)
                ]
            )
            .unwrap(),
            r#"{"method":"secret","rotate":true,"config":{"headerName":"X-A"}}"#
        );
        assert!(body(c, &[("method", "other")]).is_err());
        assert!(body(c, &[("rotate", "true")]).is_err());
    }

    #[test]
    fn examples_come_from_the_document_or_the_schema() {
        let all = json_commands();
        let c = all.iter().find(|c| c.name == "policies create").unwrap();
        let ex = |n: &str| {
            let f = c.flags.iter().find(|f| f.name == n).unwrap();
            (f.example.clone().unwrap_or_default(), f.in_example)
        };
        assert_eq!(ex("rules"), (r#"{"domains":["acme.com"]}"#.into(), true));
        assert_eq!(ex("emails"), ("a@x.com,b@x.com".into(), true));
        assert_eq!(
            ex("paths"),
            (r#"[{"path":"…","action":"public"}]"#.into(), false)
        );
        assert_eq!(ex("filter"), (r#"{"x":3}"#.into(), false));
        let changes = c.flags.iter().find(|f| f.name == "changes").unwrap();
        assert_eq!(
            changes.description.as_deref(),
            Some("Written <hash>:<tool>.")
        );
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
            nullable: false,
            shape: None,
            default: None,
            example: None,
            in_example: false,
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
            nullable: false,
            shape: None,
            default: None,
            example: None,
            in_example: false,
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
            nullable: false,
            shape: None,
            default: None,
            example: None,
            in_example: false,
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
            by_name(&cmds, "sites access-logs"),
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
