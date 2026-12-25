//! Output rendering. `--json` prints the raw response; the default is for a person: what the
//! command did or found, as `name  value` lines and tables.
//!
//! What it promises: every plain value at the top of an answer is shown (a credential the API gives
//! once is one of them), and whatever is left out is named in a note (`Rendered::note`).

use crate::json::Json;

pub fn render_json(value: &Json) -> String {
    value.to_pretty()
}

/// Strip C0/C1 control characters (except tab/newline) from server-supplied text
/// before printing in human mode (review L2). Site names, emails, error strings
/// and manifest text are attacker-influenceable; raw ESC/OSC sequences could
/// rewrite the terminal or exfiltrate via OSC 52. `--json` output is already safe
/// (JSON escapes control characters).
pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            let u = c as u32;
            !((u <= 0x08) || (0x0B..=0x1F).contains(&u) || (0x7F..=0x9F).contains(&u))
        })
        .collect()
}

/// What the renderer knows about the command, besides the answer.
#[derive(Debug, Clone, Default)]
pub struct View<'a> {
    /// The parts of the answer the command is about (`x-output` in the API document): dotted paths.
    /// A path that goes through a list names one column: `changes.hash`.
    pub about: &'a [String],
    /// The body fields the person gave: a write shows what became of them.
    pub sent: Vec<&'a str>,
    /// Not a GET.
    pub write: bool,
    /// Columns a table may take; `None` = no limit (the output is not a terminal).
    pub width: Option<usize>,
}

#[derive(Debug, PartialEq)]
pub struct Rendered {
    pub text: String,
    /// What was left out.
    pub note: Option<String>,
}

/// An object with more fields than this is cut down after a write.
const LONG_OBJECT: usize = 30;
/// Objects nested deeper than this are printed as JSON.
const MAX_DEPTH: usize = 4;
const GAP: usize = 2;
/// A list with at most this many rows is printed whole, as blocks, when it is too wide for a table.
const SHORT_LIST: usize = 5;
/// Texts of a list longer than this together get a line each.
const ONE_LINE: usize = 60;

/// `sanitize`, and characters that are invisible or reorder the text become visible: people decide
/// on what they read here.
fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in sanitize(s).chars() {
        match c as u32 {
            0xAD
            | 0x200B
            | 0x200E..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xE0000..=0xE007F => out.push_str(&format!("[U+{:04X}]", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

fn is_scalar(v: &Json) -> bool {
    !matches!(v, Json::Obj(_) | Json::Arr(_))
}

fn is_empty(v: &Json) -> bool {
    match v {
        Json::Null => true,
        Json::Str(s) => s.is_empty(),
        Json::Arr(a) => a.is_empty(),
        Json::Obj(o) => o.is_empty(),
        _ => false,
    }
}

/// Without the empty fields, except those in `keep` (at the top only).
fn filled(obj: &[(String, Json)], keep: &[&str]) -> Vec<(String, Json)> {
    obj.iter()
        .map(|(k, v)| match v {
            Json::Obj(o) => (k.clone(), Json::Obj(filled(o, &[]))),
            v => (k.clone(), v.clone()),
        })
        .filter(|(k, v)| !is_empty(v) || keep.contains(&k.as_str()))
        .collect()
}

fn is_table(v: &Json) -> bool {
    matches!(v, Json::Arr(a) if !a.is_empty() && a.iter().all(Json::is_object))
}

/// A value on one line. An object goes by its slug or name, else `key=value` for what it holds.
fn brief(v: &Json) -> String {
    match v {
        Json::Null => String::new(),
        Json::Str(s) => clean(s).replace(['\n', '\t'], " "),
        Json::Num(n) => n.clone(),
        Json::Bool(b) => b.to_string(),
        Json::Arr(a) => a.iter().map(brief).collect::<Vec<_>>().join(", "),
        Json::Obj(o) => match v.get_str("slug").or_else(|| v.get_str("name")) {
            Some(name) => clean(name).replace(['\n', '\t'], " "),
            None if o.iter().all(|(_, x)| is_scalar(x)) => o
                .iter()
                .filter(|(_, x)| !is_empty(x))
                .map(|(k, x)| format!("{}={}", clean(k), brief(x)))
                .collect::<Vec<_>>()
                .join(" "),
            None => clean(&v.to_compact()),
        },
    }
}

/// A list of objects that have neither a slug nor a name: too much for a cell.
fn needs_room(v: &Json) -> bool {
    let named = |x: &Json| x.get("slug").or_else(|| x.get("name")).is_some();
    is_table(v) && !v.as_array().is_some_and(|a| a.iter().all(named))
}

/// The value at a dotted path that goes through objects only.
fn at<'a>(value: &'a Json, path: &str) -> Option<&'a Json> {
    path.split('.').try_fold(value, |v, key| v.get(key))
}

/// Paths below `key`: `["site.pathRules"]` under `site` is `["pathRules"]`.
fn below(paths: &[String], key: &str) -> Vec<String> {
    paths
        .iter()
        .filter_map(|p| p.strip_prefix(key)?.strip_prefix('.'))
        .map(str::to_string)
        .collect()
}

fn is_about(paths: &[String], key: &str) -> bool {
    paths.iter().any(|p| p == key) || !below(paths, key).is_empty()
}

struct Page {
    /// Columns left, `None` = no limit.
    width: Option<usize>,
    hidden: Vec<String>,
    /// Columns a table had no room for, by list.
    columns: Vec<(String, Vec<String>)>,
}

impl Page {
    fn hide(&mut self, what: String) {
        let what = clean(&what);
        if !self.hidden.contains(&what) {
            self.hidden.push(what);
        }
    }

    fn room(&self, indent: usize) -> usize {
        self.width.map_or(usize::MAX, |w| w.saturating_sub(indent))
    }

    /// Rows as a table. Named columns are all shown, as blocks when they don't fit; otherwise the
    /// columns that fit, in the answer's order.
    fn table(
        &mut self,
        name: &str,
        rows: &[Json],
        wanted: &[String],
        indent: usize,
    ) -> Vec<String> {
        let mut cols: Vec<String> = wanted.to_vec();
        if cols.is_empty() {
            for (k, _) in rows.iter().filter_map(Json::as_object).flatten() {
                if !cols.contains(k) {
                    cols.push(k.clone());
                }
            }
        }
        let value = |row: &Json, col: &str| row.get(col).or_else(|| at(row, col)).cloned();
        let cell = |row: &Json, col: &str| value(row, col).as_ref().map(brief).unwrap_or_default();
        cols.retain(|c| rows.iter().any(|r| !cell(r, c).is_empty()));
        let widths: Vec<usize> = cols
            .iter()
            .map(|c| {
                rows.iter()
                    .map(|r| cell(r, c).chars().count())
                    .chain([c.chars().count()])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let room = self.room(indent);
        let pad = " ".repeat(indent);
        // A wide last column may run on to the next line; anything else would break the table.
        let before_last = widths.len().saturating_sub(1);
        let used_by = |w: &[usize]| w.iter().map(|w| w + GAP).sum::<usize>();
        let blocks = if wanted.is_empty() {
            rows.len() <= SHORT_LIST && used_by(&widths) > room.saturating_add(GAP)
        } else {
            used_by(&widths[..before_last]) + ONE_LINE / 3 > room
                || rows.iter().any(|r| {
                    cols.iter()
                        .any(|c| value(r, c).is_some_and(|v| needs_room(&v)))
                })
        };
        if !wanted.is_empty() && !name.contains('.') {
            let marked = roots(wanted);
            let other = |(k, v): &(String, Json)| !marked.contains(k) && !is_empty(v);
            if rows.iter().filter_map(Json::as_object).flatten().any(other) {
                self.hide(format!("other fields of {name}"));
            }
        }
        if blocks {
            let mut out = Vec::new();
            for row in rows {
                if !out.is_empty() {
                    out.push(String::new());
                }
                let shown: Vec<(String, Json)> = cols
                    .iter()
                    .filter_map(|c| Some((c.clone(), value(row, c)?)))
                    .collect();
                out.extend(self.fields(name, &shown, indent, 1));
            }
            return out;
        }
        let mut used = 0;
        let mut kept: Vec<(&String, usize)> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        for (c, w) in cols.iter().zip(widths) {
            if kept.is_empty() || !wanted.is_empty() || used + w <= room {
                used = used.saturating_add(w + GAP);
                kept.push((c, w));
            } else {
                dropped.push(clean(c));
            }
        }
        if !dropped.is_empty() {
            self.columns.push((clean(name), dropped));
        }
        let line = |cells: Vec<String>| {
            let padded: Vec<String> = cells
                .iter()
                .zip(&kept)
                .map(|(v, (_, w))| pad_end(v, *w))
                .collect();
            format!("{pad}{}", padded.join("  ")).trim_end().to_string()
        };
        let mut out = vec![
            line(kept.iter().map(|(c, _)| clean(c)).collect()),
            line(kept.iter().map(|(_, w)| "-".repeat(*w)).collect()),
        ];
        out.extend(
            rows.iter()
                .map(|r| line(kept.iter().map(|(c, _)| cell(r, c)).collect())),
        );
        out
    }

    /// `name  value` lines; what holds more than one value goes below its name.
    fn fields(
        &mut self,
        name: &str,
        obj: &[(String, Json)],
        indent: usize,
        depth: usize,
    ) -> Vec<String> {
        let nested = |v: &Json| is_table(v) || matches!(v, Json::Obj(o) if !o.is_empty());
        let width = obj
            .iter()
            .filter(|(_, v)| !nested(v))
            .map(|(k, _)| k.chars().count())
            .max()
            .unwrap_or(0);
        let pad = " ".repeat(indent);
        let mut out = Vec::new();
        for (k, v) in obj {
            let key = clean(k);
            match v {
                v if nested(v) && depth < MAX_DEPTH => {
                    out.push(format!("{pad}{key}"));
                    let inner = format!("{name}.{k}");
                    out.extend(match v {
                        Json::Obj(o) => self.fields(&inner, o, indent + 2, depth + 1),
                        other => {
                            self.table(&inner, other.as_array().unwrap_or(&[]), &[], indent + 2)
                        }
                    });
                }
                Json::Arr(a)
                    if a.len() > 1
                        && a.iter().all(|x| matches!(x, Json::Str(_)))
                        && brief(v).chars().count() > ONE_LINE =>
                {
                    out.push(format!("{pad}{key}"));
                    out.extend(a.iter().map(|x| format!("{pad}  - {}", brief(x))));
                }
                Json::Str(s) if s.contains('\n') => {
                    out.push(format!("{pad}{key}"));
                    out.extend(clean(s).lines().map(|l| format!("{pad}  {l}")));
                }
                v => {
                    let value = if is_empty(v) {
                        "none".to_string()
                    } else {
                        brief(v)
                    };
                    out.push(format!("{pad}{}  {value}", pad_end(&key, width)));
                }
            }
        }
        out
    }

    /// A long object after a write: which one it is, what was sent, what the command is about.
    fn changed(&mut self, name: &str, obj: &Json, about: &[String], sent: &[&str]) -> Vec<String> {
        let mut keys: Vec<String> = ["name", "slug", "url"].map(String::from).to_vec();
        if obj.get_str("slug").is_none() {
            keys.insert(0, "id".to_string());
        }
        // The API document knows better than a name that happens to be the same: a feature's
        // `enabled` is not the site's.
        let asked = roots(about);
        let named: Vec<String> = sent.iter().map(|s| s.to_string()).collect();
        for key in if asked.is_empty() { named } else { asked } {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let is_list = |key: &str| obj.get(key).is_some_and(is_table) && is_about(about, key);
        let plain: Vec<(String, Json)> = keys
            .iter()
            .filter(|k| !is_list(k))
            .filter_map(|k| Some((k.clone(), obj.get(k)?.clone())))
            .collect();
        let mut out = self.fields(name, &plain, 2, 1);
        for key in keys.iter().filter(|k| is_list(k)) {
            out.push(format!("  {key}"));
            let rows = obj.get(key).and_then(Json::as_array).unwrap_or(&[]);
            out.extend(self.table(&format!("{name}.{key}"), rows, &below(about, key), 4));
        }
        self.hide(format!("the rest of {name}"));
        out
    }
}

/// The first key of each path, once.
fn roots(paths: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in paths {
        let root = p.split('.').next().unwrap_or(p).to_string();
        if !out.contains(&root) {
            out.push(root);
        }
    }
    out
}

/// Human-readable rendering of a successful response body.
pub fn render_human(value: &Json, view: &View) -> Rendered {
    let mut page = Page {
        width: view.width,
        hidden: Vec::new(),
        columns: Vec::new(),
    };
    let mut blocks: Vec<Vec<String>> = Vec::new();
    match value {
        Json::Null if view.write => blocks.push(vec!["Done.".to_string()]),
        Json::Null => blocks.push(vec!["(no content)".to_string()]),
        Json::Obj(all) => {
            let yes = |k: &str| value.get(k).and_then(Json::as_bool) == Some(true);
            let done = view.write && yes("success") && !yes("dryRun");
            if done && yes("unchanged") {
                blocks.push(vec!["Nothing to change: it was already so.".to_string()]);
            } else if done {
                blocks.push(vec!["Done.".to_string()]);
            }
            let mut plain: Vec<(String, Json)> = Vec::new();
            let mut parts: Vec<&(String, Json)> = Vec::new();
            for field in all {
                let (k, v) = field;
                let said = done && matches!(k.as_str(), "success" | "unchanged");
                let long = is_about(view.about, k) && matches!(v, Json::Str(_));
                let objects = is_table(v) || matches!(v, Json::Obj(o) if !o.is_empty());
                if said || (view.write && !is_scalar(v) && is_empty(v)) {
                    continue;
                } else if objects || long || (is_about(view.about, k) && is_empty(v)) {
                    parts.push(field);
                } else {
                    plain.push(field.clone());
                }
            }
            // `{ "sites": [] }`: the one thing asked for, and there is none.
            if !view.write && all.len() == 1 && matches!(&all[0].1, Json::Arr(a) if a.is_empty()) {
                plain.clear();
                parts.clear();
                blocks.push(vec!["(no results)".to_string()]);
            }
            if !plain.is_empty() {
                blocks.push(page.fields("", &plain, 0, 1));
            }
            // What the command is about comes first.
            parts.sort_by_key(|(k, _)| !is_about(view.about, k));
            let alone = parts.len() == 1;
            let nothing_else = plain.is_empty();
            for (k, v) in parts {
                let about = below(view.about, k);
                if is_table(v) && !view.write && !view.about.is_empty() && !is_about(view.about, k)
                {
                    page.hide(format!("{k} ({})", v.as_array().unwrap_or(&[]).len()));
                    continue;
                }
                let untitled = alone
                    && !view.write
                    && (nothing_else || (!is_empty(v) && !matches!(v, Json::Obj(_))));
                let indent = if untitled { 0 } else { 2 };
                let mut lines = if untitled { vec![] } else { vec![clean(k)] };
                lines.extend(match v {
                    Json::Obj(o) if view.write && (o.len() > LONG_OBJECT || !about.is_empty()) => {
                        page.changed(k, v, &about, &view.sent)
                    }
                    Json::Obj(o) if view.write => page.fields(k, &filled(o, &view.sent), indent, 1),
                    Json::Obj(o) if !o.is_empty() => page.fields(k, o, indent, 1),
                    Json::Arr(a) if !a.is_empty() => page.table(k, a, &about, indent),
                    Json::Str(s) if !s.is_empty() => clean(s).lines().map(str::to_string).collect(),
                    _ => vec![format!("{}(no results)", " ".repeat(indent))],
                });
                blocks.push(lines);
            }
        }
        Json::Arr(a) if is_table(value) => blocks.push(page.table("", a, &[], 0)),
        Json::Arr(a) if a.is_empty() => blocks.push(vec!["(no results)".to_string()]),
        other => blocks.push(vec![brief(other)]),
    }
    let text: Vec<String> = blocks.iter().map(|b| b.join("\n")).collect();
    for (list, columns) in std::mem::take(&mut page.columns) {
        page.hide(format!("{list} ({})", columns.join(", ")));
    }
    Rendered {
        text: text.join("\n\n"),
        note: (!page.hidden.is_empty()).then(|| {
            format!(
                "Not shown: {}. `--json` prints everything.",
                page.hidden.join("; ")
            )
        }),
    }
}

/// Render per the `--json` flag.
pub fn render(value: &Json, json: bool, view: &View) -> Rendered {
    if json {
        Rendered {
            text: render_json(value),
            note: None,
        }
    } else {
        render_human(value, view)
    }
}

fn pad_end(s: &str, width: usize) -> String {
    let len = s.chars().count();
    format!("{s}{}", " ".repeat(width.saturating_sub(len)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn shown(answer: &str, view: &View) -> Rendered {
        render_human(&parse(answer).unwrap(), view)
    }

    fn read(answer: &str) -> String {
        shown(answer, &View::default()).text
    }

    fn write<'a>(about: &'a [String], sent: &[&'a str]) -> View<'a> {
        View {
            about,
            sent: sent.to_vec(),
            write: true,
            width: Some(80),
        }
    }

    fn paths(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }

    /// An object with 30 fields and what is given.
    fn long(extra: &str) -> String {
        let filler: Vec<String> = (0..30).map(|i| format!("\"f{i}\":{i}")).collect();
        format!("{{{extra},{}}}", filler.join(","))
    }

    #[test]
    fn json_prints_raw() {
        let v = parse(r#"{"organizations":[{"id":"1","name":"Acme"}]}"#).unwrap();
        let out = render(&v, true, &View::default());
        assert_eq!(out.text, render_json(&v));
        assert_eq!(out.note, None);
        assert_eq!(parse(&out.text).unwrap(), v);
    }

    #[test]
    fn a_list_is_a_table() {
        assert_eq!(
            read(r#"{"sites":[{"slug":"blog","enabled":1},{"slug":"docs","enabled":0}]}"#),
            "slug  enabled\n----  -------\nblog  1\ndocs  0"
        );
        // Lists and named objects inside a row; a column empty in every row is left out.
        assert_eq!(
            read(
                r#"{"sites":[{"slug":"blog","emails":["a","b"],"policies":[{"slug":"p","name":"P"}],"x":null}]}"#
            ),
            "slug  emails  policies\n----  ------  --------\nblog  a, b    p"
        );
    }

    #[test]
    fn one_object_is_name_and_value() {
        assert_eq!(
            read(r#"{"site":{"slug":"blog","rules":[],"auth":{"method":"none"}}}"#),
            "slug   blog\nrules  none\nauth\n  method  none"
        );
    }

    #[test]
    fn empty_and_null() {
        assert_eq!(read(r#"{"sites":[]}"#), "(no results)");
        assert_eq!(read("null"), "(no content)");
        assert_eq!(render_human(&Json::Null, &write(&[], &[])).text, "Done.");
        // An empty list next to other values doesn't hide them.
        assert_eq!(
            read(r#"{"verdict":"ok","notes":[]}"#),
            "verdict  ok\nnotes    none"
        );
    }

    #[test]
    fn a_write_that_succeeds_never_says_no_results() {
        let site = long(
            r#""slug":"wiki","name":"Wiki","pathRules":[{"path":"/a","action":"public"}],"limit":5"#,
        );
        let answer = format!(r#"{{"success":true,"site":{site},"warnings":[]}}"#);
        let about = paths(&["site.limit", "site.pathRules"]);
        let out = shown(&answer, &write(&about, &["rules", "limit"]));
        assert_eq!(
            out.text,
            "Done.\n\nsite\n  name   Wiki\n  slug   wiki\n  limit  5\n  pathRules\n    path  action\n    ----  ------\n    /a    public"
        );
        assert_eq!(
            out.note.as_deref(),
            Some("Not shown: the rest of site. `--json` prints everything.")
        );
        // An older document has no `x-output`: which site it was, and what was sent.
        let old = shown(&answer, &write(&[], &["limit"])).text;
        assert!(old.starts_with("Done.\n\nsite\n  name   Wiki\n"), "{old}");
        assert!(
            old.contains("limit  5") && !old.contains("no results"),
            "{old}"
        );
        // Removing the last rule.
        let none = shown(
            &format!(
                r#"{{"success":true,"site":{}}}"#,
                long(r#""slug":"wiki","pathRules":[]"#)
            ),
            &write(&about, &[]),
        );
        assert!(none.text.ends_with("pathRules  none"), "{}", none.text);
    }

    #[test]
    fn a_credential_shown_once_is_never_left_out() {
        let answer = format!(
            r#"{{"success":true,"mcpServer":{},"revealedCredential":"s3cret","affectedSites":[{{"slug":"x"}}]}}"#,
            long(r#""slug":"github""#)
        );
        for width in [None, Some(40)] {
            let view = View {
                width,
                ..write(&[], &[])
            };
            let out = shown(&answer, &view).text;
            assert!(out.contains("revealedCredential  s3cret"), "{out}");
            assert!(out.contains("affectedSites\n  slug"), "{out}");
        }
    }

    #[test]
    fn done_only_when_something_was_done() {
        let w = write(&[], &[]);
        assert_eq!(
            shown(r#"{"success":true,"unchanged":true}"#, &w).text,
            "Nothing to change: it was already so."
        );
        assert_eq!(
            shown(r#"{"success":true,"unchanged":false}"#, &w).text,
            "Done."
        );
        assert_eq!(
            shown(r#"{"success":true,"dryRun":true}"#, &w).text,
            "success  true\ndryRun   true"
        );
        assert_eq!(shown(r#"{"success":false}"#, &w).text, "success  false");
        assert_eq!(shown(r#"{"verdict":"unsafe"}"#, &w).text, "verdict  unsafe");
    }

    #[test]
    fn the_list_the_command_is_about() {
        let answer = r#"{"server":{"slug":"github"},"guardedSites":[{"slug":"tools"}],"note":"n","changes":[{"kind":"tool","tool":"search","hash":"cfac7a45db0bb17f"}]}"#;
        let about = paths(&["changes.tool", "changes.hash"]);
        let mut view = View {
            about: &about,
            ..View::default()
        };
        let out = shown(answer, &view);
        assert_eq!(
            out.text,
            "note  n\n\nchanges\n  tool    hash\n  ------  ----------------\n  search  cfac7a45db0bb17f\n\nserver\n  slug  github"
        );
        assert_eq!(
            out.note.as_deref(),
            Some(
                "Not shown: other fields of changes; guardedSites (1). `--json` prints everything."
            )
        );
        // Too narrow for the columns that matter: one block per row, nothing cut.
        view.width = Some(20);
        assert!(shown(answer, &view)
            .text
            .contains("  tool  search\n  hash  cfac7a45db0bb17f"));
        // An older document: every list, each with its name.
        let old = read(answer);
        assert!(
            old.contains("guardedSites\n") && old.contains("changes\n"),
            "{old}"
        );
        assert!(old.contains("cfac7a45db0bb17f"), "{old}");
        // Nothing waits.
        view.width = None;
        let none = shown(r#"{"guardedSites":[],"changes":[]}"#, &view).text;
        assert!(none.contains("changes\n  (no results)"), "{none}");
    }

    #[test]
    fn a_narrow_terminal_names_the_columns_it_drops() {
        let row = r#"{"slug":"blog","name":"The blog","url":"https://blog.example.com","x":"0123456789"}"#;
        let answer = format!(r#"{{"sites":[{}]}}"#, [row; 6].join(","));
        let view = View {
            width: Some(20),
            ..View::default()
        };
        let out = shown(&answer, &view);
        assert!(out
            .text
            .starts_with("slug  name\n----  --------\nblog  The blog"));
        assert_eq!(
            out.note.as_deref(),
            Some("Not shown: sites (url, x). `--json` prints everything.")
        );
        assert!(read(&answer).contains("https://blog.example.com"));
        // A few rows are printed whole.
        let few = shown(&format!(r#"{{"records":[{row}]}}"#), &view);
        assert!(
            few.text.contains("url   https://blog.example.com"),
            "{}",
            few.text
        );
        assert_eq!(few.note, None);
    }

    #[test]
    fn the_document_beats_a_field_with_the_same_name() {
        let answer = format!(
            r#"{{"success":true,"site":{}}}"#,
            long(r#""slug":"tools","enabled":true,"idJag":false"#)
        );
        let about = paths(&["site.idJag"]);
        let out = shown(&answer, &write(&about, &["enabled"])).text;
        assert!(
            out.contains("idJag  false") && !out.contains("enabled"),
            "{out}"
        );
    }

    #[test]
    fn after_a_write_empty_fields_are_shown_only_when_sent() {
        let answer = r#"{"success":true,"policy":{"slug":"a","description":null,"rules":{"emails":["a@x.com"],"github":null},"tenant":null}}"#;
        assert_eq!(
            shown(answer, &write(&[], &["description"])).text,
            "Done.\n\npolicy\n  slug         a\n  description  none\n  rules\n    emails  a@x.com"
        );
        assert!(read(answer).contains("tenant"));
    }

    #[test]
    fn a_cell_that_holds_an_object() {
        assert_eq!(
            read(
                r#"{"steps":[{"policy":{"slug":"admins","name":"The admins"},"by":{"condition":"email","tenant":null}}]}"#
            ),
            "policy  by\n------  ---------------\nadmins  condition=email"
        );
    }

    #[test]
    fn a_marked_column_of_rules_is_not_raw_json() {
        let answer = r#"{"servers":[{"slug":"gh","toolRules":[{"tools":["delete_*"],"policies":[{"slug":"admins"}]}]}]}"#;
        let about = paths(&["servers.slug", "servers.toolRules"]);
        let view = View {
            about: &about,
            ..View::default()
        };
        assert_eq!(
            shown(answer, &view).text,
            "slug  gh\ntoolRules\n  tools     policies\n  --------  --------\n  delete_*  admins"
        );
    }

    #[test]
    fn a_wide_last_column_keeps_the_table() {
        let row = |s: &str| format!(r#"{{"slug":"{s}","url":"https://a-long-name.example.com"}}"#);
        let answer = format!(r#"{{"sites":[{},{}]}}"#, row("a"), row("b"));
        let about = paths(&["sites.slug", "sites.url"]);
        let view = View {
            about: &about,
            width: Some(30),
            ..View::default()
        };
        let out = shown(&answer, &view);
        assert!(out.text.starts_with("slug  url\n"), "{}", out.text);
        assert_eq!(out.note, None);
    }

    #[test]
    fn sentences_get_a_line_each() {
        let one = "No IP given: every network deny applies, and no allow does.";
        let out = read(&format!(r#"{{"verdict":"ok","notes":["{one}","{one}"]}}"#));
        assert_eq!(out, format!("verdict  ok\nnotes\n  - {one}\n  - {one}"));
    }

    #[test]
    fn long_text_is_printed_as_it_is() {
        let about = paths(&["markdown"]);
        let view = View {
            about: &about,
            ..View::default()
        };
        assert_eq!(
            shown(r##"{"id":"a","markdown":"# T\n\ntext"}"##, &view).text,
            "id  a\n\n# T\n\ntext"
        );
    }

    #[test]
    fn text_from_outside_cannot_forge_the_page() {
        let out = read(
            "{\"tools\":[{\"slug\":\"evil\\u001b]52;c;x\\u0007\\nDone.\",\"t\":\"a\\u202eb\\u200b\"}],\"more\":\"x\\nDone.\"}",
        );
        assert!(!out.contains('\u{1b}') && !out.contains('\u{07}'), "{out}");
        assert!(out.contains("a[U+202E]b[U+200B]"), "{out}");
        assert!(!out.lines().any(|l| l == "Done."), "{out}");
    }
}
