//! Output rendering. `--json` prints the raw response; the default is a compact
//! human view: a table for an array of flat objects, key/value lines for a single
//! object, otherwise pretty JSON.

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

fn is_flat_scalar(v: &Json) -> bool {
    matches!(v, Json::Null | Json::Str(_) | Json::Num(_) | Json::Bool(_))
}

fn is_flat_row(v: &Json) -> bool {
    match v {
        Json::Obj(o) => o.iter().all(|(_, x)| is_flat_scalar(x)),
        _ => false,
    }
}

fn scalar_to_string(v: &Json) -> String {
    match v {
        Json::Null => String::new(),
        Json::Str(s) => s.clone(),
        Json::Num(n) => n.clone(),
        Json::Bool(b) => b.to_string(),
        // Non-scalar: compact JSON (only reached from renderObject).
        other => other.to_compact(),
    }
}

/// Find the first array-of-flat-objects in a response envelope (e.g. `sites`).
/// An empty array counts (so a list with no results renders "(no results)").
fn find_rows(value: &Json) -> Option<Vec<&Json>> {
    if let Json::Arr(a) = value {
        if a.iter().all(is_flat_row) {
            return Some(a.iter().collect());
        }
    }
    if let Json::Obj(o) = value {
        for (_, v) in o {
            if let Json::Arr(a) = v {
                if a.iter().all(is_flat_row) {
                    return Some(a.iter().collect());
                }
            }
        }
    }
    None
}

fn render_table(rows: &[&Json]) -> String {
    // Columns: union across rows, first-seen order.
    let mut cols: Vec<String> = Vec::new();
    for row in rows {
        if let Json::Obj(o) = row {
            for (k, _) in o {
                if !cols.iter().any(|c| c == k) {
                    cols.push(k.clone());
                }
            }
        }
    }
    let cell = |row: &Json, col: &str| -> String {
        match row.get(col) {
            None | Some(Json::Null) => String::new(),
            Some(v) => sanitize(&scalar_to_string(v)),
        }
    };
    let widths: Vec<usize> = cols
        .iter()
        .map(|c| {
            let mut w = c.chars().count();
            for row in rows {
                w = w.max(cell(row, c).chars().count());
            }
            w
        })
        .collect();
    let line = |vals: &[String]| -> String {
        vals.iter()
            .enumerate()
            .map(|(i, v)| pad_end(v, *widths.get(i).unwrap_or(&0)))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let mut out = Vec::new();
    out.push(line(&cols));
    out.push(line(
        &widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>(),
    ));
    for row in rows {
        out.push(line(&cols.iter().map(|c| cell(row, c)).collect::<Vec<_>>()));
    }
    out.join("\n")
}

fn render_object(obj: &[(String, Json)]) -> String {
    let width = obj
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0);
    obj.iter()
        .map(|(k, v)| {
            let value = match v {
                Json::Obj(_) | Json::Arr(_) => sanitize(&v.to_compact()),
                Json::Null => String::new(),
                _ => sanitize(&scalar_to_string(v)),
            };
            format!("{}  {}", pad_end(k, width), value)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Human-readable rendering of a successful response body.
pub fn render_human(value: &Json) -> String {
    if matches!(value, Json::Null) {
        return "(no content)".to_string();
    }
    if let Some(rows) = find_rows(value) {
        return if rows.is_empty() {
            "(no results)".to_string()
        } else {
            render_table(&rows)
        };
    }
    if is_flat_row(value) {
        if let Json::Obj(o) = value {
            return render_object(o);
        }
    }
    // Single-object envelope wrapping one flat object (e.g. `{ site: {...} }`).
    if let Json::Obj(o) = value {
        if o.len() == 1 && is_flat_row(&o[0].1) {
            if let Json::Obj(inner) = &o[0].1 {
                return render_object(inner);
            }
        }
    }
    render_json(value)
}

/// Render per the `--json` flag.
pub fn render(value: &Json, json: bool) -> String {
    if json {
        render_json(value)
    } else {
        render_human(value)
    }
}

fn pad_end(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        format!("{}{}", s, " ".repeat(width - len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    #[test]
    fn json_prints_raw() {
        let v = parse(r#"{"organizations":[{"id":"1","name":"Acme"}]}"#).unwrap();
        assert_eq!(render(&v, true), render_json(&v));
        assert_eq!(parse(&render(&v, true)).unwrap(), v);
    }

    #[test]
    fn renders_array_envelope_as_table() {
        let v = parse(r#"{"sites":[{"slug":"blog","enabled":1},{"slug":"docs","enabled":0}]}"#)
            .unwrap();
        let out = render_human(&v);
        assert!(out.contains("slug"));
        assert!(out.contains("enabled"));
        assert!(out.contains("blog"));
        assert!(out.contains("docs"));
        assert_eq!(out.split('\n').count(), 4); // header + separator + 2 rows
    }

    #[test]
    fn renders_single_wrapped_object_as_kv() {
        let out = render_human(
            &parse(r#"{"site":{"slug":"blog","backendUrl":"https://x.test"}}"#).unwrap(),
        );
        assert!(out.contains("slug"));
        assert!(out.contains("blog"));
        assert!(out.contains("backendUrl"));
        assert!(out.contains("https://x.test"));
    }

    #[test]
    fn empty_and_null() {
        assert_eq!(
            render_human(&parse(r#"{"sites":[]}"#).unwrap()),
            "(no results)"
        );
        assert_eq!(render_human(&Json::Null), "(no content)");
    }

    #[test]
    fn strips_control_sequences() {
        let v =
            parse("{\"sites\":[{\"slug\":\"evil\u{1b}]52;c;x\u{07}\",\"enabled\":1}]}").unwrap();
        let out = render_human(&v);
        assert!(!out.contains('\u{1b}'));
        assert!(!out.contains('\u{07}'));
    }
}
