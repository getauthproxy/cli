//! A tiny argument parser. No per-command schema is needed at parse time
//! (commands are dynamic), so it produces a generic shape:
//!   - `positionals` — the command path tokens (e.g. `["sites","create"]`);
//!   - `flags` — flag name → the raw string occurrences (repeatable);
//!   - a bare `--flag` becomes `["true"]`, `--no-flag` becomes `["false"]`.
//!
//! `--name value`, `--name=value`, and repeated `--name a --name b` all work.
//! Insertion order of first-seen flags is preserved.

#[derive(Debug, Default)]
pub struct ParsedArgs {
    pub positionals: Vec<String>,
    /// For each positional, the flag it follows (`github` in `--providers google github` follows `providers`).
    pub follows: Vec<Option<String>>,
    pub flags: Flags,
}

/// Switches: the word after one is not its value, unless it is `true` or `false` (`--json sites list`).
const SWITCHES: &[&str] = &["json", "verbose", "staging", "prod", "help", "version"];

/// Order-preserving multimap of flag name → occurrences.
#[derive(Debug, Default, Clone)]
pub struct Flags {
    entries: Vec<(String, Vec<String>)>,
}

impl Flags {
    pub fn get(&self, name: &str) -> Option<&Vec<String>> {
        self.entries.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn add(&mut self, name: &str, value: String) {
        if let Some((_, v)) = self.entries.iter_mut().find(|(k, _)| k == name) {
            v.push(value);
        } else {
            self.entries.push((name.to_string(), vec![value]));
        }
    }

    /// Flag names in first-seen order (used to detect unknown flags).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(k, _)| k.as_str())
    }

    /// All (name, occurrences) entries in first-seen order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }
}

pub fn parse_args(argv: &[String]) -> ParsedArgs {
    let mut positionals = Vec::new();
    let mut follows = Vec::new();
    let mut last_flag: Option<String> = None;
    let mut flags = Flags::default();
    let mut positionals_done = false;

    let mut i = 0;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "--" {
            positionals_done = true;
            i += 1;
            continue;
        }
        if !positionals_done && tok.starts_with("--") {
            if let Some(eq) = tok.find('=') {
                last_flag = Some(tok[2..eq].to_string());
                flags.add(&tok[2..eq], tok[eq + 1..].to_string());
                i += 1;
                continue;
            }
            let name = &tok[2..];
            last_flag = Some(name.to_string());
            if let Some(stripped) = name.strip_prefix("no-") {
                flags.add(stripped, "false".to_string());
                i += 1;
                continue;
            }
            match argv.get(i + 1) {
                // `-` alone is a value: standard input.
                Some(next)
                    if (!next.starts_with('-') || next == "-")
                        && (!SWITCHES.contains(&name)
                            || matches!(next.as_str(), "true" | "false")) =>
                {
                    flags.add(name, next.clone());
                    i += 2;
                }
                _ => {
                    flags.add(name, "true".to_string());
                    i += 1;
                }
            }
            continue;
        }
        if !positionals_done && tok.starts_with('-') && tok.len() > 1 && tok != "-" {
            let short = &tok[1..];
            match short {
                "h" => flags.add("help", "true".to_string()),
                "v" => flags.add("version", "true".to_string()),
                _ => flags.add(short, "true".to_string()),
            }
            i += 1;
            continue;
        }
        positionals.push(tok.clone());
        follows.push(last_flag.clone());
        i += 1;
    }

    ParsedArgs {
        positionals,
        follows,
        flags,
    }
}

/// True if the flag is present with any truthy (non-`"false"`) occurrence.
pub fn has_flag(flags: &Flags, name: &str) -> bool {
    match flags.get(name) {
        Some(v) => v.iter().any(|x| x != "false"),
        None => false,
    }
}

/// The last value of a flag, or `dflt`.
pub fn flag_value<'a>(flags: &'a Flags, name: &str, dflt: Option<&'a str>) -> Option<&'a str> {
    match flags.get(name) {
        Some(v) if !v.is_empty() => Some(v[v.len() - 1].as_str()),
        _ => dflt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lone_dash_is_a_value() {
        let p = parse_args(&["x", "--rules", "-", "--json", "--name", "-a"].map(String::from));
        assert_eq!(p.flags.get("rules"), Some(&vec!["-".to_string()]));
        assert!(has_flag(&p.flags, "json"));
        assert_eq!(p.flags.get("name"), Some(&vec!["true".to_string()]));
        assert_eq!(p.positionals, ["x"]);
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_switch_takes_no_word() {
        let p = parse_args(&argv(&["--json", "sites", "list", "--verbose", "false"]));
        assert_eq!(p.positionals, ["sites", "list"]);
        assert!(has_flag(&p.flags, "json") && !has_flag(&p.flags, "verbose"));
        let p = parse_args(&argv(&["a", "--names", "x", "y"]));
        assert_eq!(p.follows, [None, Some("names".to_string())]);
    }

    #[test]
    fn separates_positionals_from_flags() {
        let p = parse_args(&argv(&[
            "sites", "create", "--org", "acme", "--name", "Blog",
        ]));
        assert_eq!(p.positionals, vec!["sites", "create"]);
        assert_eq!(p.flags.get("org").unwrap(), &vec!["acme".to_string()]);
        assert_eq!(p.flags.get("name").unwrap(), &vec!["Blog".to_string()]);
    }

    #[test]
    fn supports_flag_equals_value() {
        let p = parse_args(&argv(&["--backend-url=https://x.test"]));
        assert_eq!(
            p.flags.get("backend-url").unwrap(),
            &vec!["https://x.test".to_string()]
        );
    }

    #[test]
    fn bare_flag_true_and_no_flag_false() {
        let p = parse_args(&argv(&["--json", "--no-color"]));
        assert_eq!(p.flags.get("json").unwrap(), &vec!["true".to_string()]);
        assert_eq!(p.flags.get("color").unwrap(), &vec!["false".to_string()]);
        assert!(has_flag(&p.flags, "json"));
        assert!(!has_flag(&p.flags, "color"));
    }

    #[test]
    fn collects_repeated_flags() {
        let p = parse_args(&argv(&[
            "--allowed-emails",
            "a@x.com",
            "--allowed-emails",
            "b@x.com",
        ]));
        assert_eq!(
            p.flags.get("allowed-emails").unwrap(),
            &vec!["a@x.com".to_string(), "b@x.com".to_string()]
        );
    }

    #[test]
    fn does_not_consume_following_flag_as_value() {
        let p = parse_args(&argv(&["--verbose", "--org", "acme"]));
        assert_eq!(p.flags.get("verbose").unwrap(), &vec!["true".to_string()]);
        assert_eq!(p.flags.get("org").unwrap(), &vec!["acme".to_string()]);
    }

    #[test]
    fn short_aliases() {
        assert!(has_flag(&parse_args(&argv(&["-h"])).flags, "help"));
        assert!(has_flag(&parse_args(&argv(&["-v"])).flags, "version"));
    }

    #[test]
    fn flag_value_last_or_default() {
        let p = parse_args(&argv(&["--scope", "a", "--scope", "b"]));
        assert_eq!(flag_value(&p.flags, "scope", None), Some("b"));
        assert_eq!(flag_value(&p.flags, "missing", Some("d")), Some("d"));
    }
}
