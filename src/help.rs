//! Help rendering, in three tiers so a human never gets a wall of text:
//!
//! 1. `authproxy` / `authproxy help`: the built-in commands and ONE line per resource group.
//! 2. `authproxy <group> help`: that group's commands, one line each (first sentence).
//! 3. `authproxy <group> <command> --help`: the full description, the flags, an example.
//!
//! Plus `authproxy help --all` (every command, one line each) and `authproxy help --json`
//! (every command with its flags, for scripts and agents).
//!
//! Everything here is pure: it takes the commands and a `Term` (width, style) and returns
//! text. Manifest text is attacker-influenceable data, so it is `sanitize`d before it is
//! styled or printed.

use crate::json::Json;
use crate::manifest::{Command, Flag, FlagType};
use crate::output::sanitize;
use crate::term::Term;

/// Widest we wrap prose at, even on a very wide terminal (long lines are hard to read).
const MAX_PROSE_WIDTH: usize = 100;
/// Indent of every row under a heading.
const INDENT: usize = 2;
/// Gap between a row's name column and its text.
const GAP: usize = 3;
/// A name longer than this puts its text on the next line instead of widening the column.
const MAX_NAME_COLUMN: usize = 30;

/// Where a built-in command is listed on the top-level help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    GetStarted,
    Other,
}

pub struct Builtin {
    pub name: &'static str,
    pub summary: &'static str,
    pub section: Section,
    /// The text of `authproxy help <name>` / `authproxy <name> --help`.
    pub help: &'static str,
}

pub const BUILTINS: &[Builtin] = &[
    Builtin {
        name: "login",
        summary: "Sign in to AuthProxy in your browser",
        section: Section::GetStarted,
        help: "Usage: authproxy login [--read-only] [--scope \"<scopes>\"] [--profile <name>]\n\n\
               Signs in with the OAuth device grant: it prints a URL and a code, you approve in\n\
               your browser, and the session is saved for the next commands.\n\n\
               Flags\n  \
               --read-only          Ask only for read access (dashboard:read).\n  \
               --scope \"<scopes>\"   Ask for these scopes. The default is\n                       \
               \"dashboard:read dashboard:write offline_access\".\n  \
               --profile <name>     Save it as a named sign-in, next to the default one (for\n                       \
               several accounts or orgs). Other commands pick it with --profile.",
    },
    Builtin {
        name: "status",
        summary: "Show whether you're signed in, and where",
        section: Section::GetStarted,
        help: "Usage: authproxy status\n\n\
               Shows the environment you're signed in to, the granted scope and when the access\n\
               token expires. It reads the saved session only: no network call.\n\
               Exits 4 when you're not signed in.",
    },
    Builtin {
        name: "logout",
        summary: "Sign out and revoke the saved session",
        section: Section::GetStarted,
        help: "Usage: authproxy logout\n\n\
               Revokes the saved tokens and deletes them from this computer.",
    },
    Builtin {
        name: "auth",
        summary: "Print an access token for another tool (e.g. Terraform)",
        section: Section::Other,
        help: "Usage: authproxy auth print-access-token [--format text|json] [--staging] [--profile <name>]\n\n\
               Prints a valid access token from your saved sign-in, refreshing it if needed, for tools\n\
               that call AuthProxy as you (the Terraform provider, scripts). It never asks a question:\n\
               without a sign-in it exits 4; run `authproxy login` first.\n\n\
               Flags\n  \
               --format json   Print {accessToken, expiresAt, scope, apiBase, asBase, resource,\n                  \
               environment, profile} on one line instead of the bare token.\n  \
               --profile <n>   A named sign-in (`authproxy login --profile <n>`).\n\n\
               The token is a secret: don't log it or paste it anywhere.",
    },
    Builtin {
        name: "share",
        summary: "Share an app on this machine with named people, behind a sign-in",
        section: Section::GetStarted,
        help: "Usage: authproxy share <port> [--allow <emails,@domains>] [flags] [-- <connector options>]\n       \
               authproxy share --mcp [flags] -- <program> [<args>...]\n       \
               authproxy share <port> --mcp [flags]\n       \
               authproxy share list | stop <name> | rm <name>\n\n\
               Serves http://localhost:<port> at a stable https URL that only you can open, plus the people\n\
               and domains you allow. The site is named after this directory and stays after Ctrl-C.\n\
               Needs the connector (authproxy-connector) on your PATH.\n\n\
               --mcp shares an MCP server, at an address for remote MCP clients such as Claude Code. With a program\n\
               after `--`, the connector runs it and speaks stdio with it: one per MCP session, as you, with your\n\
               files. Whoever can sign in can use all its tools. With a port, your server speaks HTTP already.\n\n\
               Flags\n  \
               --allow <list>   Emails and @domains to add (comma-separated, repeatable). `*` and public\n                   \
               mail domains (@gmail.com) are refused: name the people.\n  \
               --reset-allow    The list becomes you + this run's --allow.\n  \
               --name <name>    The project name (default: this directory's name; with --mcp, plus -mcp).\n  \
               --org <org>      The organization (default: your only one).\n  \
               --to <url>       Another local target, e.g. https://localhost:8443.\n  \
               --rm             On exit, delete the site (owners, admins) or turn it off (members).\n  \
               --no-open        Don't offer to open the browser.\n  \
               --quiet, --takeover   Passed to the connector.\n  \
               --mcp-new        With --mcp and a program: also serve apps that speak only MCP 2026-07-28. All your\n                   \
               conversations in one app then share a program, instead of one each.\n\n\
               authproxy share list         Your shares in the organization.\n\
               authproxy share stop <name>  Turn a share off (nothing is deleted).\n\
               authproxy share rm <name>    Delete it (owners and admins).",
    },
    Builtin {
        name: "tunnel",
        summary: "Run the AuthProxy connector (authproxy-connector)",
        section: Section::Other,
        help: "Usage: authproxy tunnel <args...>\n\n\
               Runs authproxy-connector from your PATH with the same arguments, for example\n\
               `authproxy tunnel run <org>/<slug> --to http://localhost:3000`.\n\
               Run `authproxy tunnel --help` for the connector's own help.\n\
               To share a local app with named people, see `authproxy share`.",
    },
    Builtin {
        name: "update",
        summary: "Update authproxy (and the connector) to the latest release",
        section: Section::Other,
        help: crate::update::HELP,
    },
    Builtin {
        name: "help",
        summary: "Show help for a group or a command",
        section: Section::Other,
        help: "Usage: authproxy help [<group> [<command>]] [--all] [--json]\n\n\
               authproxy help                    The top-level commands and the resource groups.\n\
               authproxy help sites              The commands of a group (same as `authproxy sites help`).\n\
               authproxy help sites get          One command: description, flags, example.\n\
               authproxy help --all              Every command, one line each.\n\
               authproxy help --json             Every command and its flags, as JSON.",
    },
    Builtin {
        name: "version",
        summary: "Print the CLI version",
        section: Section::Other,
        help: "Usage: authproxy version   (or authproxy --version)",
    },
];

pub fn builtin(name: &str) -> Option<&'static Builtin> {
    BUILTINS.iter().find(|b| b.name == name)
}

const GLOBAL_FLAGS_HELP: &[(&str, &str)] = &[
    ("--json", "Print the raw JSON response"),
    ("--staging", "Use AuthProxy's staging environment"),
    (
        "--profile <name>",
        "Use a named sign-in (also AUTHPROXY_PROFILE)",
    ),
    ("--verbose", "Log requests to stderr (tokens are redacted)"),
    ("--no-input", "Never ask a question (also when CI is set)"),
];

// --------------------------------------------------------------------------
// text helpers
// --------------------------------------------------------------------------

fn width_of(s: &str) -> usize {
    s.chars().count()
}

/// Word-wrap `text` to `width` columns. Words are never split: a word longer than the width
/// (a URL) gets a line of its own. Whitespace runs, including newlines, collapse to one space.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if line.is_empty() {
            line.push_str(word);
        } else if width_of(&line) + 1 + width_of(word) <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(std::mem::take(&mut line));
            line.push_str(word);
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Shorten to at most `width` columns at a word boundary, ending with `…` when cut.
pub fn truncate(text: &str, width: usize) -> String {
    if width_of(text) <= width {
        return text.to_string();
    }
    let mut out = String::new();
    for word in text.split_whitespace() {
        let next = if out.is_empty() {
            width_of(word)
        } else {
            width_of(&out) + 1 + width_of(word)
        };
        if next + 1 > width {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    if out.is_empty() {
        // A single word wider than the column: cut it.
        out = text.chars().take(width.saturating_sub(1)).collect();
    }
    let trimmed = out.trim_end_matches([',', ';', ':', ' ']);
    format!("{trimmed}…")
}

/// The first sentence of `text`: up to the first `.` / `!` / `?` that ends a sentence (followed
/// by whitespace or the end), outside parentheses and backticks, and not an abbreviation such
/// as `e.g.`. The whole text when there is no such stop.
pub fn first_sentence(text: &str) -> String {
    let text = text.trim();
    let chars: Vec<char> = text.chars().collect();
    let mut depth: i32 = 0;
    let mut in_code = false;
    for i in 0..chars.len() {
        match chars[i] {
            '`' => in_code = !in_code,
            '(' | '[' | '{' if !in_code => depth += 1,
            ')' | ']' | '}' if !in_code => depth -= 1,
            '.' | '!' | '?' if !in_code && depth <= 0 => {
                let at_end = i + 1 == chars.len();
                let then_space = chars.get(i + 1).is_some_and(|c| c.is_whitespace());
                if !(at_end || then_space) {
                    continue;
                }
                let word: String = chars[..i]
                    .iter()
                    .rev()
                    .take_while(|c| !c.is_whitespace())
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
                    .to_ascii_lowercase();
                if ["e.g", "i.e", "etc", "vs", "approx", "cf"].contains(&word.as_str()) {
                    continue;
                }
                return chars[..=i].iter().collect();
            }
            _ => {}
        }
    }
    text.to_string()
}

/// Lay out `(name, text)` rows: names in one aligned column, text wrapped beside them with a
/// hanging indent (continuation lines start under the text, never under the name). A name
/// wider than the column puts its text on the next line. `max_lines` caps each row's text,
/// ending it with `…`.
fn rows(
    term: &Term,
    items: &[(String, String)],
    name_width: usize,
    max_lines: Option<usize>,
    bold_names: bool,
) -> Vec<String> {
    let text_col = INDENT + name_width + GAP;
    let text_width = term
        .width
        .min(MAX_PROSE_WIDTH + text_col)
        .saturating_sub(text_col);
    // Too narrow to put text beside the names: stack it under them.
    let stacked = text_width < 20;
    let text_width = if stacked {
        term.width.saturating_sub(INDENT + 4).max(20)
    } else {
        text_width
    };
    let mut out = Vec::new();
    for (name, text) in items {
        let shown_name = if bold_names {
            term.bold(name)
        } else {
            name.clone()
        };
        let mut lines = wrap(text, text_width);
        if let Some(max) = max_lines {
            if lines.len() > max {
                let rest = lines[max - 1..].join(" ");
                lines.truncate(max - 1);
                lines.push(truncate(&rest, text_width));
            }
        }
        let name_fits = width_of(name) <= name_width;
        if lines.is_empty() {
            out.push(format!("{}{}", " ".repeat(INDENT), shown_name));
            continue;
        }
        let (hang, first_on_own_line) = if stacked {
            (INDENT + 4, true)
        } else {
            (text_col, !name_fits)
        };
        if first_on_own_line {
            out.push(format!("{}{}", " ".repeat(INDENT), shown_name));
            for l in &lines {
                out.push(format!("{}{}", " ".repeat(hang), term.dim(l)));
            }
        } else {
            let padding = " ".repeat(name_width - width_of(name) + GAP);
            out.push(format!(
                "{}{}{}{}",
                " ".repeat(INDENT),
                shown_name,
                padding,
                term.dim(&lines[0])
            ));
            for l in &lines[1..] {
                out.push(format!("{}{}", " ".repeat(hang), term.dim(l)));
            }
        }
    }
    out
}

fn name_column(names: &[&str]) -> usize {
    names
        .iter()
        .map(|n| width_of(n))
        .filter(|w| *w <= MAX_NAME_COLUMN)
        .max()
        .unwrap_or(0)
}

// --------------------------------------------------------------------------
// grouping
// --------------------------------------------------------------------------

/// Common verbs first, in this order; the rest alphabetically.
const VERB_ORDER: &[&str] = &["list", "get", "create", "update", "delete"];

fn action_rank(action: &str) -> usize {
    VERB_ORDER
        .iter()
        .position(|v| *v == action)
        .unwrap_or(VERB_ORDER.len())
}

/// Sort a group's commands: `list, get, create, update, delete`, then alphabetically.
pub fn sort_actions(cmds: &mut [&Command]) {
    cmds.sort_by(|a, b| {
        action_rank(&a.action)
            .cmp(&action_rank(&b.action))
            .then_with(|| a.action.cmp(&b.action))
    });
}

/// The resource groups, alphabetically, each with its commands in display order.
pub fn groups(commands: &[Command]) -> Vec<(String, Vec<&Command>)> {
    let mut out: Vec<(String, Vec<&Command>)> = Vec::new();
    for c in commands {
        match out.iter_mut().find(|(g, _)| *g == c.group) {
            Some((_, v)) => v.push(c),
            None => out.push((c.group.clone(), vec![c])),
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, v) in out.iter_mut() {
        sort_actions(v);
    }
    out
}

pub fn group_commands<'a>(commands: &'a [Command], group: &str) -> Vec<&'a Command> {
    let mut v: Vec<&Command> = commands.iter().filter(|c| c.group == group).collect();
    sort_actions(&mut v);
    v
}

/// One line about a group: its actions, as many as fit in `width`, then `+N more`.
pub fn group_summary(cmds: &[&Command], width: usize) -> String {
    let actions: Vec<&str> = cmds
        .iter()
        .map(|c| {
            if c.action.is_empty() {
                c.group.as_str()
            } else {
                c.action.as_str()
            }
        })
        .collect();
    let all = actions.join(", ");
    if width_of(&all) <= width {
        return all;
    }
    let mut shown: Vec<&str> = Vec::new();
    for (i, a) in actions.iter().enumerate() {
        let rest = actions.len() - i - 1;
        let candidate = {
            let mut s = shown.clone();
            s.push(a);
            format!("{}, +{} more", s.join(", "), rest)
        };
        if width_of(&candidate) > width {
            break;
        }
        shown.push(a);
    }
    if shown.is_empty() {
        return format!("{} commands", actions.len());
    }
    format!(
        "{}, +{} more",
        shown.join(", "),
        actions.len() - shown.len()
    )
}

/// Make manifest prose read as CLI help: an operationId it mentions (`sites_tunnel_get`,
/// written for agents calling the API) becomes the command to type
/// (`authproxy sites tunnel-get`). Also strips control characters.
pub fn humanize(text: &str, commands: &[Command]) -> String {
    let text = sanitize(text);
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    let mut prev_backtick = false;
    let flush = |word: &mut String, out: &mut String, quoted: bool| {
        if word.contains('_') {
            if let Some(c) = commands.iter().find(|c| c.operation_id == *word) {
                if quoted {
                    out.push_str(&format!("authproxy {}", c.name));
                } else {
                    out.push_str(&format!("`authproxy {}`", c.name));
                }
                word.clear();
                return;
            }
        }
        out.push_str(word);
        word.clear();
    };
    for ch in text.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' {
            if word.is_empty() {
                prev_backtick = out.ends_with('`');
            }
            word.push(ch);
        } else {
            let quoted = prev_backtick && ch == '`';
            flush(&mut word, &mut out, quoted);
            out.push(ch);
        }
    }
    flush(&mut word, &mut out, false);
    out
}

/// The one-line text for a command in a list: the first sentence of its full description.
pub fn command_line_text(c: &Command, commands: &[Command]) -> String {
    humanize(&first_sentence(c.long_text()), commands)
}

// --------------------------------------------------------------------------
// tier 1: top level
// --------------------------------------------------------------------------

/// Why the top-level help shows a sign-in banner.
pub fn render_top(
    term: &Term,
    version: &str,
    commands: Option<&[Command]>,
    banner: Option<&str>,
) -> String {
    let mut out: Vec<String> = Vec::new();
    if let Some(b) = banner {
        out.push(term.bold(b));
        out.push(String::new());
    }
    out.push(format!(
        "{} {}",
        term.bold("authproxy"),
        term.dim(&format!(
            "{version}: manage your AuthProxy organization from the terminal"
        ))
    ));
    out.push(String::new());
    out.push("Usage: authproxy <command> [flags]".to_string());

    let grouped = commands.map(groups).unwrap_or_default();
    let mut names: Vec<&str> = BUILTINS.iter().map(|b| b.name).collect();
    names.extend(grouped.iter().map(|(g, _)| g.as_str()));
    names.extend(GLOBAL_FLAGS_HELP.iter().map(|(f, _)| *f));
    let nw = name_column(&names);
    let text_width = term
        .width
        .min(MAX_PROSE_WIDTH + INDENT + nw + GAP)
        .saturating_sub(INDENT + nw + GAP)
        .max(20);

    let builtin_rows = |section: Section| -> Vec<(String, String)> {
        BUILTINS
            .iter()
            .filter(|b| b.section == section)
            .map(|b| (b.name.to_string(), b.summary.to_string()))
            .collect()
    };

    out.push(String::new());
    out.push(term.bold("Get started"));
    out.extend(rows(
        term,
        &builtin_rows(Section::GetStarted),
        nw,
        None,
        false,
    ));

    out.push(String::new());
    out.push(term.bold("Resources"));
    if grouped.is_empty() {
        let msg = if commands.is_none() {
            "Sign in to see them: they come from the AuthProxy API. Run `authproxy login`."
        } else {
            "None: the API manifest lists no commands."
        };
        for l in wrap(msg, term.width.saturating_sub(INDENT).min(MAX_PROSE_WIDTH)) {
            out.push(format!("{}{}", " ".repeat(INDENT), term.dim(&l)));
        }
    } else {
        let items: Vec<(String, String)> = grouped
            .iter()
            .map(|(g, cmds)| (g.clone(), group_summary(cmds, text_width)))
            .collect();
        out.extend(rows(term, &items, nw, Some(1), false));
    }

    out.push(String::new());
    out.push(term.bold("Other"));
    out.extend(rows(term, &builtin_rows(Section::Other), nw, None, false));

    out.push(String::new());
    out.push(term.bold("Global flags"));
    let flag_rows: Vec<(String, String)> = GLOBAL_FLAGS_HELP
        .iter()
        .map(|(f, d)| (f.to_string(), d.to_string()))
        .collect();
    out.extend(rows(term, &flag_rows, nw, None, false));

    out.push(String::new());
    out.extend(wrap(
        if grouped.is_empty() {
            "Run `authproxy help <command>` for a built-in command's help."
        } else {
            "Run `authproxy <group> help` for its commands, or `authproxy help --all` for all of them."
        },
        term.width,
    ));
    out.join("\n")
}

// --------------------------------------------------------------------------
// tier 2: a group
// --------------------------------------------------------------------------

pub fn render_group(term: &Term, group: &str, cmds: &[&Command], all: &[Command]) -> String {
    let mut out = vec![
        format!(
            "{} {}",
            term.bold(&format!("authproxy {group}")),
            term.dim(&format!(
                "({} command{})",
                cmds.len(),
                if cmds.len() == 1 { "" } else { "s" }
            ))
        ),
        String::new(),
        format!("Usage: authproxy {group} <command> [flags]"),
        String::new(),
        term.bold("Commands"),
    ];
    let names: Vec<&str> = cmds.iter().map(|c| c.action.as_str()).collect();
    let items: Vec<(String, String)> = cmds
        .iter()
        .map(|c| (c.action.clone(), command_line_text(c, all)))
        .collect();
    out.extend(rows(term, &items, name_column(&names), Some(2), false));
    out.push(String::new());
    out.extend(wrap(
        &format!("Run `authproxy {group} <command> --help` for a command's flags and an example."),
        term.width,
    ));
    out.join("\n")
}

// --------------------------------------------------------------------------
// tier 3: one command
// --------------------------------------------------------------------------

/// The value placeholder of a flag: `<string>`, `<web|mcp|api>`, `<true|false>`.
fn flag_value_label(f: &Flag) -> String {
    let base = match f.flag_type {
        FlagType::Array => f.items_type.unwrap_or(FlagType::String),
        other => other,
    };
    let inner = match (&f.enum_values, base) {
        (Some(e), _) if !e.is_empty() && width_of(&e.join("|")) <= 24 => sanitize(&e.join("|")),
        (_, FlagType::Boolean) => "true|false".to_string(),
        (_, t) => t.label().to_string(),
    };
    let dots = if f.flag_type == FlagType::Array {
        "..."
    } else {
        ""
    };
    let null = if f.nullable { "|null" } else { "" };
    format!("<{inner}{null}>{dots}")
}

fn flag_text(f: &Flag, all: &[Command]) -> String {
    let mut parts: Vec<String> = Vec::new();
    if f.required {
        parts.push("Required.".to_string());
    }
    if let Some(d) = &f.description {
        let d = sanitize(d.trim());
        if !d.is_empty() {
            parts.push(humanize(&d, all));
        }
    }
    if let Some(e) = &f.enum_values {
        if !e.is_empty() && width_of(&e.join("|")) > 24 {
            parts.push(format!("One of: {}.", sanitize(&e.join(", "))));
        }
    }
    if let Some(d) = f.default.as_ref().filter(|_| !f.required) {
        parts.push(format!("Default: {}.", sanitize(d)));
    }
    if f.flag_type == FlagType::Array {
        parts.push("Repeat the flag or separate values with commas.".to_string());
    }
    if let Some(shape) = &f.shape {
        let what = if shape.list {
            "JSON list of objects"
        } else {
            "JSON object"
        };
        let keys = if shape.keys.is_empty() {
            String::new()
        } else {
            format!(" with {}", sanitize(&shape.keys.join(", ")))
        };
        parts.push(format!(
            "{what}{keys}. `@file.json` reads a file, `-` standard input."
        ));
    }
    if f.nullable {
        parts.push("`null` removes the value.".to_string());
    }
    parts.join(" ")
}

/// One argument for a POSIX shell, quoted when it has to be.
fn shell_quote(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._:/@,=+-".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// A sample value for a flag in the example invocation.
fn example_value(f: &Flag) -> String {
    if let Some(v) = &f.example {
        return shell_quote(&sanitize(v));
    }
    if let Some(first) = f.enum_values.as_ref().and_then(|e| e.first()) {
        return sanitize(first);
    }
    match f.flag_type {
        FlagType::Boolean => "true".to_string(),
        FlagType::Integer | FlagType::Number => "10".to_string(),
        _ => format!("<{}>", f.name),
    }
}

/// The example invocation (the required flags, and those of the API document's example), as lines that fit `width`: a long one is
/// continued with ` \` (copy-pastes into a POSIX shell), never split inside a flag.
pub fn example(c: &Command, width: usize) -> Vec<String> {
    let mut parts = vec![format!("authproxy {}", c.name)];
    for f in c.flags.iter().filter(|f| f.in_example) {
        parts.push(format!("--{} {}", f.name, example_value(f)));
    }
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for p in parts {
        if line.is_empty() {
            line = p;
        } else if width_of(&line) + 1 + width_of(&p) + 2 <= width {
            line.push(' ');
            line.push_str(&p);
        } else {
            lines.push(format!("{line} \\"));
            line = format!("    {p}");
        }
    }
    lines.push(line);
    lines
}

pub fn render_command(term: &Term, c: &Command, all: &[Command]) -> String {
    let prose_width = term.width.min(MAX_PROSE_WIDTH);
    let mut out = vec![term.bold(&format!("authproxy {}", c.name)), String::new()];
    for l in wrap(&humanize(c.long_text(), all), prose_width) {
        out.push(l);
    }

    let mut flags: Vec<&Flag> = c.flags.iter().filter(|f| f.required).collect();
    flags.extend(c.flags.iter().filter(|f| !f.required));
    if !flags.is_empty() {
        out.push(String::new());
        out.push(term.bold("Flags"));
        let items: Vec<(String, String)> = flags
            .iter()
            .map(|f| {
                (
                    format!("--{} {}", f.name, flag_value_label(f)),
                    flag_text(f, all),
                )
            })
            .collect();
        let names: Vec<&str> = items.iter().map(|(n, _)| n.as_str()).collect();
        out.extend(rows(term, &items, name_column(&names), None, false));
    }

    out.push(String::new());
    out.push(term.bold("Example"));
    for l in example(c, prose_width.saturating_sub(INDENT)) {
        out.push(format!("{}{l}", " ".repeat(INDENT)));
    }

    out.push(String::new());
    let mut meta = Vec::new();
    if let Some(scope) = &c.scope {
        meta.push(format!("Needs the {} scope.", sanitize(scope)));
    }
    meta.push(format!("API: {} {}", c.method, sanitize(&c.path_template)));
    for l in wrap(&meta.join(" "), prose_width) {
        out.push(term.dim(&l));
    }
    if let Some(url) = &c.docs_url {
        out.push(term.dim(&format!("Docs: {}", sanitize(url))));
    }
    for l in wrap(
        "Global flags: --json, --staging, --verbose, --no-input (see `authproxy help`).",
        prose_width,
    ) {
        out.push(term.dim(&l));
    }
    out.join("\n")
}

// --------------------------------------------------------------------------
// full listings
// --------------------------------------------------------------------------

/// `authproxy help --all`: every command, one line each, grouped.
pub fn render_all(term: &Term, commands: &[Command]) -> String {
    let grouped = groups(commands);
    let names: Vec<&str> = commands.iter().map(|c| c.name.as_str()).collect();
    let nw = name_column(&names);
    let mut out = Vec::new();
    for (i, (_, cmds)) in grouped.iter().enumerate() {
        if i > 0 {
            out.push(String::new());
        }
        let items: Vec<(String, String)> = cmds
            .iter()
            .map(|c| (c.name.clone(), command_line_text(c, commands)))
            .collect();
        out.extend(rows(term, &items, nw, Some(1), false));
    }
    out.join("\n")
}

fn flag_json(f: &Flag) -> Json {
    let mut o = vec![
        ("name".to_string(), Json::Str(f.name.clone())),
        ("type".to_string(), Json::Str(f.flag_type.label().into())),
        ("required".to_string(), Json::Bool(f.required)),
    ];
    if let Some(t) = f.items_type {
        o.push(("items".into(), Json::Str(t.label().into())));
    }
    if let Some(e) = &f.enum_values {
        o.push((
            "enum".into(),
            Json::Arr(e.iter().map(|v| Json::Str(v.clone())).collect()),
        ));
    }
    if f.nullable {
        o.push(("nullable".into(), Json::Bool(true)));
    }
    if let Some(d) = &f.default {
        o.push(("default".into(), Json::Str(d.clone())));
    }
    if let Some(d) = &f.description {
        o.push(("description".into(), Json::Str(d.clone())));
    }
    Json::Obj(o)
}

/// `authproxy help --json`: every command with its flags (complete, for scripts and agents).
pub fn render_json(commands: &[Command]) -> String {
    let opt = |v: Option<&str>| v.map(|s| Json::Str(s.to_string())).unwrap_or(Json::Null);
    let items = commands
        .iter()
        .map(|c| {
            Json::Obj(vec![
                ("command".into(), Json::Str(c.name.clone())),
                ("group".into(), Json::Str(c.group.clone())),
                ("action".into(), Json::Str(c.action.clone())),
                ("operationId".into(), Json::Str(c.operation_id.clone())),
                ("method".into(), Json::Str(c.method.clone())),
                ("path".into(), Json::Str(c.path_template.clone())),
                ("title".into(), opt(c.title())),
                ("description".into(), Json::Str(c.long_text().to_string())),
                ("scope".into(), opt(c.scope.as_deref())),
                ("docs".into(), opt(c.docs_url.as_deref())),
                (
                    "flags".into(),
                    Json::Arr(c.flags.iter().map(flag_json).collect()),
                ),
            ])
        })
        .collect();
    Json::Arr(items).to_pretty()
}

// --------------------------------------------------------------------------
// "did you mean"
// --------------------------------------------------------------------------

/// Edit distance where swapping two adjacent letters counts as one edit (`sties` → `sites`).
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[a.len()][b.len()]
}

/// The closest candidate to a mistyped name: a small edit distance, or a candidate that
/// contains it (`identity` → `identity-providers`, `policies` → `access-policies`).
pub fn suggest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let input = input.to_ascii_lowercase();
    if input.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &'a str)> = None;
    for &c in candidates {
        let d = edit_distance(&input, c);
        let close = d <= (width_of(&input) / 3).max(1);
        let contains = width_of(&input) >= 3 && (c.starts_with(&input) || c.contains(&input));
        if !(close || contains) {
            continue;
        }
        // Prefer close edits, then containment; ties go to the shorter candidate.
        let score = if close { d } else { 10 + width_of(c) };
        if best.is_none_or(|(s, _)| score < s) {
            best = Some((score, c));
        }
    }
    best.map(|(_, c)| c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::sample_manifest;
    use crate::manifest::build_commands;

    fn cmds() -> Vec<Command> {
        build_commands(&sample_manifest()).unwrap()
    }

    #[test]
    fn wraps_on_words_only() {
        assert_eq!(
            wrap("the quick brown fox jumps", 10),
            vec!["the quick", "brown fox", "jumps"]
        );
        // A word wider than the line is never split.
        assert_eq!(
            wrap("see https://authproxy.app/docs/x now", 8),
            vec!["see", "https://authproxy.app/docs/x", "now"]
        );
        assert_eq!(wrap("  a \n b  ", 80), vec!["a b"]);
        assert!(wrap("", 10).is_empty());
    }

    #[test]
    fn truncates_at_word_boundaries() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("one two three four", 12), "one two…");
        assert_eq!(truncate("abcdefghijkl", 5), "abcd…");
    }

    #[test]
    fn first_sentence_skips_parentheses_code_and_abbreviations() {
        assert_eq!(
            first_sentence("Org-wide analytics (requests, users). Pro only."),
            "Org-wide analytics (requests, users)."
        );
        assert_eq!(
            first_sentence("Limit hosts (e.g. claude.ai. Or not). Second."),
            "Limit hosts (e.g. claude.ai. Or not)."
        );
        assert_eq!(
            first_sentence("Use a slug, e.g. blog. Then more."),
            "Use a slug, e.g. blog."
        );
        assert_eq!(first_sentence("Run `a. b` here. Next."), "Run `a. b` here.");
        assert_eq!(first_sentence("No stop at all"), "No stop at all");
        assert_eq!(
            first_sentence("Version 1.2 is out. Yes."),
            "Version 1.2 is out."
        );
    }

    #[test]
    fn top_level_lists_groups_not_commands() {
        let c = cmds();
        let text = render_top(&Term::plain(80), "0.3.0", Some(&c), None);
        assert!(text.contains("Get started"));
        assert!(text.contains("Resources"));
        assert!(text.contains("Other"));
        assert!(text.contains("\n  sites "));
        assert!(text.contains("\n  orgs "));
        assert!(text.contains("list, create, access-logs, update-backend"));
        assert!(text.contains("Run `authproxy <group> help`"));
        // Only the top level: no per-command descriptions.
        assert!(!text.contains("Create a site in an organization"));
        assert!(text.lines().all(|l| l.chars().count() <= 80), "{text}");
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn top_level_signed_out_without_commands() {
        let text = render_top(
            &Term::plain(80),
            "0.3.0",
            None,
            Some("You're not signed in. Run `authproxy login` to get started."),
        );
        assert!(text.starts_with("You're not signed in."));
        assert!(text.contains("login"));
        assert!(text.contains("Sign in to see them"));
    }

    #[test]
    fn top_level_is_styled_only_with_color() {
        let c = cmds();
        let color = Term {
            color: true,
            ..Term::plain(80)
        };
        assert!(render_top(&color, "0.3.0", Some(&c), None).contains("\u{1b}[1m"));
    }

    #[test]
    fn group_summary_fits_and_counts() {
        let c = cmds();
        let sites = group_commands(&c, "sites");
        assert_eq!(
            group_summary(&sites, 80),
            "list, create, access-logs, update-backend"
        );
        assert_eq!(group_summary(&sites, 21), "list, create, +2 more");
        assert_eq!(group_summary(&sites, 20), "list, +3 more");
        assert_eq!(group_summary(&sites, 5), "4 commands");
    }

    #[test]
    fn group_help_lists_first_sentences_aligned() {
        let c = cmds();
        let sites = group_commands(&c, "sites");
        let text = render_group(&Term::plain(60), "sites", &sites, &c);
        assert!(text.contains("authproxy sites (4 commands)"));
        let list_line = text.lines().find(|l| l.starts_with("  list")).unwrap();
        let create_line = text.lines().find(|l| l.starts_with("  create")).unwrap();
        // Text starts in the same column on every row.
        let col = |l: &str| l.find(|ch: char| ch.is_uppercase()).unwrap();
        assert_eq!(col(list_line), col(create_line));
        assert!(text.lines().all(|l| l.chars().count() <= 60), "{text}");
        assert!(text.contains("Run `authproxy sites <command> --help`"));
    }

    #[test]
    fn command_help_has_flags_and_example() {
        let c = cmds();
        let create = c.iter().find(|c| c.name == "sites create").unwrap();
        let text = render_command(&Term::plain(80), create, &c);
        assert!(text.starts_with("authproxy sites create\n"));
        assert!(text.contains("--org <string>"));
        assert!(text.contains("Required."));
        assert!(text.contains("--allowed-providers <google|github|microsoft>..."));
        assert!(text.contains("Repeat the flag"));
        assert!(text.contains("--site-type <web|mcp|api>"));
        assert!(text.contains(
            "  authproxy sites create --org <org> --name <name> --slug <slug> \\\n      --backend-url <backend-url>"
        ), "{text}");
        assert!(text.contains("Needs the dashboard:write scope."));
        assert!(text.contains("API: POST /api/{org}/sites"));
        // Required flags come first.
        let org = text.find("--org <").unwrap();
        let site_type = text.find("--site-type <").unwrap();
        assert!(org < site_type);
    }

    #[test]
    fn json_flags_show_their_keys_and_a_quoted_example() {
        let doc = crate::json::parse(
            r#"{"paths":{"/api/p":{"post":{"operationId":"policies_create","requestBody":{"content":{"application/json":{"example":{"rules":{"emails":["o'neil@x.com"]}},
            "schema":{"type":"object","required":["rules"],"properties":{"rules":{"type":"object","required":["b"],"properties":{"a":{"type":"string"},"b":{"type":"string"}}},"list":{"type":"array","items":{"type":"object"}}}}}}}}}}}"#,
        )
        .unwrap();
        let c = crate::manifest::build_commands(&doc).unwrap();
        let text = render_command(&Term::plain(100), &c[0], &c);
        assert!(text.contains("--rules <json>"), "{text}");
        assert!(text.contains("JSON object with b, a."));
        assert!(text.contains("JSON list of objects."));
        assert!(text.contains("`@file.json` reads a file"));
        assert!(
            text.contains(r#"--rules '{"emails":["o'\''neil@x.com"]}'"#),
            "{text}"
        );
        assert!(!text.contains("--list '"), "not in the example: {text}");
        assert_eq!(shell_quote("<name>"), "'<name>'");
        assert_eq!(shell_quote("a@x.com,b:1"), "a@x.com,b:1");
    }

    #[test]
    fn help_says_how_to_empty_a_nullable_flag() {
        let mut c = cmds();
        let i = c.iter().position(|c| c.name == "sites create").unwrap();
        let f = c[i].flags.iter_mut().find(|f| f.name == "slug").unwrap();
        f.nullable = true;
        let text = render_command(&Term::plain(80), &c[i], &c);
        assert!(text.contains("--slug <string|null>"), "{text}");
        assert!(text.contains("`null` removes the value."));
        let json = render_json(&c);
        assert_eq!(
            json.matches("\"nullable\":true").count() + json.matches("\"nullable\": true").count(),
            1
        );
    }

    #[test]
    fn long_text_wraps_with_hanging_indent() {
        let items = vec![(
            "name".to_string(),
            "alpha beta gamma delta epsilon zeta eta theta iota kappa".to_string(),
        )];
        let out = rows(&Term::plain(40), &items, 4, None, false);
        assert_eq!(out[0], "  name   alpha beta gamma delta epsilon");
        assert_eq!(out[1], "         zeta eta theta iota kappa");
    }

    #[test]
    fn operation_ids_become_commands() {
        let c = cmds();
        assert_eq!(
            humanize("then call sites_list, or `orgs_list`.", &c),
            "then call `authproxy sites list`, or `authproxy orgs list`."
        );
        // Unknown snake_case words are left alone.
        assert_eq!(humanize("set backend_url here", &c), "set backend_url here");
    }

    #[test]
    fn example_wraps_between_flags() {
        let c = cmds();
        let create = c.iter().find(|c| c.name == "sites create").unwrap();
        let lines = example(create, 40);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|l| l.chars().count() <= 40), "{lines:?}");
        assert!(lines[..lines.len() - 1].iter().all(|l| l.ends_with(" \\")));
        assert!(lines[1..].iter().all(|l| l.starts_with("    --")));
    }

    #[test]
    fn json_listing_is_complete() {
        let c = cmds();
        let parsed = crate::json::parse(&render_json(&c)).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), c.len());
        let create = arr
            .iter()
            .find(|x| x.get_str("command") == Some("sites create"))
            .unwrap();
        assert_eq!(create.get_str("operationId"), Some("sites_create"));
        assert!(!create.get("flags").unwrap().as_array().unwrap().is_empty());
    }

    #[test]
    fn suggestions() {
        let groups = ["access-policies", "identity-providers", "sites", "orgs"];
        assert_eq!(suggest("site", &groups), Some("sites"));
        assert_eq!(suggest("sties", &groups), Some("sites"));
        assert_eq!(suggest("identity", &groups), Some("identity-providers"));
        assert_eq!(suggest("policies", &groups), Some("access-policies"));
        assert_eq!(suggest("zzz", &groups), None);
    }

    #[test]
    fn manifest_text_is_sanitized() {
        let mut c = cmds();
        c[0].summary = "Evil \u{1b}]52;c;x\u{07} text.".into();
        c[0].description = None;
        let text = render_command(&Term::plain(80), &c[0], &c);
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{07}'));
    }
}
