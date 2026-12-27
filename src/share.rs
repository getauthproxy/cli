//! `authproxy share …` (AuthProxy ADR-063): an app on this machine, behind a sign-in, in one command.
//!
//! - `authproxy share <port>` calls the control plane's `sites_share` (`POST /api/<org>/shares`): it creates or reuses
//!   **your** tunnel site for this project (the directory name, or `--name`), allows you, and adds the people and
//!   domains of `--allow`. Then it runs the connector (`authproxy-connector run <org>/<slug> --to <target>`) as a
//!   child process, and can open the URL once the tunnel is up.
//! - Ctrl-C stops the connector; the site, its URL and its access log stay. `--rm` deletes the site afterwards (owners
//!   and admins), or turns it off for members (deleting needs an owner or admin).
//! - `authproxy share --mcp -- <program>` shares an MCP server that speaks stdio (the connector runs it), and
//!   `authproxy share <port> --mcp` one that speaks HTTP. Both make a site of type MCP: MCP clients can't sign in to a
//!   web site.
//! - `authproxy share list | stop <name> | rm <name>`.
//!
//! **Credentials:** none are passed to the connector. It uses its own login or reads this CLI's session (its README §
//! Credentials). **Lookup:** absolute `PATH` entries only, as `authproxy tunnel`. **Signals:** while the connector
//! runs, this process ignores Ctrl-C (the connector, in the same process group, gets it and stops cleanly), so `--rm`
//! still runs after it.

use crate::args::{self, Flags};
use crate::config::{EnvConfig, EnvName};
use crate::error::AppError;
use crate::httpcore::Http;
use crate::json::Json;
use crate::output::sanitize;
use crate::tunnel::{self, CONNECTOR_BIN, EXIT_NOT_FOUND};
use crate::urlenc::encode_uri_component;
use std::path::{Path, PathBuf};

/// The side effects `share` needs beyond HTTP and the terminal (injected, so tests run no process).
pub trait ProcessHost {
    /// The connector program, from absolute `PATH` entries.
    fn find_connector(&self) -> Option<PathBuf>;
    /// Whether this connector knows an option (its help says so). An older one may not.
    fn connector_knows(&self, program: &Path, option: &str) -> bool;
    /// Hand this process over to the connector (Unix `exec`; Windows: run it and return its exit code), as
    /// `authproxy tunnel` does. Used when nothing has to run after the connector: signals are then the connector's own.
    fn exec(&self, program: &Path, args: &[String]) -> i32;
    /// Take over Ctrl-C, SIGTERM and SIGHUP for this process, BEFORE the child exists: while a child runs, each signal
    /// is forwarded to it once (as SIGTERM, from the thread that owns it); with no child running (before the spawn, or
    /// during `--rm` after it was reaped) a signal exits this process with status 130. An error means signals can't
    /// be watched: nothing is spawned then, so no connector is ever left detached.
    fn watch_signals(&self) -> Result<(), String>;
    /// Start the connector as a child, sharing this terminal. On Unix it gets its own process group, so the terminal's
    /// Ctrl-C reaches only this process, which forwards it: exactly one signal per keypress.
    fn start(&self, program: &Path, args: &[String]) -> std::io::Result<Box<dyn RunningChild>>;
    /// Open an https URL in the default browser. False when that isn't possible.
    fn open_url(&self, url: &str) -> bool;
    /// The current directory's name (the default project name).
    fn cwd_name(&self) -> Option<String>;
}

/// A running connector.
pub trait RunningChild {
    /// The exit code once it has exited, else `None`.
    fn try_wait(&mut self) -> std::io::Result<Option<i32>>;
    /// Wait for it and return its exit code.
    fn wait(&mut self) -> std::io::Result<i32>;
}

/// What a `share` run needs (a slice of `cli::Deps`, so this module doesn't depend on it).
pub struct ShareDeps<'a> {
    pub out: &'a dyn Fn(&str),
    pub err: &'a dyn Fn(&str),
    pub sleep: &'a dyn Fn(u64),
    pub prompt: &'a dyn Fn(&str) -> Option<String>,
    pub interactive: bool,
    pub host: &'a dyn ProcessHost,
}

const SHARE_FLAGS: &[&str] = &[
    "allow",
    "reset-allow",
    "name",
    "org",
    "to",
    "rm",
    "mcp",
    "mcp-new",
    // Handed to the connector: with `--mcp`, what follows `--` is the program.
    "quiet",
    "takeover",
    // `--no-open` arrives as `open=false` (the parser's `--no-X` rule).
    "open",
    // Global flags, read by `cli::run`.
    "staging",
    "profile",
    "json",
    "verbose",
    "help",
];

/// How long to wait for the tunnel before giving up on opening the browser.
const OPEN_WAIT_MS: u64 = 30_000;
const OPEN_POLL_MS: u64 = 1_000;

/// `share` and its subcommands. `argv` is the whole command line (without the program name), starting at `share`.
pub fn run(
    env: &EnvConfig,
    argv: &[String],
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
) -> Result<i32, AppError> {
    // Everything after `--` goes to the connector untouched.
    let (head, passthrough) = match argv.iter().position(|a| a == "--") {
        Some(i) => (&argv[..i], argv[i + 1..].to_vec()),
        None => (argv, Vec::new()),
    };
    // `share`'s switches never take a value: the generic parser would make `--reset-allow alice@x.com` swallow the
    // address. Written as `--x=true`, the next word stays an argument.
    let head: Vec<String> = head
        .iter()
        .map(|a| match a.as_str() {
            "--rm" | "--reset-allow" | "--open" | "--mcp" | "--mcp-new" | "--quiet"
            | "--takeover" => {
                format!("{a}=true")
            }
            "--no-open" => "--open=false".to_string(),
            _ => a.clone(),
        })
        .collect();
    let parsed = args::parse_args(&head);
    if let Some(bad) = parsed.flags.names().find(|n| !SHARE_FLAGS.contains(n)) {
        return Err(AppError::Usage(format!(
            "unknown flag --{bad} for `authproxy share` (connector options go after `--`)"
        )));
    }
    let flags = &parsed.flags;
    let pos = &parsed.positionals[1..]; // after `share`
    match pos.first().map(String::as_str) {
        Some("list") => cmd_list(env, flags, bearer, http, d),
        Some("stop") => cmd_stop(env, pos.get(1), flags, bearer, http, d, false),
        Some("rm") => cmd_stop(env, pos.get(1), flags, bearer, http, d, true),
        Some(_) | None => cmd_share(env, pos, flags, passthrough, bearer, http, d),
    }
}

// --------------------------------------------------------------------------
// pure helpers
// --------------------------------------------------------------------------

/// The local target: `--to`, else `http://localhost:<port>`.
pub fn target_for(port: Option<&str>, to: Option<&str>) -> Result<String, AppError> {
    if let Some(to) = to {
        let ok = (to.starts_with("http://") || to.starts_with("https://"))
            && !to.contains(char::is_whitespace)
            && to.len() <= 2048;
        if !ok {
            return Err(AppError::Usage(format!(
                "--to must be http(s)://host[:port], got {}",
                sanitize(to)
            )));
        }
        return Ok(to.trim_end_matches('/').to_string());
    }
    let Some(port) = port else {
        return Err(AppError::Usage(
            "usage: authproxy share <port> [--allow <emails,@domains>] (or --to <url>)".into(),
        ));
    };
    match port.parse::<u32>() {
        Ok(p) if (1..=65535).contains(&p) && port.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(format!("http://localhost:{p}"))
        }
        _ => Err(AppError::Usage(format!(
            "`{}` is not a port (1-65535)",
            sanitize(port)
        ))),
    }
}

/// `--allow a@x.com,@team.com --allow b@y.com` → each entry, trimmed, empties dropped. The server checks them.
pub fn allow_entries(flags: &Flags) -> Vec<String> {
    flags
        .get("allow")
        .map(|vs| {
            vs.iter()
                .flat_map(|v| v.split(','))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "true")
                .collect()
        })
        .unwrap_or_default()
}

/// What is shared.
#[derive(Debug, Clone, PartialEq)]
pub enum What {
    /// An app at a local address.
    App(String),
    /// An MCP server at a local address (`share <port> --mcp`).
    McpHttp(String),
    /// A program that speaks MCP on stdin and stdout (`share --mcp -- <program>`), run by the connector.
    McpProgram(Vec<String>),
}

impl What {
    pub fn is_mcp(&self) -> bool {
        !matches!(self, What::App(_))
    }
}

/// The default project name. An MCP server gets its own, so that a project can share its app too.
pub fn default_name(cwd: Option<String>, mcp: bool) -> String {
    let name = cwd
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| "local-app".to_string());
    if mcp && !name.trim().to_ascii_lowercase().ends_with("mcp") {
        format!("{}-mcp", name.trim())
    } else {
        name
    }
}

/// The `sites_share` request body.
pub fn share_body(name: &str, what: &What, allow: &[String], reset: bool) -> Json {
    let mut fields = vec![("name".to_string(), Json::Str(name.to_string()))];
    if let What::App(target) | What::McpHttp(target) = what {
        fields.push(("localUrlHint".to_string(), Json::Str(target.to_string())));
    }
    if what.is_mcp() {
        fields.push(("siteType".to_string(), Json::Str("mcp".to_string())));
    }
    if !allow.is_empty() || reset {
        fields.push((
            "allow".to_string(),
            Json::Arr(allow.iter().map(|a| Json::Str(a.clone())).collect()),
        ));
    }
    if reset {
        fields.push(("replaceAllow".to_string(), Json::Bool(true)));
    }
    Json::Obj(fields)
}

/// The connector's arguments. `options`: its own (`--quiet`, and what followed `--`, except with a program).
pub fn connector_args(
    env: &EnvConfig,
    org: &str,
    slug: &str,
    what: &What,
    options: &[String],
) -> Vec<String> {
    let mut a = vec!["run".to_string(), format!("{org}/{slug}")];
    match what {
        What::App(target) | What::McpHttp(target) => {
            a.extend(["--to".to_string(), target.to_string()])
        }
        What::McpProgram(_) => {}
    }
    // With a port too: the connector then keeps callers from telling the server which folders to open.
    if what.is_mcp() {
        a.push("--mcp".to_string());
    }
    if env.name == EnvName::Staging {
        a.push("--staging".to_string());
    }
    a.extend(options.iter().cloned());
    if let What::McpProgram(program) = what {
        a.push("--".to_string());
        a.extend(program.iter().cloned());
    }
    a
}

/// Only a plain `https://host[:port]/` URL is ever handed to the OS opener (no spaces, quotes or shell syntax).
pub fn safe_site_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.strip_suffix('/').unwrap_or(rest);
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':'
        })
}

/// Who may sign in, as one line: `you (me@x.com), alice@y.com, anyone @team.com`.
pub fn who_line(owner: &str, allow: Option<&Json>) -> String {
    let Some(allow) = allow.filter(|a| a.is_object()) else {
        return "as set by the site's access policies (see the dashboard)".to_string();
    };
    let mut parts = vec![format!("you ({})", sanitize(owner))];
    for e in allow.get("emails").and_then(Json::as_array).unwrap_or(&[]) {
        match e.as_str() {
            // Set in the dashboard: the share can't add it, but it must not read as a person.
            Some("*") => parts.push("anyone signed in".to_string()),
            Some(e) if e != owner => parts.push(sanitize(e)),
            _ => {}
        }
    }
    for dom in allow.get("domains").and_then(Json::as_array).unwrap_or(&[]) {
        if let Some(dom) = dom.as_str() {
            parts.push(format!("anyone @{}", sanitize(dom)));
        }
    }
    parts.join(", ")
}

// --------------------------------------------------------------------------
// API calls
// --------------------------------------------------------------------------

fn api_err(status: u16, body: &Json, what: &str) -> AppError {
    let message = body
        .get_str("message")
        .map(sanitize)
        .unwrap_or_else(|| format!("HTTP {status}"));
    match status {
        401 => AppError::Relogin(
            "Your session is no longer valid. Run `authproxy login` to sign in again.".into(),
        ),
        _ => {
            let details = crate::cli::issue_lines(body, &|field| {
                Some(match field {
                    "name" | "allow" => field.to_string(),
                    "replaceAllow" => "reset-allow".to_string(),
                    "localUrlHint" => "to".to_string(),
                    "siteType" => "mcp".to_string(),
                    _ => return None,
                })
            });
            let lines = std::iter::once(format!("{what}: {message}")).chain(details);
            AppError::Generic(lines.collect::<Vec<_>>().join("\n"))
        }
    }
}

fn request(
    http: &Http,
    url: &str,
    method: &str,
    body: Option<&Json>,
    bearer: &str,
) -> Result<(u16, Json), AppError> {
    http.authed_request(url, method, body, bearer)
        .map_err(|e| AppError::Generic(format!("Can't reach AuthProxy: {e}")))
}

/// The organization: `--org`, the only one, or a choice (interactive).
fn pick_org(
    env: &EnvConfig,
    flags: &Flags,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
) -> Result<String, AppError> {
    if let Some(org) = args::flag_value(flags, "org", None) {
        return Ok(org.to_string());
    }
    let (status, body) = request(
        http,
        &format!("{}/api/orgs", env.api_base),
        "GET",
        None,
        bearer,
    )?;
    if status != 200 {
        return Err(api_err(status, &body, "listing your organizations"));
    }
    let orgs: Vec<String> = body
        .get("organizations")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|o| o.get_str("slug").map(str::to_string))
        .collect();
    match orgs.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(AppError::Generic(
            "Your account has no organization. Open https://dash.authproxy.app once to create one, then run this again."
                .into(),
        )),
        many => {
            let names: Vec<String> = many.iter().map(|s| sanitize(s)).collect();
            if !d.interactive {
                return Err(AppError::Usage(format!(
                    "You belong to several organizations; pick one with --org ({}).",
                    names.join(", ")
                )));
            }
            let answer = (d.prompt)(&format!("Organization ({}): ", names.join(", ")))
                .map(|a| a.trim().to_string())
                .unwrap_or_default();
            if many.contains(&answer) {
                Ok(answer)
            } else {
                Err(AppError::Usage(format!(
                    "Pick one of: {} (or pass --org).",
                    names.join(", ")
                )))
            }
        }
    }
}

// --------------------------------------------------------------------------
// share <port>
// --------------------------------------------------------------------------

fn cmd_share(
    env: &EnvConfig,
    pos: &[String],
    flags: &Flags,
    passthrough: Vec<String>,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
) -> Result<i32, AppError> {
    let to = args::flag_value(flags, "to", None);
    let mut options: Vec<String> = ["mcp-new", "quiet", "takeover"]
        .iter()
        .filter(|f| args::has_flag(flags, f))
        .map(|f| format!("--{f}"))
        .collect();
    let what = if args::has_flag(flags, "mcp") && pos.is_empty() && to.is_none() {
        if passthrough.is_empty() {
            return Err(AppError::Usage(
                "usage: authproxy share --mcp -- <program> [<args>…], or authproxy share <port> --mcp for an MCP server \
                 that already speaks HTTP"
                    .into(),
            ));
        }
        What::McpProgram(passthrough)
    } else {
        options.extend(passthrough);
        let target = target_for(pos.first().map(String::as_str), to)?;
        if args::has_flag(flags, "mcp") {
            What::McpHttp(target)
        } else {
            What::App(target)
        }
    };
    let new = args::has_flag(flags, "mcp-new");
    if new && !matches!(what, What::McpProgram(_)) {
        return Err(AppError::Usage(
            "--mcp-new goes with --mcp and a program: authproxy share --mcp --mcp-new -- <program>. A server that speaks HTTP decides \
             itself which versions of MCP it serves."
                .into(),
        ));
    }
    if pos.len() > 1 {
        return Err(AppError::Usage(format!(
            "unexpected argument `{}` (connector options go after `--`)",
            sanitize(&pos[1])
        )));
    }
    let allow = allow_entries(flags);
    let reset = args::has_flag(flags, "reset-allow");
    let json = args::has_flag(flags, "json");
    let connector = d.host.find_connector();
    // Before anything is created: an older connector can't serve it.
    if let (true, Some(c)) = (what.is_mcp(), &connector) {
        let option = if new { "--mcp-new" } else { "--mcp" };
        if !d.host.connector_knows(c, option) {
            return Err(AppError::Generic(format!(
                "Your connector is too old for {option}. Run `authproxy update`, which updates it too, then try again."
            )));
        }
    }
    let org = pick_org(env, flags, bearer, http, d)?;
    let name = args::flag_value(flags, "name", None)
        .map(str::to_string)
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| default_name(d.host.cwd_name(), what.is_mcp()));

    let url = format!("{}/api/{}/shares", env.api_base, encode_uri_component(&org));
    let (status, body) = request(
        http,
        &url,
        "POST",
        Some(&share_body(&name, &what, &allow, reset)),
        bearer,
    )?;
    if !(200..300).contains(&status) {
        // A dashboard without `sites_share` has no such route: a 404 without our `{ message, code }` shape.
        if status == 404 && body.get_str("code").is_none() {
            return Err(AppError::Generic(
                "This AuthProxy doesn't offer `share` yet. Use `authproxy-connector <port>` for now.".into(),
            ));
        }
        if status == 403 {
            (d.err)(&format!(
                "Permission denied: {}",
                body.get_str("message").map(sanitize).unwrap_or_default()
            ));
            return Ok(3);
        }
        return Err(api_err(status, &body, "sharing"));
    }

    let site = body.get("site");
    let slug = site
        .and_then(|s| s.get_str("slug"))
        .unwrap_or_default()
        .to_string();
    let site_url = site
        .and_then(|s| s.get_str("url"))
        .unwrap_or_default()
        .to_string();
    if slug.is_empty() {
        return Err(AppError::Generic("AuthProxy returned no site.".into()));
    }
    // An AuthProxy that doesn't know `siteType` ignores it and answers with a web site.
    if what.is_mcp() && site.and_then(|s| s.get_str("siteType")) != Some("mcp") {
        return Err(AppError::Generic(format!(
            "This AuthProxy can't share MCP servers yet: {} is a web site, which MCP clients can't sign in to. Nothing was \
             started. `authproxy share rm {}` deletes it.",
            sanitize(&slug),
            sanitize(&slug)
        )));
    }
    let owner = body.get_str("ownerEmail").unwrap_or_default().to_string();
    if json {
        (d.out)(&body.to_compact());
    } else {
        let verb = if body.get("created").and_then(Json::as_bool) == Some(true) {
            "Shared"
        } else {
            "Sharing"
        };
        (d.out)(&format!(
            "✓ {verb} {} → {}",
            sanitize(&slug),
            sanitize(&site_url) + if what.is_mcp() { "/mcp" } else { "" }
        ));
        (d.out)(&format!(
            "  Who can sign in: {}",
            who_line(&owner, body.get("allow"))
        ));
        if what.is_mcp() {
            (d.out)("  Add this address to your MCP client, as a remote server (some call it a custom connector).");
        }
        match &what {
            What::McpProgram(_) => (d.out)(
                "  ⚠ Whoever can sign in can use every tool of this program. It runs as you, on this computer, with your files.",
            ),
            What::McpHttp(_) => {
                (d.out)("  (If your server's own path isn't /mcp, use that one instead.)")
            }
            What::App(_) => {}
        }
        if body.get("enabledAgain").and_then(Json::as_bool) == Some(true) {
            (d.out)("  The site was turned off; it's on again.");
        }
        if body.get("ownerReadded").and_then(Json::as_bool) == Some(true) {
            (d.out)("  You were missing from the list; you're back in.");
        }
    }

    // The connector.
    let cargs = connector_args(env, &org, &slug, &what, &options);
    let Some(connector) = connector else {
        (d.err)(&tunnel::install_help());
        (d.err)("");
        (d.err)(&format!(
            "Then run: {CONNECTOR_BIN} {}",
            cargs
                .iter()
                .map(|a| sanitize(a))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        return Ok(EXIT_NOT_FOUND);
    };
    let no_open = flags
        .get("open")
        .is_some_and(|v| v.iter().any(|x| x == "false"));
    // An MCP site has no page to open.
    let open = !no_open
        && !what.is_mcp()
        && d.interactive
        && !json
        && safe_site_url(&site_url)
        && (d.prompt)("Open it in your browser once the tunnel is up? [Y/n] ")
            .map(|a| matches!(a.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes"))
            .unwrap_or(false);
    let rm = args::has_flag(flags, "rm");
    if !json {
        (d.out)(if rm {
            "  Ctrl-C stops the tunnel; then --rm removes the share."
        } else {
            "  Ctrl-C stops the tunnel; the URL stays yours."
        });
    }

    if !rm && !open {
        // Nothing to do after the connector: hand over to it, as `authproxy tunnel` does (its own signals, no handler).
        return Ok(d.host.exec(&connector, &cargs));
    }
    d.host.watch_signals().map_err(|e| {
        AppError::Generic(format!(
            "can't watch for Ctrl-C here ({e}), so --rm couldn't run after the tunnel. Run without --rm."
        ))
    })?;
    let mut child = d
        .host
        .start(&connector, &cargs)
        .map_err(|e| AppError::Generic(format!("could not run {}: {e}", connector.display())))?;
    if open {
        wait_then_open(env, &org, &slug, &site_url, bearer, http, d, child.as_mut());
    }
    let code = child
        .wait()
        .map_err(|e| AppError::Generic(format!("the connector: {e}")))?;

    if rm {
        let name_for_confirm = site
            .and_then(|s| s.get_str("name"))
            .unwrap_or(&slug)
            .to_string();
        // Delete only a site this run created; a reused one (yours from an earlier share, or a tunnel site made in the
        // dashboard) is turned off instead, never deleted behind your back.
        let created = body.get("created").and_then(Json::as_bool) == Some(true);
        let done = if created {
            remove_or_disable(env, &org, &slug, &name_for_confirm, bearer, http, d)
        } else {
            let base = format!(
                "{}/api/{}/sites/{}",
                env.api_base,
                encode_uri_component(&org),
                encode_uri_component(&slug)
            );
            disable(&base, &slug, bearer, http, d).map(|()| {
                (d.out)(
                    "  (It existed before this run, so --rm turned it off instead of deleting it.)",
                )
            })
        };
        if let Err(e) = done {
            (d.err)(&format!("error: {}", error_text(&e)));
            return Ok(if code == 0 { 1 } else { code });
        }
    }
    Ok(code)
}

fn error_text(e: &AppError) -> String {
    match e {
        AppError::Generic(m)
        | AppError::Usage(m)
        | AppError::Relogin(m)
        | AppError::Transient(m) => m.clone(),
        AppError::OAuth { message, .. } => message.clone(),
        AppError::NeedsLogin(r) => r.message().to_string(),
    }
}

/// Poll the tunnel status (D1 only, cheap) until `connected`, then open the URL. Stops early if the connector exits.
#[allow(clippy::too_many_arguments)]
fn wait_then_open(
    env: &EnvConfig,
    org: &str,
    slug: &str,
    site_url: &str,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
    child: &mut dyn RunningChild,
) {
    let url = format!(
        "{}/api/{}/sites/{}/tunnel",
        env.api_base,
        encode_uri_component(org),
        encode_uri_component(slug)
    );
    let mut waited = 0;
    while waited <= OPEN_WAIT_MS {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        if let Ok((200, body)) = http.authed_request(&url, "GET", None, bearer) {
            let status = body
                .get_str("status")
                .or_else(|| body.get("tunnel").and_then(|t| t.get_str("status")));
            if status == Some("connected") {
                if !d.host.open_url(site_url) {
                    (d.err)(&format!("Open {} in your browser.", sanitize(site_url)));
                }
                return;
            }
        }
        (d.sleep)(OPEN_POLL_MS);
        waited += OPEN_POLL_MS;
    }
}

/// `--rm` / `share rm`: delete (owners, admins); a member's 403 turns the site off instead.
fn remove_or_disable(
    env: &EnvConfig,
    org: &str,
    slug: &str,
    name: &str,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
) -> Result<(), AppError> {
    let base = format!(
        "{}/api/{}/sites/{}",
        env.api_base,
        encode_uri_component(org),
        encode_uri_component(slug)
    );
    let (status, body) = request(
        http,
        &format!("{base}?confirm={}", encode_uri_component(name)),
        "DELETE",
        None,
        bearer,
    )?;
    if (200..300).contains(&status) {
        (d.out)(&format!("Deleted {}.", sanitize(slug)));
        return Ok(());
    }
    if status == 403 {
        disable(&base, slug, bearer, http, d)?;
        (d.out)("  (Deleting needs an owner or admin of the organization.)");
        return Ok(());
    }
    Err(api_err(status, &body, &format!("deleting {slug}")))
}

fn disable(
    base: &str,
    slug: &str,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
) -> Result<(), AppError> {
    let body = Json::Obj(vec![("enabled".to_string(), Json::Bool(false))]);
    let (status, res) = request(
        http,
        &format!("{base}/enabled"),
        "POST",
        Some(&body),
        bearer,
    )?;
    if !(200..300).contains(&status) {
        return Err(api_err(status, &res, &format!("turning off {slug}")));
    }
    (d.out)(&format!(
        "Turned off {}: nobody can use it until you share it again. (The URL can take a minute to answer \"not found\".)",
        sanitize(slug)
    ));
    Ok(())
}

// --------------------------------------------------------------------------
// share list | stop | rm
// --------------------------------------------------------------------------

/// Your tunnel sites in the org (`sites_list?mine=true`).
fn my_shares(env: &EnvConfig, org: &str, bearer: &str, http: &Http) -> Result<Vec<Json>, AppError> {
    let url = format!(
        "{}/api/{}/sites?mine=true",
        env.api_base,
        encode_uri_component(org)
    );
    let (status, body) = request(http, &url, "GET", None, bearer)?;
    if status != 200 {
        return Err(api_err(status, &body, "listing your shares"));
    }
    // An older dashboard ignores `mine` and lists every site of the org: never act on that (a teammate's `demo`).
    let filtered = body
        .get("filters")
        .and_then(|f| f.get("mine"))
        .and_then(Json::as_bool)
        == Some(true);
    if !filtered {
        return Err(AppError::Generic(
            "This AuthProxy can't list only your sites yet, so `share list | stop | rm` won't act. Use the dashboard.".into(),
        ));
    }
    Ok(body
        .get("sites")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.get("tunnel").is_some_and(Json::is_object))
        .cloned()
        .collect())
}

fn cmd_list(
    env: &EnvConfig,
    flags: &Flags,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
) -> Result<i32, AppError> {
    let org = pick_org(env, flags, bearer, http, d)?;
    let shares = my_shares(env, &org, bearer, http)?;
    if args::has_flag(flags, "json") {
        (d.out)(&Json::Arr(shares).to_compact());
        return Ok(0);
    }
    if shares.is_empty() {
        (d.out)("No shares yet. Run `authproxy share <port>` in your project's directory.");
        return Ok(0);
    }
    for s in &shares {
        let enabled = s.get("enabled").and_then(Json::as_bool).unwrap_or(true);
        let status = if enabled {
            s.get("tunnel")
                .and_then(|t| t.get_str("status"))
                .unwrap_or("?")
        } else {
            "turned off"
        };
        let people = s
            .get("allowedEmails")
            .and_then(Json::as_array)
            .map_or(0, |a| a.len())
            + s.get("allowedDomains")
                .and_then(Json::as_array)
                .map_or(0, |a| a.len());
        (d.out)(&format!(
            "{}  {}  {}  {} allow rule{}",
            sanitize(s.get_str("slug").unwrap_or("")),
            // The address an MCP client needs, as `share --mcp` prints it.
            sanitize(s.get_str("url").unwrap_or(""))
                + if s.get_str("siteType") == Some("mcp") {
                    "/mcp"
                } else {
                    ""
                },
            status,
            people,
            if people == 1 { "" } else { "s" }
        ));
    }
    Ok(0)
}

fn cmd_stop(
    env: &EnvConfig,
    which: Option<&String>,
    flags: &Flags,
    bearer: &str,
    http: &Http,
    d: &ShareDeps,
    delete: bool,
) -> Result<i32, AppError> {
    let verb = if delete { "rm" } else { "stop" };
    let Some(which) = which else {
        return Err(AppError::Usage(format!(
            "usage: authproxy share {verb} <name> (see `authproxy share list`)"
        )));
    };
    let org = pick_org(env, flags, bearer, http, d)?;
    let shares = my_shares(env, &org, bearer, http)?;
    let wanted = which.to_ascii_lowercase();
    // An exact slug wins; else the name, case-insensitive, and only when it names one share.
    let by_name: Vec<&Json> = shares
        .iter()
        .filter(|s| {
            s.get_str("name")
                .is_some_and(|n| n.to_ascii_lowercase() == wanted)
        })
        .collect();
    let found = match shares
        .iter()
        .find(|s| s.get_str("slug") == Some(which.as_str()))
    {
        Some(s) => Some(s),
        None if by_name.len() > 1 => {
            let slugs: Vec<String> = by_name
                .iter()
                .filter_map(|s| s.get_str("slug").map(sanitize))
                .collect();
            return Err(AppError::Usage(format!(
                "Several shares are named {}: use the slug ({}).",
                sanitize(which),
                slugs.join(", ")
            )));
        }
        None => by_name.first().copied(),
    };
    let Some(site) = found else {
        return Err(AppError::Generic(format!(
            "You have no share named {} in {} (see `authproxy share list`).",
            sanitize(which),
            sanitize(&org)
        )));
    };
    let slug = site.get_str("slug").unwrap_or_default();
    if delete {
        let name = site.get_str("name").unwrap_or(slug);
        let base = format!(
            "{}/api/{}/sites/{}",
            env.api_base,
            encode_uri_component(&org),
            encode_uri_component(slug)
        );
        let (status, body) = request(
            http,
            &format!("{base}?confirm={}", encode_uri_component(name)),
            "DELETE",
            None,
            bearer,
        )?;
        if (200..300).contains(&status) {
            (d.out)(&format!("Deleted {}.", sanitize(slug)));
            return Ok(0);
        }
        if status == 403 {
            (d.err)("Deleting needs an owner or admin of the organization. `authproxy share stop` turns it off.");
            return Ok(3);
        }
        return Err(api_err(status, &body, &format!("deleting {slug}")));
    }
    let base = format!(
        "{}/api/{}/sites/{}",
        env.api_base,
        encode_uri_component(&org),
        encode_uri_component(slug)
    );
    disable(&base, slug, bearer, http, d)?;
    Ok(0)
}

// --------------------------------------------------------------------------
// The real process host
// --------------------------------------------------------------------------

/// What a signal does, decided under the lock that also guards the child's reaping (no PID reuse: a signal is only ever
/// forwarded by the thread that owns the child, before it has been reaped).
#[derive(Debug, Default)]
pub struct SignalState {
    /// A child is running and not yet reaped.
    active: bool,
    /// Signals received for it and not forwarded yet.
    pending: u32,
}

/// The handler's decision.
#[derive(Debug, PartialEq, Eq)]
pub enum OnSignal {
    /// Counted; the owner forwards it.
    Forward,
    /// No child: exit now, 128 + SIGINT.
    Exit,
}

impl SignalState {
    pub fn on_signal(&mut self) -> OnSignal {
        if self.active {
            self.pending += 1;
            OnSignal::Forward
        } else {
            OnSignal::Exit
        }
    }
    pub fn take_pending(&mut self) -> u32 {
        std::mem::take(&mut self.pending)
    }
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
        if !active {
            self.pending = 0;
        }
    }
}

static SIGNALS: std::sync::Mutex<SignalState> = std::sync::Mutex::new(SignalState {
    active: false,
    pending: 0,
});

fn signals() -> std::sync::MutexGuard<'static, SignalState> {
    SIGNALS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The exit status as a shell reports it: the code, or 128 + the signal that killed the process.
pub fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

/// Processes, the browser and the working directory, for real.
pub struct SystemHost;

struct SystemChild {
    child: std::process::Child,
    /// `kill` from absolute `PATH` entries only (a `kill` in the current directory is never run).
    kill: Option<PathBuf>,
}

impl SystemChild {
    /// Reap under the lock, or forward what the handler counted.
    fn poll(&mut self) -> std::io::Result<Option<i32>> {
        let mut st = signals();
        if let Some(status) = self.child.try_wait()? {
            st.set_active(false);
            return Ok(Some(exit_code_of(status)));
        }
        let n = st.take_pending();
        for _ in 0..n {
            self.forward();
        }
        Ok(None)
    }

    /// SIGTERM to the connector (it stops cleanly; a second one stops it at once). Without a `kill` program, the
    /// child is killed outright rather than left running. On Windows the console delivers Ctrl-C and close events to
    /// the child itself, so nothing is forwarded.
    fn forward(&mut self) {
        #[cfg(unix)]
        {
            let sent = self.kill.as_ref().is_some_and(|kill| {
                std::process::Command::new(kill)
                    .args(["-TERM", &self.child.id().to_string()])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
            if !sent {
                let _ = self.child.kill();
            }
        }
    }
}

impl RunningChild for SystemChild {
    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        self.poll()
    }
    fn wait(&mut self) -> std::io::Result<i32> {
        loop {
            if let Some(code) = self.poll()? {
                return Ok(code);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

impl ProcessHost for SystemHost {
    fn find_connector(&self) -> Option<PathBuf> {
        tunnel::find_in_path(
            std::env::var_os("PATH").as_deref(),
            &tunnel::is_runnable_file,
        )
    }

    fn connector_knows(&self, program: &Path, option: &str) -> bool {
        std::process::Command::new(program)
            .arg("help")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(option))
    }

    fn exec(&self, program: &Path, args: &[String]) -> i32 {
        tunnel::run_connector(program, args, &|m| eprintln!("{m}"))
    }

    fn watch_signals(&self) -> Result<(), String> {
        // Ctrl-C, SIGTERM and SIGHUP (the `termination` feature).
        ctrlc::set_handler(|| {
            if signals().on_signal() == OnSignal::Exit {
                std::process::exit(130);
            }
        })
        .map_err(|e| e.to_string())
    }

    fn start(&self, program: &Path, args: &[String]) -> std::io::Result<Box<dyn RunningChild>> {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Its own process group: the terminal's Ctrl-C reaches only us, and we forward it once.
            cmd.process_group(0);
        }
        let kill = tunnel::find_program_in_path(
            "kill",
            std::env::var_os("PATH").as_deref(),
            &tunnel::is_runnable_file,
        );
        // Spawned under the lock: a signal arriving meanwhile waits, then is forwarded (never lost, never orphaning).
        let mut st = signals();
        let child = cmd.spawn()?;
        st.set_active(true);
        drop(st);
        Ok(Box::new(SystemChild { child, kill }))
    }

    fn open_url(&self, url: &str) -> bool {
        if !safe_site_url(url) {
            return false;
        }
        let mut cmd = if cfg!(target_os = "macos") {
            let mut c = std::process::Command::new("open");
            c.arg(url);
            c
        } else if cfg!(windows) {
            // Not `cmd /c start`: no shell parses the URL.
            let mut c = std::process::Command::new("rundll32");
            c.args(["url.dll,FileProtocolHandler", url]);
            c
        } else {
            let mut c = std::process::Command::new("xdg-open");
            c.arg(url);
            c
        };
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn cwd_name(&self) -> Option<String> {
        std::env::current_dir()
            .ok()
            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_forward_while_a_child_runs_and_exit_otherwise() {
        let mut st = SignalState::default();
        // Before the spawn (and after the reap): exit.
        assert_eq!(st.on_signal(), OnSignal::Exit);
        st.set_active(true);
        assert_eq!(st.on_signal(), OnSignal::Forward);
        assert_eq!(st.on_signal(), OnSignal::Forward);
        assert_eq!(st.take_pending(), 2);
        assert_eq!(st.take_pending(), 0);
        st.on_signal();
        // Reaped: what was pending is dropped, never sent to a PID that may be reused; the next signal exits.
        st.set_active(false);
        assert_eq!(st.take_pending(), 0);
        assert_eq!(st.on_signal(), OnSignal::Exit);
    }

    #[cfg(unix)]
    #[test]
    fn exit_codes_follow_the_shell() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(exit_code_of(std::process::ExitStatus::from_raw(3 << 8)), 3);
        assert_eq!(exit_code_of(std::process::ExitStatus::from_raw(15)), 143);
        assert_eq!(exit_code_of(std::process::ExitStatus::from_raw(9)), 137);
    }

    #[test]
    fn targets() {
        assert_eq!(
            target_for(Some("3000"), None).unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            target_for(None, Some("https://localhost:8443/")).unwrap(),
            "https://localhost:8443"
        );
        assert_eq!(target_for(Some("1"), None).unwrap(), "http://localhost:1");
        for bad in ["0", "65536", "+80", "80 ", "", "abc"] {
            assert!(target_for(Some(bad), None).is_err(), "{bad}");
        }
        for bad in [
            "localhost:3000",
            "ftp://x",
            "http://a b",
            "javascript:alert(1)",
        ] {
            assert!(target_for(None, Some(bad)).is_err(), "{bad}");
        }
        assert!(target_for(None, None).is_err());
    }

    #[test]
    fn default_names() {
        let n = |s: &str, mcp| default_name(Some(s.into()), mcp);
        assert_eq!(n("notes", false), "notes");
        assert_eq!(n("notes", true), "notes-mcp");
        assert_eq!(n("notes-MCP", true), "notes-MCP");
        assert_eq!(n("  ", true), "local-app-mcp");
        assert_eq!(default_name(None, false), "local-app");
    }

    #[test]
    fn allow_entries_split_trim_and_drop_empties() {
        let parsed = args::parse_args(&[
            "share".into(),
            "--allow".into(),
            " a@x.com ,,@team.com".into(),
            "--allow".into(),
            "b@y.com".into(),
        ]);
        assert_eq!(
            allow_entries(&parsed.flags),
            vec!["a@x.com", "@team.com", "b@y.com"]
        );
        // A bare `--allow` (no value) adds nothing.
        let bare = args::parse_args(&["share".into(), "--allow".into()]);
        assert!(allow_entries(&bare.flags).is_empty());
    }

    #[test]
    fn only_plain_https_urls_are_opened() {
        assert!(safe_site_url("https://myapp-x7k.on.authproxy.app"));
        assert!(safe_site_url("https://myapp-x7k.on.authproxy.app/"));
        assert!(safe_site_url("https://localhost:8443"));
        for bad in [
            "http://myapp.on.authproxy.app",
            "https://",
            "https://a.app/path",
            "https://a.app/&calc",
            "https://A.app",
            "https://a.app\" & calc",
            "https://a.app?x=1",
            "file:///etc/passwd",
        ] {
            assert!(!safe_site_url(bad), "{bad}");
        }
    }

    #[test]
    fn who_line_lists_you_then_people_then_domains() {
        let allow =
            crate::json::parse(r#"{"emails":["me@x.com","a@b.com"],"domains":["team.com"]}"#)
                .unwrap();
        assert_eq!(
            who_line("me@x.com", Some(&allow)),
            "you (me@x.com), a@b.com, anyone @team.com"
        );
        assert!(who_line("me@x.com", Some(&Json::Null)).contains("access policies"));
        let star = crate::json::parse(r#"{"emails":["me@x.com","*"],"domains":[]}"#).unwrap();
        assert_eq!(
            who_line("me@x.com", Some(&star)),
            "you (me@x.com), anyone signed in"
        );
        assert!(who_line("me@x.com", None).contains("access policies"));
    }
}
