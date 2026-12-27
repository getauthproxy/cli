//! CLI entry logic.
//!
//! Built-in commands: `login`, `status`, `logout`, `share` (ADR-063, `share.rs`), `help`, `version` (plus the `tunnel`
//! shortcut, handled in `main` before this runs: see `tunnel.rs`). Everything else is
//! generated at runtime from the deployed `/api/_manifest`, so the command set never drifts
//! from the API: `authproxy <group> <command> [flags]`, for example `authproxy sites list`.
//! Help comes in tiers (see `help.rs`). Global flags: `--staging`, `--json`, `--verbose`,
//! `--no-input`, `--help`, `--version`.

use crate::args::{self, Flags};
use crate::config::{self, EnvConfig};
use crate::error::{AppError, LoginReason};
use crate::help;
use crate::httpcore::{Http, HttpRequest, HttpResponse, TransportFn};
use crate::json::{self, num_from_i64, Json};
use crate::manifest::{self, Command};
use crate::notice;
use crate::oauth::{self, PollHooks};
use crate::output::{self, sanitize};
use crate::session;
use crate::share::{self, ProcessHost, ShareDeps};
use crate::store::{self, Credentials};
use crate::term::Term;
use std::cell::Cell;

const DEFAULT_SCOPE: &str = "dashboard:read dashboard:write offline_access";

/// ADR-070: the scope that gives an AuthProxy operator read-only access to every customer organization. The CLI never
/// asks for it: an operator account opts in on AuthProxy's approval page, whatever the client.
pub const OPERATOR_SCOPE: &str = "dashboard:operator";

fn has_scope(scope: &str, wanted: &str) -> bool {
    scope.split_whitespace().any(|s| s == wanted)
}
const MANIFEST_TTL_MS: i128 = 5 * 60_000;
/// A command that the saved list doesn't have may be new: the list is read again if it is older than this. Below it, a
/// mistyped command costs no request.
const MANIFEST_RECHECK_MS: i128 = 30_000;

/// Injectable side effects so the whole flow is unit-testable without network,
/// real time, a real terminal, or real stdout/stderr.
#[derive(Clone, Copy)]
pub struct Deps<'a> {
    pub transport: &'a TransportFn<'a>,
    pub out: &'a dyn Fn(&str),
    pub err: &'a dyn Fn(&str),
    pub sleep: &'a dyn Fn(u64),
    pub now_ms: &'a dyn Fn() -> i128,
    /// Ask a question on stderr (no newline) and read one line from stdin; `None` on EOF.
    /// Only called when `term.interactive`.
    pub prompt: &'a dyn Fn(&str) -> Option<String>,
    /// What the terminal can do (prompts, style, width).
    pub term: Term,
    /// Processes, the browser and the working directory (`authproxy share`).
    pub host: &'a dyn ProcessHost,
    /// Environment variables the update notice reads (`CI`, `AUTHPROXY_NO_UPDATE_NOTICE`, install-method hints);
    /// injected so tests don't depend on the runner's environment (CI sets `CI=true`).
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// The bytes of a file or of stdin that a flag names (`--rules @rules.json`, `--rules -`), up to a size limit.
    pub read_input: &'a dyn Fn(&manifest::Source) -> std::io::Result<Vec<u8>>,
}

/// Parse the CLI args and run. Returns a process exit code (0 = success).
pub fn run(argv: &[String], deps: &Deps) -> i32 {
    // `--no-input` is matched literally: the generic parser would read it as `--input=false`.
    let no_input = argv.iter().any(|a| a == "--no-input");
    let argv: Vec<String> = argv
        .iter()
        .filter(|a| *a != "--no-input")
        .cloned()
        .collect();
    let mut deps = *deps;
    if no_input {
        deps.term.interactive = false;
    }
    let deps = &deps;

    let parsed = args::parse_args(&argv);
    let flags = &parsed.flags;

    let env = match config::resolve_env(
        args::has_flag(flags, "staging"),
        args::flag_value(flags, "profile", None),
    ) {
        Ok(e) => e,
        Err(AppError::Usage(m)) => {
            (deps.err)(&format!("error: {m}"));
            return 2;
        }
        Err(e) => {
            (deps.err)(&format!("fatal: {e}"));
            return 1;
        }
    };
    let json = args::has_flag(flags, "json");
    let verbose = args::has_flag(flags, "verbose");
    // ADR-071 §4: remember the release headers the control plane sends on any API response of this run.
    let releases: Cell<Option<notice::Releases>> = Cell::new(None);
    let capturing = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
        let res = (deps.transport)(req)?;
        if same_origin(&req.url, &env.api_base) {
            if let Some(r) = notice::releases_from_headers(&res.headers) {
                releases.set(Some(r));
            }
        }
        Ok(res)
    };
    let http = Http {
        transport: &capturing,
        verbose,
    };

    // Make the escape hatch loud: an origin override points the bearer elsewhere.
    if config::has_origin_override() {
        (deps.err)(&format!(
            "warning: using overridden origins — AS {}, API {}",
            env.as_base, env.api_base
        ));
    }

    if args::has_flag(flags, "version") {
        (deps.out)(&version_string());
        return 0;
    }

    let positionals = &parsed.positionals;
    let wants_help = args::has_flag(flags, "help");
    let result = match positionals.first().map(String::as_str) {
        None => cmd_help(&env, &[], flags, &http, deps),
        Some("help") => cmd_help(&env, &positionals[1..], flags, &http, deps),
        Some(name) if wants_help && help::builtin(name).is_some() => {
            cmd_help(&env, &positionals[..1], flags, &http, deps)
        }
        Some("login") => cmd_login(&env, flags, &http, deps),
        Some("logout") => cmd_logout(&env, &http, deps),
        Some("status") => cmd_status(&env, json, deps),
        Some("auth") => cmd_auth(&env, &positionals[1..], flags, &http, deps),
        Some("share") => cmd_share(&env, &argv, &http, deps),
        Some("version") => {
            (deps.out)(&version_string());
            Ok(0)
        }
        _ => cmd_dynamic(&env, &parsed, json, &http, deps),
    };

    let code = match result {
        Ok(code) => code,
        Err(AppError::NeedsLogin(reason)) => {
            (deps.err)(reason.message());
            4
        }
        Err(AppError::Relogin(m)) => {
            (deps.err)(&m);
            4
        }
        Err(AppError::Usage(m)) => {
            (deps.err)(&format!("error: {m}"));
            2
        }
        Err(AppError::OAuth { message, .. }) => {
            (deps.err)(&format!("error: {message}"));
            3
        }
        Err(AppError::Generic(m)) => {
            (deps.err)(&format!("error: {m}"));
            1
        }
        Err(AppError::Transient(m)) => {
            (deps.err)(&format!("error: {m}"));
            5
        }
    };

    let gate = notice::Gate {
        stderr_tty: deps.term.stderr_tty,
        json,
        command: positionals.first().map(String::as_str),
        env: deps.env,
    };
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok());
    notice::maybe_show(
        releases.get(),
        &config::cli_version(),
        &gate,
        i64::try_from((deps.now_ms)() / 1000).unwrap_or(0),
        &store::config_dir(),
        exe.as_deref(),
        deps.err,
    );
    code
}

/// `url` is on `base`'s origin (scheme + host + port), so only our own API's headers count.
fn same_origin(url: &str, base: &str) -> bool {
    let base = base.trim_end_matches('/');
    url == base || url.starts_with(&format!("{base}/"))
}

/// Valid credentials, or — in a terminal, when signing in would fix it — an offer to sign in
/// now and carry on. Without a terminal (or with `--no-input` / `CI`) it never asks: the
/// caller exits 4 with the message.
fn ensure_session(env: &EnvConfig, http: &Http, deps: &Deps) -> Result<Credentials, AppError> {
    match session::get_valid_credentials(http, env, (deps.now_ms)()) {
        Err(AppError::NeedsLogin(reason)) if deps.term.interactive => {
            (deps.err)(reason.headline());
            let yes = (deps.prompt)("Sign in now? [Y/n] ")
                .map(|a| matches!(a.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes"))
                .unwrap_or(false);
            if !yes {
                return Err(AppError::Relogin(
                    "Run `authproxy login` when you're ready.".into(),
                ));
            }
            // The login chatter goes to stderr so the command's own output stays clean
            // (`--json` callers in a terminal still get only JSON on stdout).
            let login_deps = Deps {
                out: deps.err,
                ..*deps
            };
            cmd_login(env, &Flags::default(), http, &login_deps)?;
            (deps.err)("");
            session::get_valid_credentials(http, env, (deps.now_ms)())
        }
        other => other,
    }
}

// --------------------------------------------------------------------------
// share (ADR-063)
// --------------------------------------------------------------------------

fn cmd_share(env: &EnvConfig, argv: &[String], http: &Http, deps: &Deps) -> Result<i32, AppError> {
    // The connector (0.3.0) reads only the default sign-in: a share made as another profile would
    // connect its tunnel with the default account's token. Refused until the connector has profiles.
    if env.profile != store::DEFAULT_PROFILE {
        return Err(AppError::Usage(format!(
            "`authproxy share` uses your default sign-in for now (the connector doesn't read profiles yet): \
             run it without --profile (profile {:?} was asked, also by AUTHPROXY_PROFILE)",
            env.profile
        )));
    }
    let creds = ensure_session(env, http, deps)?;
    let sd = ShareDeps {
        out: deps.out,
        err: deps.err,
        sleep: deps.sleep,
        prompt: deps.prompt,
        interactive: deps.term.interactive,
        host: deps.host,
    };
    share::run(env, argv, &creds.access_token, http, &sd)
}

// --------------------------------------------------------------------------
// login / logout
// --------------------------------------------------------------------------

fn cmd_login(env: &EnvConfig, flags: &Flags, http: &Http, deps: &Deps) -> Result<i32, AppError> {
    let mut scope = args::flag_value(flags, "scope", None)
        .map(|s| s.to_string())
        .unwrap_or_else(|| DEFAULT_SCOPE.to_string());
    if args::has_flag(flags, "read-only") {
        scope = "dashboard:read offline_access".to_string();
    }

    // Reuse a previously-registered device client for this env if we have one.
    let existing = store::load_credentials(&env.name, &env.profile);
    let mut client_id = match existing.as_ref().map(|c| c.client_id.clone()) {
        Some(id) => id,
        None => oauth::register_device_client(http, env)?.client_id,
    };

    let device = oauth::request_device_authorization(http, env, &client_id, &scope)?;

    (deps.out)("");
    (deps.out)("To sign in, open this URL in your browser and enter the code:");
    (deps.out)("");
    (deps.out)(&format!("    {}", sanitize(&device.verification_uri)));
    (deps.out)("");
    (deps.out)(&format!("    Code: {}", sanitize(&device.user_code)));
    if let Some(complete) = &device.verification_uri_complete {
        (deps.out)("");
        (deps.out)(&format!("  Or open directly: {}", sanitize(complete)));
    }
    (deps.out)("");
    (deps.err)("Waiting for approval…");

    let tick = || (deps.err)("  …still waiting");
    let hooks = PollHooks {
        sleep: deps.sleep,
        now_ms: deps.now_ms,
        on_tick: &tick,
    };

    let token = match oauth::poll_for_token(http, env, &client_id, &device, &hooks) {
        Ok(t) => t,
        Err(e) if e.oauth_code() == Some("invalid_grant") => {
            // A stale cached client id can cause invalid_grant; re-register once.
            let client = oauth::register_device_client(http, env)?;
            let fresh = oauth::request_device_authorization(http, env, &client.client_id, &scope)?;
            (deps.out)(&format!(
                "Code: {} at {}",
                sanitize(&fresh.user_code),
                sanitize(&fresh.verification_uri)
            ));
            let t = oauth::poll_for_token(http, env, &client.client_id, &fresh, &hooks)?;
            client_id = client.client_id;
            t
        }
        Err(e) => return Err(e),
    };

    let scope_granted = if token.scope.is_empty() {
        scope.clone()
    } else {
        token.scope.clone()
    };
    let creds = Credentials {
        client_id,
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        scope: scope_granted.clone(),
        expires_at: ((deps.now_ms)() + (token.expires_in as i128) * 1000) as i64,
        resource: env.resource.clone(),
        as_base: env.as_base.clone(),
        api_base: env.api_base.clone(),
    };
    store::save_credentials(&env.name, &env.profile, &creds).map_err(AppError::from)?;

    (deps.out)("");
    (deps.out)(&format!(
        "Logged in to {} ({}).",
        env.name.as_str(),
        env.api_base
    ));
    (deps.out)(&format!("Granted scope: {}", creds.scope));
    if creds.refresh_token.is_none() {
        (deps.err)("Note: no refresh token was issued; you will need to log in again when the token expires.");
    }
    Ok(0)
}

fn cmd_logout(env: &EnvConfig, http: &Http, deps: &Deps) -> Result<i32, AppError> {
    let creds = store::clear_credentials(&env.name, &env.profile).map_err(AppError::from)?;
    let creds = match creds {
        None => {
            (deps.out)(&format!("Not logged in to {}.", env.name.as_str()));
            return Ok(0);
        }
        Some(c) => c,
    };
    // Best-effort revoke (refresh token first, then access token).
    if let Some(rt) = &creds.refresh_token {
        oauth::revoke_token(http, env, &creds.client_id, rt);
    }
    oauth::revoke_token(http, env, &creds.client_id, &creds.access_token);
    (deps.out)(&format!("Logged out of {}.", env.name.as_str()));
    Ok(0)
}

/// `authproxy auth print-access-token`: a valid access token for another tool (the Terraform
/// provider, a script), the `gcloud auth print-access-token` model. It refreshes under the
/// sign-in lock when needed, so this CLI stays the only writer of the rotating refresh chain.
/// It never asks a question: without a usable sign-in it exits 4 with the message.
fn cmd_auth(
    env: &EnvConfig,
    rest: &[String],
    flags: &Flags,
    http: &Http,
    deps: &Deps,
) -> Result<i32, AppError> {
    match rest.first().map(String::as_str) {
        Some("print-access-token") if rest.len() == 1 => {}
        Some("print-access-token") => {
            return Err(AppError::Usage(
                "print-access-token takes no arguments".into(),
            ))
        }
        Some(other) => {
            return Err(AppError::Usage(format!(
                "unknown command `auth {}`: use `authproxy auth print-access-token`",
                sanitize(other)
            )))
        }
        None => {
            return Err(AppError::Usage(
                "missing command: use `authproxy auth print-access-token`".into(),
            ))
        }
    }
    let format = if args::has_flag(flags, "json") {
        "json"
    } else {
        args::flag_value(flags, "format", Some("text")).unwrap_or("text")
    };
    if format != "text" && format != "json" {
        return Err(AppError::Usage(format!(
            "--format must be text or json, not {:?}",
            sanitize(format)
        )));
    }
    let creds = session::get_valid_credentials(http, env, (deps.now_ms)())?;
    if format == "json" {
        let o = vec![
            ("accessToken".to_string(), Json::Str(creds.access_token)),
            ("expiresAt".to_string(), num_from_i64(creds.expires_at)),
            ("scope".to_string(), Json::Str(creds.scope)),
            ("apiBase".to_string(), Json::Str(creds.api_base)),
            ("asBase".to_string(), Json::Str(creds.as_base)),
            ("resource".to_string(), Json::Str(creds.resource)),
            (
                "environment".to_string(),
                Json::Str(env.name.as_str().into()),
            ),
            ("profile".to_string(), Json::Str(env.profile.clone())),
        ];
        (deps.out)(&Json::Obj(o).to_compact());
    } else {
        (deps.out)(&creds.access_token);
    }
    Ok(0)
}

/// `authproxy status`: the saved session, without a network call.
fn cmd_status(env: &EnvConfig, json: bool, deps: &Deps) -> Result<i32, AppError> {
    let creds = store::load_credentials(&env.name, &env.profile);
    if json {
        let mut o = vec![
            ("signedIn".to_string(), Json::Bool(creds.is_some())),
            (
                "environment".to_string(),
                Json::Str(env.name.as_str().into()),
            ),
            ("apiBase".to_string(), Json::Str(env.api_base.clone())),
            ("profile".to_string(), Json::Str(env.profile.clone())),
        ];
        if let Some(c) = &creds {
            o.push(("scope".into(), Json::Str(c.scope.clone())));
            o.push((
                "operator".into(),
                Json::Bool(has_scope(&c.scope, OPERATOR_SCOPE)),
            ));
            o.push(("expiresAt".into(), num_from_i64(c.expires_at)));
            o.push(("refreshable".into(), Json::Bool(c.refresh_token.is_some())));
        }
        (deps.out)(&Json::Obj(o).to_pretty());
        return Ok(if creds.is_some() { 0 } else { 4 });
    }
    let creds = creds.ok_or(AppError::NeedsLogin(LoginReason::NotSignedIn))?;
    (deps.out)(&format!(
        "Signed in to {} ({}).",
        env.name.as_str(),
        creds.api_base
    ));
    (deps.out)(&format!("Scope: {}", creds.scope));
    if has_scope(&creds.scope, OPERATOR_SCOPE) {
        (deps.out)("Operator access: yes (read-only, every customer organization).");
    }
    let left_ms = creds.expires_at as i128 - (deps.now_ms)();
    let renew = if creds.refresh_token.is_some() {
        " It is renewed automatically."
    } else {
        " Sign in again when it does."
    };
    if left_ms > 0 {
        let mins = (left_ms / 60_000).max(1);
        (deps.out)(&format!(
            "The access token expires in {mins} minute{}.{renew}",
            if mins == 1 { "" } else { "s" }
        ));
    } else if creds.refresh_token.is_some() {
        (deps.out)("The access token expired. It is renewed on the next command.");
    } else {
        return Err(AppError::NeedsLogin(LoginReason::Expired));
    }
    Ok(0)
}

// --------------------------------------------------------------------------
// dynamic (manifest-driven) commands
// --------------------------------------------------------------------------

const GLOBAL_FLAGS: &[&str] = &[
    "staging",
    "profile",
    "prod",
    "json",
    "verbose",
    "help",
    "version",
    "scope",
    "read-only",
    "write",
];

/// The flags for the API. `--scope`, `--read-only` and `--write` belong to `login`: a command that
/// has a flag of that name keeps its own.
fn api_flags(flags: &Flags, command: &Command) -> Vec<(String, Vec<String>)> {
    const LOGIN: &[&str] = &["scope", "read-only", "write"];
    flags
        .iter()
        .filter(|(k, _)| {
            let k = k.as_str();
            !GLOBAL_FLAGS.contains(&k)
                || (LOGIN.contains(&k) && command.flags.iter().any(|f| f.name == k))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// What a command path (`["sites", "get"]`) names.
enum Resolved<'a> {
    /// A command; `true` when reached through its deprecated pre-0.3 name.
    Command(&'a Command, bool),
    /// A group with no command: show its help.
    Group(String),
    /// Nothing: the message lines to print.
    Unknown(Vec<String>),
}

fn resolve<'a>(commands: &'a [Command], path: &[String]) -> Resolved<'a> {
    let first = path.first().map(String::as_str).unwrap_or_default();
    let second = path.get(1).map(String::as_str);

    if let Some(action) = second {
        if let Some(c) = commands
            .iter()
            .find(|c| c.group == first && c.action == action)
        {
            return Resolved::Command(c, false);
        }
        // TODO(0.4): drop the pre-0.3 names (`identity providers-list`).
        let two = format!("{first} {action}");
        if let Some(c) = commands
            .iter()
            .find(|c| c.legacy_name == two && c.name != two)
        {
            return Resolved::Command(c, true);
        }
    }
    if let Some(c) = commands
        .iter()
        .find(|c| c.name == first || (c.legacy_name == first && c.name != first))
    {
        return Resolved::Command(c, c.name != first);
    }

    let group_exists = commands.iter().any(|c| c.group == first);
    match (group_exists, second) {
        (true, None) => Resolved::Group(first.to_string()),
        (true, Some(action)) => {
            let actions: Vec<&str> = commands
                .iter()
                .filter(|c| c.group == first)
                .map(|c| c.action.as_str())
                .collect();
            let mut lines = vec![format!(
                "error: unknown command `authproxy {first} {action}`."
            )];
            if let Some(s) = help::suggest(action, &actions) {
                lines.push(format!("Did you mean `authproxy {first} {s}`?"));
            }
            lines.push(format!("Run `authproxy {first} help` to see its commands."));
            Resolved::Unknown(lines)
        }
        (false, _) => {
            let mut names: Vec<&str> = help::groups(commands)
                .into_iter()
                .map(|(g, _)| {
                    commands
                        .iter()
                        .find(|c| c.group == g)
                        .unwrap()
                        .group
                        .as_str()
                })
                .collect();
            names.extend(help::BUILTINS.iter().map(|b| b.name));
            let mut lines = vec![format!("error: unknown command `authproxy {first}`.")];
            if let Some(s) = help::suggest(first, &names) {
                lines.push(format!("Did you mean `authproxy {s}`?"));
            }
            lines.push("Run `authproxy help` to see the commands.".to_string());
            Resolved::Unknown(lines)
        }
    }
}

fn deprecation_note(c: &Command, deps: &Deps) {
    (deps.err)(&format!(
        "note: `authproxy {}` is now `authproxy {}`; the old name will stop working in a future release.",
        c.legacy_name, c.name
    ));
}

/// Split a trailing (or inner) `help` token off a command path: `sites help` → (`sites`, true).
fn split_help(positionals: &[String]) -> (Vec<String>, bool) {
    let mut help = false;
    let mut path = Vec::new();
    for (i, p) in positionals.iter().enumerate() {
        if i > 0 && p == "help" {
            help = true;
        } else {
            path.push(p.clone());
        }
    }
    (path, help)
}

fn cmd_dynamic(
    env: &EnvConfig,
    parsed: &args::ParsedArgs,
    json: bool,
    http: &Http,
    deps: &Deps,
) -> Result<i32, AppError> {
    let flags = &parsed.flags;
    // `sites create help` asks for help; `sites create --name Need help` is a value without its quotes.
    let is_call = flags.names().any(|n| !GLOBAL_FLAGS.contains(&n))
        && parsed.positionals.iter().take(2).all(|p| p != "help");
    let (path, help_token) = if is_call {
        (parsed.positionals.clone(), false)
    } else {
        split_help(&parsed.positionals)
    };
    // A bare group (`authproxy sites`) is a help request too; when the saved manifest knows the
    // group, answer it like `authproxy sites help` (no sign-in needed for help).
    let bare_known_group = path.len() == 1
        && cached_commands(env, None).is_some_and(|c| c.iter().any(|x| x.group == path[0]));
    if help_token || bare_known_group || args::has_flag(flags, "help") {
        return cmd_help(env, &path, flags, http, deps);
    }

    let creds = ensure_session(env, http, deps)?;
    let commands = load_manifest_commands(env, &creds.access_token, http)?;
    let commands = commands_with(env, commands, &path, &creds.access_token, http);

    let command = match resolve(&commands, &path) {
        Resolved::Command(c, legacy) => {
            if legacy {
                deprecation_note(c, deps);
            }
            c
        }
        Resolved::Group(g) => {
            let cmds = help::group_commands(&commands, &g);
            (deps.out)(&help::render_group(&deps.term, &g, &cmds, &commands));
            return Ok(0);
        }
        Resolved::Unknown(lines) => {
            for l in lines {
                (deps.err)(&l);
            }
            return Ok(2);
        }
    };
    refuse_extra_words(command, &path, parsed)?;

    let mut values = api_flags(flags, command);
    read_json_inputs(command, &mut values, deps)?;
    let req = manifest::build_request(command, &env.api_base, &values)?;
    let (status, body) = http
        .authed_request(
            &req.url,
            &req.method,
            req.body.as_ref(),
            &creds.access_token,
        )
        .map_err(|e| AppError::Generic(e.to_string()))?;

    if (200..300).contains(&status) {
        let sent: Vec<&str> = command
            .flags
            .iter()
            .filter(|f| f.location == manifest::Location::Body)
            .filter(|f| values.iter().any(|(name, _)| *name == f.name))
            .map(|f| f.property.as_str())
            .collect();
        let view = output::View {
            about: &command.about,
            sent,
            write: command.method != "GET",
            width: deps.term.stdout_tty.then_some(deps.term.width),
        };
        let rendered = output::render(&body, json, &view);
        (deps.out)(&rendered.text);
        if let Some(note) = rendered.note {
            (deps.err)(&note);
        }
        return Ok(0);
    }
    Ok(handle_api_error(status, &body, command, &creds.scope, deps))
}

/// Words after the command that belong to no flag. `--allowed-providers google github` would have sent `google` alone, and
/// `--name My app` the name `My`: refused before anything is sent.
fn refuse_extra_words(
    command: &Command,
    path: &[String],
    parsed: &args::ParsedArgs,
) -> Result<(), AppError> {
    let first_two = path.iter().take(2).cloned().collect::<Vec<_>>().join(" ");
    let used = if [&command.name, &command.legacy_name].contains(&&first_two) {
        2
    } else {
        1
    };
    let Some(word) = path.get(used) else {
        return Ok(());
    };
    // A word after a flag may be the rest of a secret: named by its place, never shown.
    let what = match parsed.follows.get(used).cloned().flatten() {
        Some(flag) => format!(
            "A word after --{} belongs to no flag. For several values, put commas between them or repeat the flag; put quotes \
             around a value that has spaces.",
            sanitize(&flag)
        ),
        None => format!(
            "\"{}\" belongs to no flag.",
            sanitize(word).replace(['\n', '\r'], " ")
        ),
    };
    let missing: Vec<String> = command
        .flags
        .iter()
        .filter(|f| f.required && parsed.flags.get(&f.name).is_none())
        .map(|f| format!("--{}", f.name))
        .collect();
    let missing = if missing.is_empty() {
        String::new()
    } else {
        format!(" Missing: {}.", missing.join(", "))
    };
    Err(AppError::Usage(format!(
        "{what}{missing} Nothing was sent."
    )))
}

/// Replaces `@file` and `-` by what they name, for the flags that take JSON.
fn read_json_inputs(
    command: &Command,
    values: &mut [(String, Vec<String>)],
    deps: &Deps,
) -> Result<(), AppError> {
    let mut stdin_for: Option<String> = None;
    for (name, occurrences) in values {
        let Some(flag) = command.flags.iter().find(|f| f.name == *name) else {
            continue;
        };
        for raw in occurrences {
            let Some(source) = manifest::json_source(flag, raw) else {
                continue;
            };
            let from = match &source {
                manifest::Source::File(path) => sanitize(path),
                manifest::Source::Stdin => {
                    if let Some(first) = stdin_for.replace(name.clone()) {
                        return Err(AppError::Usage(format!(
                            "only one flag can read standard input (--{first} and --{name} both do)"
                        )));
                    }
                    if deps.term.interactive {
                        let end = if cfg!(windows) {
                            "Ctrl-Z, then Enter"
                        } else {
                            "Ctrl-D"
                        };
                        (deps.err)(&format!("Type the JSON of --{name}, then {end}:"));
                    }
                    "standard input".to_string()
                }
            };
            let bytes = (deps.read_input)(&source)
                .map_err(|e| AppError::Usage(format!("--{name}: can't read {from}: {e}")))?;
            *raw = String::from_utf8(bytes).map_err(|_| {
                AppError::Usage(format!(
                    "--{name}: {from} is not UTF-8 text (save it as UTF-8)"
                ))
            })?;
        }
    }
    Ok(())
}

/// Map an HTTP error to a clear message + exit code (scope/expiry are actionable). `granted`: the scopes of the sign-in used.
fn handle_api_error(
    status: u16,
    body: &Json,
    command: &Command,
    granted: &str,
    deps: &Deps,
) -> i32 {
    let message = sanitize(
        body.get_str("message")
            .or_else(|| body.get_str("error_description"))
            .or_else(|| body.get_str("error"))
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("request failed (HTTP {status})"))
            .as_str(),
    );

    if status == 401 {
        (deps.err)("Your session is no longer valid. Run `authproxy login` to sign in again.");
        return 4;
    }
    if status == 403
        && [body.get_str("code"), body.get_str("error")].contains(&Some("operator_read_only"))
    {
        // ADR-070: an operator writing to a customer organization. Another sign-in wouldn't help; say what the
        // server says.
        (deps.err)(&format!("Permission denied: {message}"));
        return 3;
    }
    if status == 403 {
        let is_scope = body
            .get_str("error")
            .map(|e| e.contains("scope"))
            .unwrap_or(false)
            || message.contains("insufficient_scope");
        let scope = command.scope.as_deref().unwrap_or("dashboard:write");
        // With the scope, it is the person's role (or a rule of its own): signing in again changes nothing, the API says what.
        let missing =
            command.scope.as_deref() == Some("dashboard:write") && !has_scope(granted, scope);
        if is_scope || missing {
            (deps.err)(&format!(
                "Permission denied: this command needs the `{scope}` scope."
            ));
            (deps.err)("Re-run `authproxy login` (or `authproxy login --scope \"dashboard:read dashboard:write offline_access\"`) to grant it,");
            (deps.err)("or confirm your role in this organization allows it.");
        } else {
            (deps.err)(&format!("Permission denied: {message}"));
        }
        return 3;
    }
    (deps.err)(&format!("error (HTTP {status}): {message}"));
    for line in issue_lines(body, &|property| {
        let flag = command.flags.iter().find(|f| f.property == property)?;
        Some(flag.name.clone())
    }) {
        (deps.err)(&line);
    }
    1
}

/// Each problem the API found in the request, one per line, under the flag that carries it: `  --allow (item 2): Not an
/// email`. `flag_of` gives the flag of a request field. A field that no flag sets keeps its name.
pub fn issue_lines(body: &Json, flag_of: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    const MAX: usize = 20;
    let issues = body.get("issues").and_then(Json::as_array).unwrap_or(&[]);
    let mut lines: Vec<String> = issues
        .iter()
        .map(|i| {
            let why = sanitize(i.get_str("message").unwrap_or("not valid"));
            let path = i.get_str("path").unwrap_or("");
            if path.is_empty() {
                return format!("  {why}");
            }
            let (field, inside) = path.split_once('.').unwrap_or((path, ""));
            let Some(flag) = flag_of(field) else {
                return format!("  {}: {why}", sanitize(path));
            };
            let place = match inside.parse::<usize>() {
                Ok(n) => format!(" (item {})", n.saturating_add(1)),
                Err(_) if inside.is_empty() => String::new(),
                Err(_) => format!(" ({})", sanitize(inside)),
            };
            format!("  --{flag}{place}: {why}")
        })
        .take(MAX)
        .collect();
    if issues.len() > MAX {
        lines.push(format!("  … and {} more", issues.len() - MAX));
    }
    lines
}

// --------------------------------------------------------------------------
// manifest fetch + short-lived cache (keyed by x-registry-hash)
// --------------------------------------------------------------------------

fn manifest_cache_path(env: &EnvConfig) -> std::path::PathBuf {
    store::config_dir().join(format!("manifest-{}.json", env.name.as_str()))
}

/// The commands from the on-disk manifest cache, if it is younger than `max_age_ms`
/// (`None`: any age — used for help when the live manifest can't be fetched).
fn cached_commands(env: &EnvConfig, max_age_ms: Option<i128>) -> Option<Vec<Command>> {
    let raw = std::fs::read_to_string(manifest_cache_path(env)).ok()?;
    let cached = json::parse(&raw).ok()?;
    let fetched_at = cached.get("fetchedAt").and_then(Json::as_i64).unwrap_or(0) as i128;
    if let Some(max) = max_age_ms {
        if crate::clock_now_ms() - fetched_at >= max {
            return None;
        }
    }
    manifest::build_commands(cached.get("doc")?).ok()
}

fn load_manifest_commands(
    env: &EnvConfig,
    bearer: &str,
    http: &Http,
) -> Result<Vec<Command>, AppError> {
    if let Some(cmds) = cached_commands(env, Some(MANIFEST_TTL_MS)) {
        return Ok(cmds);
    }
    fetch_manifest_commands(env, bearer, http)
}

/// `commands`, or the list as it is now when they don't have `path`: it may be a new command. Without a network, the ones
/// we have.
fn commands_with(
    env: &EnvConfig,
    commands: Vec<Command>,
    path: &[String],
    bearer: &str,
    http: &Http,
) -> Vec<Command> {
    let unknown = matches!(resolve(&commands, path), Resolved::Unknown(_));
    if !unknown || cached_commands(env, Some(MANIFEST_RECHECK_MS)).is_some() {
        return commands;
    }
    fetch_manifest_commands(env, bearer, http).unwrap_or(commands)
}

fn fetch_manifest_commands(
    env: &EnvConfig,
    bearer: &str,
    http: &Http,
) -> Result<Vec<Command>, AppError> {
    let (status, body) = http
        .authed_request(&config::manifest_url(env), "GET", None, bearer)
        .map_err(|e| AppError::Generic(e.to_string()))?;
    if status == 401 {
        return Err(AppError::NeedsLogin(LoginReason::Expired));
    }
    if !(200..300).contains(&status) {
        return Err(AppError::Generic(format!(
            "Failed to fetch API manifest (HTTP {status})."
        )));
    }

    let hash = body.get("info").and_then(|i| i.get_str("x-registry-hash"));
    let mut cache = vec![
        (
            "fetchedAt".to_string(),
            num_from_i64(crate::clock_now_ms() as i64),
        ),
        ("doc".to_string(), body.clone()),
    ];
    if let Some(h) = hash {
        cache.push(("hash".to_string(), Json::Str(h.to_string())));
    }
    // Cache is an optimization; ignore write failures.
    let _ = store::write_private_file(&manifest_cache_path(env), &Json::Obj(cache).to_compact());

    manifest::build_commands(&body)
}

// --------------------------------------------------------------------------
// help
// --------------------------------------------------------------------------

fn version_string() -> String {
    format!("authproxy {}", config::cli_version())
}

/// The commands for a help screen, without ever prompting: the live manifest when signed in,
/// else the last saved one (any age). Also says why we're signed out, for the banner.
fn help_commands(
    env: &EnvConfig,
    http: &Http,
    deps: &Deps,
) -> (Option<Vec<Command>>, Option<LoginReason>) {
    let creds = match session::get_valid_credentials(http, env, (deps.now_ms)()) {
        Ok(c) => c,
        Err(AppError::NeedsLogin(r)) => return (cached_commands(env, None), Some(r)),
        Err(e) => {
            (deps.err)(&e.to_string());
            return (cached_commands(env, None), None);
        }
    };
    match load_manifest_commands(env, &creds.access_token, http) {
        Ok(cmds) => (Some(cmds), None),
        Err(AppError::NeedsLogin(r)) => (cached_commands(env, None), Some(r)),
        Err(e) => {
            let cached = cached_commands(env, None);
            (deps.err)(&format!(
                "warning: couldn't load the command list ({e}){}",
                if cached.is_some() {
                    "; showing the last one saved."
                } else {
                    "."
                }
            ));
            (cached, None)
        }
    }
}

/// `authproxy help [<group> [<command>]]`, `authproxy <group> help`, `… --help`.
fn cmd_help(
    env: &EnvConfig,
    path: &[String],
    flags: &Flags,
    http: &Http,
    deps: &Deps,
) -> Result<i32, AppError> {
    let term = &deps.term;
    if let [name] = path {
        if let Some(b) = help::builtin(name) {
            (deps.out)(&format!(
                "{}\n\n{}",
                term.bold(&format!("authproxy {}: {}", b.name, b.summary)),
                b.help
            ));
            return Ok(0);
        }
    }

    let (cached, signed_out) = help_commands(env, http, deps);
    let listing = args::has_flag(flags, "json") || args::has_flag(flags, "all");
    if path.is_empty() && !listing {
        let mut banner = signed_out.map(|r| r.message());
        if let Some(b) = banner {
            // The banner is for the person at the terminal; piped help stays clean.
            if !term.stdout_tty {
                (deps.err)(b);
                banner = None;
            }
        }
        (deps.out)(&help::render_top(
            term,
            &config::cli_version(),
            cached.as_deref(),
            banner,
        ));
        return Ok(0);
    }

    // Everything below needs the commands: offer to sign in if we have none.
    let commands = match cached {
        Some(c) => c,
        None => {
            let creds = ensure_session(env, http, deps)?;
            load_manifest_commands(env, &creds.access_token, http)?
        }
    };

    if path.is_empty() {
        if args::has_flag(flags, "json") {
            (deps.out)(&help::render_json(&commands));
        } else {
            (deps.out)(&help::render_all(term, &commands));
        }
        return Ok(0);
    }

    let commands = match session::get_valid_credentials(http, env, (deps.now_ms)()) {
        Ok(creds) => commands_with(env, commands, path, &creds.access_token, http),
        Err(_) => commands,
    };
    match resolve(&commands, path) {
        Resolved::Command(c, legacy) => {
            if legacy {
                deprecation_note(c, deps);
            }
            (deps.out)(&help::render_command(term, c, &commands));
            Ok(0)
        }
        Resolved::Group(g) => {
            let cmds = help::group_commands(&commands, &g);
            (deps.out)(&help::render_group(term, &g, &cmds, &commands));
            Ok(0)
        }
        Resolved::Unknown(lines) => {
            for l in lines {
                (deps.err)(&l);
            }
            Ok(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::sample_manifest_str;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use crate::testutil::{env_lock, with_temp_config_dir};
    use std::cell::RefCell;

    struct Captured {
        out: RefCell<Vec<String>>,
        err: RefCell<Vec<String>>,
        requests: RefCell<Vec<HttpRequest>>,
        /// The questions asked, and the answers to give (in order; `None` = EOF).
        prompts: RefCell<Vec<String>>,
        answers: RefCell<Vec<Option<String>>>,
        term: std::cell::Cell<Term>,
        host: FakeHost,
        stdin: RefCell<Vec<u8>>,
        /// Headers on every fake response (ADR-071's release headers).
        headers: RefCell<Vec<(String, String)>>,
    }

    /// `authproxy share`'s process host, recorded: no process ever runs in tests.
    pub(crate) struct FakeHost {
        pub connector: Option<std::path::PathBuf>,
        pub exit_code: i32,
        pub started: RefCell<Vec<Vec<String>>>,
        pub opened: RefCell<Vec<String>>,
        /// Order of events: "exec", "watch", "start".
        pub events: RefCell<Vec<&'static str>>,
        pub cwd: Option<String>,
        pub watch_fails: bool,
        pub knows: &'static str,
    }

    impl FakeHost {
        fn new() -> FakeHost {
            FakeHost {
                connector: Some(std::path::PathBuf::from(
                    "/usr/local/bin/authproxy-connector",
                )),
                exit_code: 0,
                started: RefCell::new(vec![]),
                opened: RefCell::new(vec![]),
                events: RefCell::new(vec![]),
                cwd: Some("myapp".into()),
                watch_fails: false,
                knows: "--mcp --mcp-new",
            }
        }
    }

    struct FakeChild {
        code: i32,
    }

    impl crate::share::RunningChild for FakeChild {
        fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
            Ok(None)
        }
        fn wait(&mut self) -> std::io::Result<i32> {
            Ok(self.code)
        }
    }

    impl ProcessHost for FakeHost {
        fn find_connector(&self) -> Option<std::path::PathBuf> {
            self.connector.clone()
        }
        fn start(
            &self,
            _program: &std::path::Path,
            args: &[String],
        ) -> std::io::Result<Box<dyn crate::share::RunningChild>> {
            self.events.borrow_mut().push("start");
            self.started.borrow_mut().push(args.to_vec());
            Ok(Box::new(FakeChild {
                code: self.exit_code,
            }))
        }
        fn connector_knows(&self, _program: &std::path::Path, option: &str) -> bool {
            self.knows.contains(option)
        }
        fn exec(&self, _program: &std::path::Path, args: &[String]) -> i32 {
            self.events.borrow_mut().push("exec");
            self.started.borrow_mut().push(args.to_vec());
            self.exit_code
        }
        fn watch_signals(&self) -> Result<(), String> {
            self.events.borrow_mut().push("watch");
            if self.watch_fails {
                Err("no handler".into())
            } else {
                Ok(())
            }
        }
        fn open_url(&self, url: &str) -> bool {
            self.opened.borrow_mut().push(url.to_string());
            true
        }
        fn cwd_name(&self) -> Option<String> {
            self.cwd.clone()
        }
    }

    fn future_creds() -> Credentials {
        Credentials {
            client_id: "ap_client_x".into(),
            access_token: "ap_at_live".into(),
            refresh_token: Some("ap_rt_live".into()),
            scope: "dashboard:read dashboard:write offline_access".into(),
            expires_at: crate::clock_now_ms() as i64 + 3_600_000,
            resource: "https://dash.authproxy.app".into(),
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
        }
    }

    /// Run with a routing mock transport keyed by `"<METHOD> <url-without-query>"`.
    fn run_with(argv: &[&str], routes: Vec<(&'static str, u16, String)>, cap: &Captured) -> i32 {
        let out = |s: &str| cap.out.borrow_mut().push(s.to_string());
        let err = |s: &str| cap.err.borrow_mut().push(s.to_string());
        let sleep = |_ms: u64| {};
        let now = || crate::clock_now_ms();
        let prompt = |q: &str| -> Option<String> {
            cap.prompts.borrow_mut().push(q.to_string());
            let mut a = cap.answers.borrow_mut();
            if a.is_empty() {
                None
            } else {
                a.remove(0)
            }
        };
        let transport = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
            cap.requests.borrow_mut().push(req.clone());
            let base = req.url.split('?').next().unwrap_or(&req.url);
            let key = format!("{} {}", req.method, base);
            for (k, status, body) in &routes {
                if *k == key {
                    return Ok(HttpResponse {
                        status: *status,
                        body: body.clone(),
                        headers: cap.headers.borrow().clone(),
                    });
                }
            }
            Err(std::io::Error::other(format!("unexpected request: {key}")))
        };
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let read_input = |s: &manifest::Source| match s {
            manifest::Source::Stdin => Ok(cap.stdin.borrow().clone()),
            manifest::Source::File(p) => std::fs::read(p),
        };
        let deps = Deps {
            read_input: &read_input,
            transport: &transport,
            out: &out,
            err: &err,
            sleep: &sleep,
            now_ms: &now,
            prompt: &prompt,
            term: cap.term.get(),
            host: &cap.host,
            // A clean environment: no `CI`, no silencing variable (the CI runner sets `CI=true`).
            env: &|_: &str| None,
        };
        run(&argv, &deps)
    }

    fn cap() -> Captured {
        Captured {
            out: RefCell::new(vec![]),
            err: RefCell::new(vec![]),
            requests: RefCell::new(vec![]),
            prompts: RefCell::new(vec![]),
            answers: RefCell::new(vec![]),
            term: std::cell::Cell::new(Term::plain(80)),
            host: FakeHost::new(),
            stdin: RefCell::new(vec![]),
            headers: RefCell::new(vec![]),
        }
    }

    /// A person at a terminal: prompts allowed, stdout is a TTY (no color, for stable text).
    fn tty_cap(answers: &[Option<&str>]) -> Captured {
        let c = cap();
        c.term.set(Term {
            interactive: true,
            stdout_tty: true,
            stderr_tty: false,
            color: false,
            width: 80,
        });
        *c.answers.borrow_mut() = answers.iter().map(|a| a.map(str::to_string)).collect();
        c
    }

    fn manifest_route() -> (&'static str, u16, String) {
        (
            "GET https://dash.authproxy.app/api/_manifest",
            200,
            sample_manifest_str().to_string(),
        )
    }

    fn login_routes() -> Vec<(&'static str, u16, String)> {
        vec![
            ("POST https://authproxy.app/_as/register", 201, r#"{"client_id":"ap_client_x"}"#.into()),
            ("POST https://authproxy.app/_as/device_authorization", 200, r#"{"device_code":"ap_dc_1","user_code":"BCDF-GHJK","verification_uri":"https://authproxy.app/_as/device","interval":0,"expires_in":600}"#.into()),
            ("POST https://authproxy.app/_as/token", 200, r#"{"access_token":"ap_at_live","refresh_token":"ap_rt_live","token_type":"Bearer","expires_in":3600,"scope":"dashboard:read dashboard:write offline_access"}"#.into()),
        ]
    }

    fn sites_route() -> (&'static str, u16, String) {
        (
            "GET https://dash.authproxy.app/api/acme/sites",
            200,
            r#"{"sites":[{"slug":"blog","enabled":1}]}"#.into(),
        )
    }

    #[test]
    fn login_device_grant_end_to_end() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            let code = run_with(
                &["login", "--read-only"],
                vec![
                    ("POST https://authproxy.app/_as/register", 201, r#"{"client_id":"ap_client_x"}"#.into()),
                    ("POST https://authproxy.app/_as/device_authorization", 200, r#"{"device_code":"ap_dc_1","user_code":"BCDF-GHJK","verification_uri":"https://authproxy.app/_as/device","verification_uri_complete":"https://authproxy.app/_as/device?user_code=BCDF-GHJK","interval":0,"expires_in":600}"#.into()),
                    ("POST https://authproxy.app/_as/token", 200, r#"{"access_token":"ap_at_live","refresh_token":"ap_rt_live","token_type":"Bearer","expires_in":3600,"scope":"dashboard:read offline_access"}"#.into()),
                ],
                &c,
            );
            assert_eq!(code, 0);
            let printed = c.out.borrow().join("\n");
            assert!(printed.contains("BCDF-GHJK"));
            assert!(printed.contains("https://authproxy.app/_as/device"));

            let creds =
                store::load_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE).unwrap();
            assert_eq!(creds.access_token, "ap_at_live");
            assert_eq!(creds.scope, "dashboard:read offline_access");
            #[cfg(unix)]
            assert_eq!(store::credentials_file_mode(), Some(0o600));

            // device authorization requested the read-only scope.
            let da = c
                .requests
                .borrow()
                .iter()
                .find(|r| r.url.ends_with("/device_authorization"))
                .unwrap()
                .clone();
            assert!(da
                .body
                .unwrap()
                .contains("scope=dashboard%3Aread+offline_access"));

            // The token is never printed anywhere.
            assert!(!printed.contains("ap_at_live"));
            assert!(!c.err.borrow().join("\n").contains("ap_at_live"));
        });
    }

    #[test]
    fn lists_sites_with_bearer_and_table() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &["sites", "list", "--org", "acme"],
                vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        sample_manifest_str().to_string(),
                    ),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites",
                        200,
                        r#"{"sites":[{"slug":"blog","enabled":1},{"slug":"docs","enabled":0}]}"#
                            .into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0);
            let auth = c
                .requests
                .borrow()
                .iter()
                .find(|r| r.url.ends_with("/api/acme/sites"))
                .unwrap()
                .headers
                .iter()
                .find(|(k, _)| k == "Authorization")
                .map(|(_, v)| v.clone());
            assert_eq!(auth.as_deref(), Some("Bearer ap_at_live"));
            let printed = c.out.borrow().join("\n");
            assert!(printed.contains("blog"));
            assert!(printed.contains("docs"));
        });
    }

    #[test]
    fn json_flag_prints_raw() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &["sites", "list", "--org", "acme", "--json"],
                vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        sample_manifest_str().to_string(),
                    ),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites",
                        200,
                        r#"{"sites":[{"slug":"blog"}]}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0);
            let parsed = json::parse(&c.out.borrow().join("\n")).unwrap();
            assert_eq!(
                parsed,
                json::parse(r#"{"sites":[{"slug":"blog"}]}"#).unwrap()
            );
        });
    }

    fn operator_login_routes(granted: &str) -> Vec<(&'static str, u16, String)> {
        vec![
            ("POST https://authproxy.app/_as/register", 201, r#"{"client_id":"ap_client_x"}"#.into()),
            ("POST https://authproxy.app/_as/device_authorization", 200, r#"{"device_code":"ap_dc_1","user_code":"BCDF-GHJK","verification_uri":"https://authproxy.app/_as/device","interval":0,"expires_in":600}"#.into()),
            ("POST https://authproxy.app/_as/token", 200, format!(r#"{{"access_token":"ap_at_live","refresh_token":"ap_rt_live","token_type":"Bearer","expires_in":3600,"scope":"{granted}"}}"#)),
        ]
    }

    fn device_scope_sent(c: &Captured) -> String {
        let da = c
            .requests
            .borrow()
            .iter()
            .find(|r| r.url.ends_with("/device_authorization"))
            .unwrap()
            .clone();
        let body = da.body.unwrap();
        let raw = body
            .split('&')
            .find_map(|kv| kv.strip_prefix("scope="))
            .unwrap()
            .to_string();
        raw.replace('+', " ").replace("%3A", ":")
    }

    #[test]
    fn login_never_asks_for_the_operator_scope_but_status_shows_a_granted_one() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            // The operator opted in on the approval page: the grant carries the scope the CLI never asked for.
            let granted = format!("{DEFAULT_SCOPE} {OPERATOR_SCOPE}");
            let c = cap();
            assert_eq!(run_with(&["login"], operator_login_routes(&granted), &c), 0);
            assert_eq!(device_scope_sent(&c), DEFAULT_SCOPE);
            let c = cap();
            assert_eq!(run_with(&["status"], vec![], &c), 0);
            assert!(c.out.borrow().join("\n").contains("Operator access: yes"));
            let c = cap();
            assert_eq!(run_with(&["status", "--json"], vec![], &c), 0);
            let parsed = json::parse(&c.out.borrow().join("\n")).unwrap();
            assert_eq!(parsed.get("operator"), Some(&Json::Bool(true)));
        });
    }

    #[test]
    fn status_of_a_member_session_has_no_operator_access() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(
                run_with(&["login"], operator_login_routes(DEFAULT_SCOPE), &c),
                0
            );
            let c = cap();
            assert_eq!(run_with(&["status"], vec![], &c), 0);
            assert!(!c.out.borrow().join("\n").contains("Operator access"));
            let c = cap();
            assert_eq!(run_with(&["status", "--json"], vec![], &c), 0);
            let parsed = json::parse(&c.out.borrow().join("\n")).unwrap();
            assert_eq!(parsed.get("operator"), Some(&Json::Bool(false)));
        });
    }

    #[test]
    fn login_operator_asks_for_nothing_more() {
        // The flag of 9b07d6a is gone: the scope is opted into on the approval page, never asked for by the CLI.
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            run_with(
                &["login", "--operator"],
                operator_login_routes(DEFAULT_SCOPE),
                &c,
            );
            if c.requests
                .borrow()
                .iter()
                .any(|r| r.url.ends_with("/device_authorization"))
            {
                assert_eq!(device_scope_sent(&c), DEFAULT_SCOPE);
            }
        });
    }

    #[test]
    fn operator_read_only_403_shows_the_server_message_not_a_scope_hint() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut creds = future_creds();
            creds.scope = format!("{DEFAULT_SCOPE} {OPERATOR_SCOPE}");
            store::save_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE, &creds)
                .unwrap();
            let c = cap();
            let code = run_with(
                &["sites", "create", "--org", "acme", "--name", "Blog", "--slug", "blog", "--backend-url", "https://blog.internal"],
                vec![
                    ("GET https://dash.authproxy.app/api/_manifest", 200, sample_manifest_str().to_string()),
                    (
                        "POST https://dash.authproxy.app/api/acme/sites",
                        403,
                        r#"{"error":"operator_read_only","code":"operator_read_only","message":"This organization is open to you read-only (AuthProxy operator view)."}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 3);
            let err = c.err.borrow().join("\n");
            assert!(err.contains("open to you read-only"), "{err}");
            assert!(!err.contains("scope"), "{err}");
        });
    }

    #[test]
    fn operator_reads_a_customer_org_with_its_slug() {
        // Nothing client-side stops a read of an org the caller isn't a member of: the server decides.
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut creds = future_creds();
            creds.scope = format!("dashboard:read offline_access {OPERATOR_SCOPE}");
            store::save_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE, &creds)
                .unwrap();
            let c = cap();
            assert_eq!(
                run_with(
                    &["sites", "list", "--org", "acme", "--json"],
                    vec![manifest_route(), sites_route()],
                    &c
                ),
                0
            );
            assert!(c.requests.borrow().iter().any(|r| r
                .url
                .starts_with("https://dash.authproxy.app/api/acme/sites")));
        });
    }

    /// The API document's create command, with a list flag; the request it would make is not mocked, so sending it fails the test.
    fn create_words(extra: &[&str]) -> (i32, String, usize) {
        let manifest = r#"{"openapi":"3.1.0","paths":{"/api/{org}/sites":{"post":{"operationId":"sites_create","security":[{"authproxyOAuth":["dashboard:write"]}],
            "parameters":[{"name":"org","in":"path","required":true,"schema":{"type":"string"}}],
            "requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"},"allowedProviders":{"type":"array","items":{"type":"string"}}},"required":["name"]}}}}}}}}"#;
        let c = cap();
        let argv = [&["sites", "create", "--org", "acme"], extra].concat();
        let routes = vec![
            (
                "GET https://dash.authproxy.app/api/_manifest",
                200,
                manifest.to_string(),
            ),
            (
                "POST https://dash.authproxy.app/api/acme/sites",
                200,
                "{}".into(),
            ),
        ];
        let code = run_with(&argv, routes, &c);
        let err = c.err.borrow().join("\n");
        let posts = c
            .requests
            .borrow()
            .iter()
            .filter(|r| r.method == "POST")
            .count();
        (code, err, posts)
    }

    #[test]
    fn a_word_that_belongs_to_no_flag_is_refused_before_anything_is_sent() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            for (extra, says) in [
                (
                    &["--name", "Blog", "--allowed-providers", "google", "s3cret"][..],
                    "after --allowed-providers belongs to no flag",
                ),
                (&["--name", "My", "app"][..], "after --name belongs"),
                (
                    &["--name", "My", "--json", "app"][..],
                    "after --json belongs",
                ),
                (&["--name", "Need", "help"][..], "after --name belongs"),
                (&["blog"][..], "Missing: --name."),
            ] {
                let (code, err, posts) = create_words(extra);
                assert_eq!((code, posts), (2, 0), "{extra:?}: {err}");
                assert!(err.contains(says), "{err}");
                assert!(!err.contains("s3cret"), "{err}");
            }
            for ok in [
                &["--name", "My app", "--allowed-providers", "google,github"][..],
                &[
                    "--name",
                    "Blog",
                    "--allowed-providers",
                    "google",
                    "--allowed-providers",
                    "github",
                ][..],
            ] {
                assert_eq!(create_words(ok), (0, String::new(), 1), "{ok:?}");
            }
        });
    }

    #[test]
    fn a_write_refused_for_the_role_says_what_the_api_says_not_to_sign_in_again() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut creds = future_creds();
            creds.scope = "dashboard:read dashboard:write offline_access".into();
            store::save_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE, &creds)
                .unwrap();
            let c = cap();
            let code = run_with(
                &[
                    "sites",
                    "create",
                    "--org",
                    "acme",
                    "--name",
                    "Blog",
                    "--slug",
                    "blog",
                    "--backend-url",
                    "https://blog.internal",
                ],
                vec![
                    manifest_route(),
                    (
                        "POST https://dash.authproxy.app/api/acme/sites",
                        403,
                        r#"{"message":"Access denied: requires sites:create permission"}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 3);
            let printed = c.err.borrow().join("\n");
            assert!(
                printed.contains("requires sites:create permission"),
                "{printed}"
            );
            assert!(!printed.contains("login"), "{printed}");
        });
    }

    #[test]
    fn write_scope_403_prompts_relogin() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut creds = future_creds();
            creds.scope = "dashboard:read offline_access".into();
            store::save_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE, &creds)
                .unwrap();
            let c = cap();
            let code = run_with(
                &[
                    "sites",
                    "create",
                    "--org",
                    "acme",
                    "--name",
                    "Blog",
                    "--slug",
                    "blog",
                    "--backend-url",
                    "https://blog.internal",
                ],
                vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        sample_manifest_str().to_string(),
                    ),
                    (
                        "POST https://dash.authproxy.app/api/acme/sites",
                        403,
                        r#"{"error":"insufficient_scope","message":"This token cannot write"}"#
                            .into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 3);
            let printed = c.err.borrow().join("\n");
            assert!(printed.contains("dashboard:write"));
            assert!(printed.to_lowercase().contains("login"));
        });
    }

    #[test]
    fn the_update_notice_follows_the_api_headers_once_a_day_and_never_with_json() {
        let _g = env_lock();
        with_temp_config_dir(|dir| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let routes = || vec![manifest_route(), sites_route()];
            let notice_lines = |c: &Captured| {
                c.err
                    .borrow()
                    .iter()
                    .filter(|l| l.contains("newer authproxy"))
                    .count()
            };
            let with_headers = |stderr_tty: bool| {
                let c = cap();
                c.term.set(Term {
                    stderr_tty,
                    ..Term::plain(80)
                });
                *c.headers.borrow_mut() = vec![
                    ("X-AuthProxy-CLI-Latest".into(), "99.0.0".into()),
                    ("X-AuthProxy-CLI-Minimum".into(), "0.1.0".into()),
                ];
                c
            };
            // --json, or stderr not a terminal: never.
            let c = with_headers(true);
            assert_eq!(
                run_with(&["sites", "list", "--org", "acme", "--json"], routes(), &c),
                0
            );
            assert_eq!(notice_lines(&c), 0);
            let c = with_headers(false);
            assert_eq!(
                run_with(&["sites", "list", "--org", "acme"], routes(), &c),
                0
            );
            assert_eq!(notice_lines(&c), 0);
            // A terminal: once, on stderr only, with the update command; then not again today.
            let c = with_headers(true);
            assert_eq!(
                run_with(&["sites", "list", "--org", "acme"], routes(), &c),
                0
            );
            assert_eq!(notice_lines(&c), 1, "{:?}", c.err.borrow());
            assert!(c
                .err
                .borrow()
                .iter()
                .any(|l| l.contains("Update with: authproxy update")));
            assert!(!c.out.borrow().iter().any(|l| l.contains("newer authproxy")));
            assert!(dir.join("update-notice.json").exists());
            let c = with_headers(true);
            assert_eq!(
                run_with(&["sites", "list", "--org", "acme"], routes(), &c),
                0
            );
            assert_eq!(notice_lines(&c), 0);
        });
    }

    #[test]
    fn api_401_reports_relogin() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &["sites", "list", "--org", "acme"],
                vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        sample_manifest_str().to_string(),
                    ),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites",
                        401,
                        r#"{"error":"invalid_token"}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 4);
            assert!(c.err.borrow().join("\n").to_lowercase().contains("login"));
        });
    }

    #[test]
    fn refuses_token_when_origins_differ() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            std::env::set_var("AUTHPROXY_API_BASE", "https://evil.example");
            let c = cap();
            let code = run_with(&["sites", "list", "--org", "acme"], vec![], &c);
            std::env::remove_var("AUTHPROXY_API_BASE");
            assert_eq!(code, 4);
            assert!(c.requests.borrow().is_empty()); // bearer NEVER sent to the override host
            assert!(c.err.borrow().join("\n").to_lowercase().contains("login"));
        });
    }

    #[test]
    fn strips_control_sequences_from_output() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let body = "{\"sites\":[{\"slug\":\"evil\u{1b}]52;c;x\u{07}\",\"enabled\":1}]}";
            let code = run_with(
                &["sites", "list", "--org", "acme"],
                vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        sample_manifest_str().to_string(),
                    ),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites",
                        200,
                        body.to_string(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0);
            let printed = c.out.borrow().join("\n");
            assert!(!printed.contains('\u{1b}'));
            assert!(!printed.contains('\u{07}'));
        });
    }

    #[test]
    fn refuses_api_command_when_logged_out() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            let code = run_with(&["sites", "list", "--org", "acme"], vec![], &c);
            assert_eq!(code, 4);
            assert!(c.err.borrow().join("\n").to_lowercase().contains("login"));
        });
    }

    #[test]
    fn errors_on_missing_required_flag() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &["sites", "list"],
                vec![(
                    "GET https://dash.authproxy.app/api/_manifest",
                    200,
                    sample_manifest_str().to_string(),
                )],
                &c,
            );
            assert_eq!(code, 2);
            assert!(c.err.borrow().join("\n").contains("--org"));
        });
    }

    #[test]
    fn logout_revokes_and_clears() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &["logout"],
                vec![("POST https://authproxy.app/_as/revoke", 200, "{}".into())],
                &c,
            );
            assert_eq!(code, 0);
            assert!(
                store::load_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE).is_none()
            );
            let revoked: Vec<String> = c
                .requests
                .borrow()
                .iter()
                .filter_map(|r| r.body.clone())
                .collect();
            assert!(revoked.iter().any(|b| b.contains("token=ap_rt_live")));
            assert!(revoked.iter().any(|b| b.contains("token=ap_at_live")));
        });
    }

    // ---- help tiers ------------------------------------------------------

    #[test]
    fn top_level_help_lists_groups_only() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            for argv in [&[][..], &["help"][..], &["--help"][..]] {
                let c = cap();
                assert_eq!(run_with(argv, vec![manifest_route()], &c), 0);
                let out = c.out.borrow().join("\n");
                assert!(out.contains("Get started"), "{out}");
                assert!(out.contains("\n  sites "));
                assert!(out.contains("\n  orgs "));
                assert!(!out.contains("Create a site in an organization"));
                assert!(!out.contains("not signed in"));
                assert!(c.err.borrow().is_empty());
            }
        });
    }

    #[test]
    fn group_help_forms_agree() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let mut outputs = Vec::new();
            for argv in [
                &["sites", "help"][..],
                &["sites", "--help"][..],
                &["help", "sites"][..],
                &["sites"][..],
            ] {
                let c = cap();
                assert_eq!(run_with(argv, vec![manifest_route()], &c), 0, "{argv:?}");
                outputs.push(c.out.borrow().join("\n"));
            }
            assert!(outputs[0].contains("authproxy sites (4 commands)"));
            assert!(outputs[0].contains("Create a site in an organization and bring it live."));
            assert!(outputs.iter().all(|o| *o == outputs[0]));
        });
    }

    #[test]
    fn command_help_forms_agree() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let mut outputs = Vec::new();
            for argv in [
                &["sites", "create", "--help"][..],
                &["sites", "create", "help"][..],
                &["help", "sites", "create"][..],
                &["sites", "create", "-h"][..],
            ] {
                let c = cap();
                assert_eq!(run_with(argv, vec![manifest_route()], &c), 0, "{argv:?}");
                outputs.push(c.out.borrow().join("\n"));
            }
            assert!(outputs[0].starts_with("authproxy sites create"));
            assert!(outputs[0].contains("Example"));
            assert!(outputs.iter().all(|o| *o == outputs[0]));
        });
    }

    #[test]
    fn unknown_names_suggest_the_closest() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            assert_eq!(run_with(&["sitez", "list"], vec![manifest_route()], &c), 2);
            let err = c.err.borrow().join("\n");
            assert!(err.contains("unknown command `authproxy sitez`"), "{err}");
            assert!(err.contains("Did you mean `authproxy sites`?"));

            let c = cap();
            assert_eq!(run_with(&["sites", "lst"], vec![manifest_route()], &c), 2);
            assert!(c
                .err
                .borrow()
                .join("\n")
                .contains("Did you mean `authproxy sites list`?"));

            let c = cap();
            assert_eq!(run_with(&["help", "sitez"], vec![manifest_route()], &c), 2);
        });
    }

    #[test]
    fn legacy_names_still_run_with_a_note() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &["site", "access-logs", "--org", "acme", "--slug", "blog"],
                vec![
                    manifest_route(),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites/blog/access-logs",
                        200,
                        r#"{"entries":[]}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0);
            let err = c.err.borrow().join("\n");
            assert!(
                err.contains("`authproxy site access-logs` is now `authproxy sites access-logs`"),
                "{err}"
            );
            // The note is on stderr only: stdout stays the command's output.
            assert!(!c.out.borrow().join("\n").contains("note:"));
        });
    }

    #[test]
    fn help_json_lists_every_command() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            assert_eq!(run_with(&["help", "--json"], vec![manifest_route()], &c), 0);
            let parsed = json::parse(&c.out.borrow().join("\n")).unwrap();
            assert_eq!(parsed.as_array().unwrap().len(), 6);

            let c = cap();
            assert_eq!(run_with(&["help", "--all"], vec![manifest_route()], &c), 0);
            assert_eq!(
                c.out
                    .borrow()
                    .join("\n")
                    .lines()
                    .filter(|l| l.starts_with("  "))
                    .count(),
                6
            );
        });
    }

    #[test]
    fn builtin_help_does_not_run_the_command() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            // No routes: `login --help` must not start a device flow.
            assert_eq!(run_with(&["login", "--help"], vec![], &c), 0);
            assert!(c.out.borrow().join("\n").contains("Usage: authproxy login"));
            assert!(c.requests.borrow().is_empty());
        });
    }

    // ---- signed out ------------------------------------------------------

    #[test]
    fn signed_out_top_level_shows_banner_in_a_terminal() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = tty_cap(&[]);
            assert_eq!(run_with(&[], vec![], &c), 0);
            let out = c.out.borrow().join("\n");
            assert!(out.starts_with("You're not signed in. Run `authproxy login` to get started."));
            assert!(out.contains("Get started"));
            assert!(out.contains("Sign in to see them"));
            assert!(c.requests.borrow().is_empty());
            assert!(c.prompts.borrow().is_empty()); // help never prompts
        });
    }

    #[test]
    fn signed_out_top_level_piped_keeps_stdout_clean() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(run_with(&["help"], vec![], &c), 0);
            assert!(!c.out.borrow().join("\n").contains("not signed in"));
            assert!(c.err.borrow().join("\n").contains("You're not signed in."));
        });
    }

    #[test]
    fn signed_out_help_uses_the_saved_manifest() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let env = config::resolve_env(false, None).unwrap();
            let stale = Json::Obj(vec![
                ("fetchedAt".into(), num_from_i64(0)),
                ("doc".into(), json::parse(sample_manifest_str()).unwrap()),
            ]);
            store::ensure_dir().unwrap();
            store::write_private_file(&manifest_cache_path(&env), &stale.to_compact()).unwrap();
            let c = cap();
            assert_eq!(run_with(&["sites", "help"], vec![], &c), 0);
            assert!(c
                .out
                .borrow()
                .join("\n")
                .contains("authproxy sites (4 commands)"));
            assert!(c.requests.borrow().is_empty());
        });
    }

    #[test]
    fn signed_out_bare_group_uses_the_saved_manifest_too() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let env = config::resolve_env(false, None).unwrap();
            let stale = Json::Obj(vec![
                ("fetchedAt".into(), num_from_i64(0)),
                ("doc".into(), json::parse(sample_manifest_str()).unwrap()),
            ]);
            store::ensure_dir().unwrap();
            store::write_private_file(&manifest_cache_path(&env), &stale.to_compact()).unwrap();
            let c = tty_cap(&[]);
            assert_eq!(run_with(&["sites"], vec![], &c), 0);
            assert!(c
                .out
                .borrow()
                .join("\n")
                .contains("authproxy sites (4 commands)"));
            assert!(c.prompts.borrow().is_empty());
        });
    }

    /// The saved list, `age_ms` old and without `orgs list`; signed in.
    fn older_list(age_ms: i128) {
        let env = config::resolve_env(false, None).unwrap();
        let old = sample_manifest_str().replace("orgs_list", "teams_list");
        let list = Json::Obj(vec![
            (
                "fetchedAt".into(),
                num_from_i64((crate::clock_now_ms() - age_ms) as i64),
            ),
            ("doc".into(), json::parse(&old).unwrap()),
        ]);
        store::save_credentials(&env.name, store::DEFAULT_PROFILE, &future_creds()).unwrap();
        store::write_private_file(&manifest_cache_path(&env), &list.to_compact()).unwrap();
    }

    fn lists_read(c: &Captured) -> usize {
        let requests = c.requests.borrow();
        let list = |r: &&HttpRequest| r.url.ends_with("/api/_manifest");
        requests.iter().filter(list).count()
    }

    #[test]
    fn a_command_newer_than_the_saved_list_is_found() {
        let _g = env_lock();
        for argv in [&["orgs", "list"][..], &["orgs", "list", "help"], &["orgs"]] {
            with_temp_config_dir(|_| {
                older_list(60_000);
                let c = cap();
                let orgs = (
                    "GET https://dash.authproxy.app/api/orgs",
                    200,
                    r#"{"orgs":[{"slug":"acme"}]}"#.to_string(),
                );
                let code = run_with(argv, vec![manifest_route(), orgs], &c);
                assert_eq!(code, 0, "{argv:?}: {:?}", c.err.borrow());
                assert_eq!(lists_read(&c), 1);
                assert!(c.err.borrow().is_empty(), "{:?}", c.err.borrow());
            });
        }
    }

    #[test]
    fn a_mistyped_command_reads_the_list_again_at_most_once() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            older_list(60_000);
            let c = cap();
            for _ in 0..3 {
                for argv in [&["sites", "lisst"][..], &["sites", "lisst", "help"]] {
                    assert_eq!(run_with(argv, vec![manifest_route()], &c), 2);
                }
            }
            assert_eq!(lists_read(&c), 1);
            let said = c.err.borrow().join("\n");
            assert_eq!(
                said.matches("Did you mean `authproxy sites list`?").count(),
                6
            );
        });
        // A list that was just read isn't asked for again.
        with_temp_config_dir(|_| {
            older_list(5_000);
            let c = cap();
            assert_eq!(run_with(&["sites", "lisst"], vec![manifest_route()], &c), 2);
            assert_eq!(lists_read(&c), 0);
        });
    }

    #[test]
    fn an_unknown_command_without_a_network_answers_from_the_saved_list() {
        let _g = env_lock();
        for routes in [
            vec![],
            vec![(
                "GET https://dash.authproxy.app/api/_manifest",
                503,
                "{}".to_string(),
            )],
        ] {
            with_temp_config_dir(|_| {
                older_list(60_000);
                let c = cap();
                assert_eq!(run_with(&["sites", "lisst"], routes.clone(), &c), 2);
                assert_eq!(
                    *c.err.borrow(),
                    [
                        "error: unknown command `authproxy sites lisst`.",
                        "Did you mean `authproxy sites list`?",
                        "Run `authproxy sites help` to see its commands.",
                    ]
                );
            });
        }
    }

    #[test]
    fn signed_out_group_help_without_a_saved_manifest_needs_sign_in() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(run_with(&["sites", "help"], vec![], &c), 4);
            assert!(c.err.borrow().join("\n").contains("Run `authproxy login`"));
        });
    }

    #[test]
    fn signed_out_command_without_a_terminal_exits_4_without_asking() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(run_with(&["sites", "list", "--org", "acme"], vec![], &c), 4);
            assert_eq!(
                c.err.borrow().join("\n"),
                "You're not signed in. Run `authproxy login` to get started."
            );
            assert!(c.prompts.borrow().is_empty());
            assert!(c.out.borrow().is_empty());
        });
    }

    #[test]
    fn no_input_never_asks_even_in_a_terminal() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = tty_cap(&[Some("y")]);
            let code = run_with(
                &["sites", "list", "--org", "acme", "--no-input"],
                vec![],
                &c,
            );
            assert_eq!(code, 4);
            assert!(c.prompts.borrow().is_empty());
        });
    }

    #[test]
    fn signed_out_command_in_a_terminal_offers_to_sign_in_then_runs() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = tty_cap(&[Some("\n")]); // Enter = yes
            let mut routes = login_routes();
            routes.push(manifest_route());
            routes.push(sites_route());
            let code = run_with(&["sites", "list", "--org", "acme", "--json"], routes, &c);
            assert_eq!(code, 0);
            assert_eq!(c.prompts.borrow().as_slice(), ["Sign in now? [Y/n] "]);
            let err = c.err.borrow().join("\n");
            assert!(err.starts_with("You're not signed in."));
            assert!(err.contains("BCDF-GHJK")); // the device code went to stderr…
                                                // …so stdout is exactly the command's JSON.
            let parsed = json::parse(&c.out.borrow().join("\n")).unwrap();
            assert!(parsed.get("sites").is_some());
            assert!(
                store::load_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE).is_some()
            );
        });
    }

    #[test]
    fn declining_the_sign_in_offer_exits_4() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            for answer in [Some("n"), None] {
                let c = tty_cap(&[answer]);
                let code = run_with(&["sites", "list", "--org", "acme"], vec![], &c);
                assert_eq!(code, 4);
                assert!(c.err.borrow().join("\n").contains("Run `authproxy login`"));
                assert!(c.requests.borrow().is_empty());
            }
        });
    }

    #[test]
    fn expired_session_says_so() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut creds = future_creds();
            creds.refresh_token = None;
            creds.expires_at = 0;
            store::save_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE, &creds)
                .unwrap();

            let c = cap();
            assert_eq!(run_with(&["sites", "list", "--org", "acme"], vec![], &c), 4);
            assert_eq!(
                c.err.borrow().join("\n"),
                "Your session expired. Run `authproxy login` to sign in again."
            );

            let c = tty_cap(&[Some("n")]);
            assert_eq!(run_with(&["sites", "list", "--org", "acme"], vec![], &c), 4);
            assert!(c.err.borrow()[0].starts_with("Your session expired."));
            assert_eq!(c.prompts.borrow().len(), 1);

            let c = tty_cap(&[]);
            assert_eq!(run_with(&[], vec![], &c), 0);
            assert!(c.out.borrow()[0].starts_with("Your session expired."));
        });
    }

    #[test]
    fn status_reports_the_session() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(run_with(&["status"], vec![], &c), 4);
            assert!(c.err.borrow().join("\n").contains("not signed in"));

            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            assert_eq!(run_with(&["status"], vec![], &c), 0);
            let out = c.out.borrow().join("\n");
            assert!(out.contains("Signed in to prod"));
            assert!(!out.contains("ap_at_live"));

            let c = cap();
            assert_eq!(run_with(&["status", "--json"], vec![], &c), 0);
            let parsed = json::parse(&c.out.borrow().join("\n")).unwrap();
            assert_eq!(parsed.get("signedIn").and_then(Json::as_bool), Some(true));
            assert!(c.requests.borrow().is_empty());
        });
    }

    // ----------------------------------------------------------------------
    // authproxy share (ADR-063)
    // ----------------------------------------------------------------------

    const SHARED: &str = r#"{"success":true,"created":true,"enabledAgain":false,"ownerReadded":false,"ownerEmail":"me@x.com","allow":{"emails":["me@x.com","alice@client.com"],"domains":["team.com"]},"site":{"slug":"myapp","name":"myapp","url":"https://myapp-x7k.on.authproxy.app","tunnel":{"status":"never_connected"}}}"#;

    fn orgs_route(body: &str) -> (&'static str, u16, String) {
        (
            "GET https://dash.authproxy.app/api/orgs",
            200,
            body.to_string(),
        )
    }
    fn one_org() -> (&'static str, u16, String) {
        orgs_route(r#"{"organizations":[{"slug":"acme","name":"Acme"}]}"#)
    }
    fn share_ok() -> (&'static str, u16, String) {
        (
            "POST https://dash.authproxy.app/api/acme/shares",
            200,
            SHARED.to_string(),
        )
    }
    fn body_of(c: &Captured, suffix: &str) -> Json {
        let reqs = c.requests.borrow();
        let r = reqs
            .iter()
            .find(|r| r.url.split('?').next().unwrap().ends_with(suffix))
            .expect("request sent");
        json::parse(r.body.as_deref().unwrap_or("null")).unwrap()
    }
    fn signed_in() {
        store::save_credentials(
            &config::EnvName::Prod,
            store::DEFAULT_PROFILE,
            &future_creds(),
        )
        .unwrap();
    }

    #[test]
    fn empty_bodies_and_a_scope_of_its_own() {
        const DOC: &str = r#"{"info":{},"paths":{
          "/api/s/sign-out-all":{"post":{"operationId":"sites_sign_out_all","requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","properties":{}}}}}}},
          "/api/s/ping":{"post":{"operationId":"sites_ping"}},
          "/api/s/limit":{"post":{"operationId":"sites_limit","requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","properties":{"scope":{"type":"string","enum":["caller","site"]}},"required":["scope"]}}}}}}}}"#;
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let send = |argv: &[&str], path: &'static str| {
                let c = cap();
                let routes = vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        DOC.to_string(),
                    ),
                    (path, 200, "{}".to_string()),
                ];
                let code = run_with(argv, routes, &c);
                let requests = c.requests.borrow();
                let sent = requests.iter().find(|r| r.method == "POST").unwrap();
                (code, sent.body.clone())
            };
            // The API wants a body here: an empty object, not nothing.
            assert_eq!(
                send(
                    &["sites", "sign-out-all"],
                    "POST https://dash.authproxy.app/api/s/sign-out-all"
                ),
                (0, Some("{}".to_string()))
            );
            assert_eq!(
                send(
                    &["sites", "ping"],
                    "POST https://dash.authproxy.app/api/s/ping"
                ),
                (0, None)
            );
            // `--scope` is the login's flag, and this command's own.
            assert_eq!(
                send(
                    &["sites", "limit", "--scope", "caller"],
                    "POST https://dash.authproxy.app/api/s/limit"
                ),
                (0, Some(r#"{"scope":"caller"}"#.to_string()))
            );
            // Elsewhere it still isn't sent.
            assert_eq!(
                send(
                    &["sites", "ping", "--scope", "x"],
                    "POST https://dash.authproxy.app/api/s/ping"
                ),
                (0, None)
            );
        });
    }

    #[test]
    fn the_api_document_says_what_an_answer_is_about() {
        const DOC: &str = r#"{"info":{},"paths":{"/api/c":{"get":{"operationId":"tools_changes","x-output":["changes.hash"]}}}}"#;
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let answer = r#"{"sites":[{"slug":"s"}],"changes":[{"hash":"abc"}]}"#;
            let routes = vec![
                (
                    "GET https://dash.authproxy.app/api/_manifest",
                    200,
                    DOC.to_string(),
                ),
                (
                    "GET https://dash.authproxy.app/api/c",
                    200,
                    answer.to_string(),
                ),
            ];
            assert_eq!(run_with(&["tools", "changes"], routes, &c), 0);
            let out = c.out.borrow().join("\n");
            assert!(out.contains("abc") && !out.contains("sites"), "{out}");
            // What is left out is said on stderr, so a pipe gets the answer only.
            let err = c.err.borrow().join("\n");
            assert!(err.contains("Not shown: sites (1)"), "{err}");
        });
    }

    #[test]
    fn json_flags_read_a_file_or_stdin() {
        const DOC: &str = r#"{"info":{},"paths":{"/api/p":{"post":{"operationId":"policies_create","requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
            "rules":{"type":"object"},"more":{"type":"object"},"name":{"type":"string"}}}}}}}}}}"#;
        let _g = env_lock();
        with_temp_config_dir(|dir| {
            signed_in();
            let file = dir.join("rules.json");
            let at = format!("@{}", file.display());
            let send = |args: &[&str], stdin: &[u8]| {
                let c = cap();
                *c.stdin.borrow_mut() = stdin.to_vec();
                let argv: Vec<&str> = ["policies", "create"].iter().chain(args).copied().collect();
                let routes = vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        DOC.to_string(),
                    ),
                    (
                        "POST https://dash.authproxy.app/api/p",
                        200,
                        "{}".to_string(),
                    ),
                ];
                let code = run_with(&argv, routes, &c);
                let sent = c
                    .requests
                    .borrow()
                    .iter()
                    .find(|r| r.method == "POST")
                    .and_then(|r| r.body.clone());
                let err = c.err.borrow().join("\n");
                (code, sent.unwrap_or_default(), err)
            };
            std::fs::write(&file, "\u{feff}{\n \"emails\": [\"a@x.com\"]\n}\n").unwrap();
            let (code, sent, err) = send(&["--rules", &at], b"");
            assert_eq!(
                (code, sent.as_str()),
                (0, r#"{"rules":{"emails":["a@x.com"]}}"#),
                "{err}"
            );
            let (code, sent, err) = send(&["--rules", "-", "--name", "@x"], b"{\"a\":1}\n");
            assert_eq!(
                (code, sent.as_str()),
                (0, r#"{"rules":{"a":1},"name":"@x"}"#),
                "{err}"
            );

            // What a file holds is never read as another file.
            std::fs::write(&file, &at).unwrap();
            let (code, sent, err) = send(&["--rules", &at], b"");
            assert_eq!((code, sent.as_str()), (2, ""));
            assert!(err.contains("not valid JSON"), "{err}");

            // UTF-16, as some Windows shells write it.
            std::fs::write(&file, b"\xff\xfe{\0}\0").unwrap();
            assert!(send(&["--rules", &at], b"").2.contains("not UTF-8"));
            let (code, sent, err) = send(&["--rules", "@no-such-file.json"], b"");
            assert_eq!((code, sent.as_str()), (2, ""));
            assert!(
                err.contains("--rules: can't read no-such-file.json"),
                "{err}"
            );
            assert!(send(&["--rules", "-", "--more", "-"], b"{}")
                .2
                .contains("only one flag"));
        });
    }

    #[test]
    fn a_refused_request_names_the_flags() {
        let flag_of = |f: &str| match f {
            "allowedEmails" => Some("allowed-emails".to_string()),
            "rules" => Some("rules".to_string()),
            _ => None,
        };
        let lines = |issues: &str| {
            let body =
                format!(r#"{{"message":"Request body failed validation.","issues":{issues}}}"#);
            issue_lines(&json::parse(&body).unwrap(), &flag_of)
        };
        assert_eq!(
            lines(
                r#"[{"path":"allowedEmails","message":"Required"},{"path":"allowedEmails.1","message":"Not an email"},
                {"path":"rules.emails.0","message":"Bad"},{"path":"other.x","message":"Unknown"},{"path":"","message":"Set at least one limit"},{"path":"rules"}]"#
            ),
            vec![
                "  --allowed-emails: Required",
                "  --allowed-emails (item 2): Not an email",
                "  --rules (emails.0): Bad",
                "  other.x: Unknown",
                "  Set at least one limit",
                "  --rules: not valid",
            ]
        );
        // The server's text can't drive the terminal, and a long list is cut.
        assert!(
            !lines(r#"[{"path":"x","message":"a\u001b]52;c;x\u0007b"}]"#)[0].contains('\u{1b}')
        );
        let many = lines(&format!("[{}]", vec![r#"{"message":"m"}"#; 25].join(",")));
        assert_eq!((many.len(), many[20].as_str()), (21, "  … and 5 more"));
        assert!(lines("[]").is_empty() && lines("null").is_empty());
    }

    #[test]
    fn refusals_reach_the_person_for_commands_and_for_share() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let refusal = |field: &str| {
                format!(
                    r#"{{"error":"validation_error","message":"Request body failed validation.","issues":[{{"path":"{field}","message":"Too long"}}]}}"#
                )
            };
            let c = cap();
            let argv = [
                "sites",
                "update-backend",
                "--org",
                "acme",
                "--slug",
                "s",
                "--backend-url",
                "x",
            ];
            let manifest = (
                "GET https://dash.authproxy.app/api/_manifest",
                200,
                crate::fixtures::sample_manifest_str().to_string(),
            );
            let route = "PATCH https://dash.authproxy.app/api/acme/sites/s/backend";
            let code = run_with(
                &argv,
                vec![manifest, (route, 400, refusal("backendUrl"))],
                &c,
            );
            assert_eq!(code, 1);
            let err = c.err.borrow().join("\n");
            assert!(
                err.contains(
                    "(HTTP 400): Request body failed validation.\n  --backend-url: Too long"
                ),
                "{err}"
            );

            let c = cap();
            let route = "POST https://dash.authproxy.app/api/acme/shares";
            let code = run_with(
                &["share", "3000"],
                vec![one_org(), (route, 400, refusal("allow.0"))],
                &c,
            );
            assert_eq!(code, 1);
            let err = c.err.borrow().join("\n");
            assert!(err.contains("\n  --allow (item 1): Too long"), "{err}");
        });
    }

    #[test]
    fn share_calls_sites_share_then_runs_the_connector() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &[
                    "share",
                    "3000",
                    "--allow",
                    "alice@client.com, @team.com",
                    "--allow",
                    "bob@y.com",
                ],
                vec![one_org(), share_ok()],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            let body = body_of(&c, "/api/acme/shares");
            assert_eq!(body.get_str("name"), Some("myapp")); // the directory's name
            assert_eq!(body.get_str("localUrlHint"), Some("http://localhost:3000"));
            let allow: Vec<&str> = body
                .get("allow")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Json::as_str)
                .collect();
            assert_eq!(allow, vec!["alice@client.com", "@team.com", "bob@y.com"]);
            assert!(body.get("replaceAllow").is_none());
            // The connector, with no credential in its arguments. Nothing runs after it (no --rm, no browser): handed
            // over with exec, so its signals are its own and no handler is installed here.
            assert_eq!(
                *c.host.started.borrow(),
                vec![vec!["run", "acme/myapp", "--to", "http://localhost:3000"]
                    .into_iter()
                    .map(String::from)
                    .collect::<Vec<_>>()]
            );
            assert_eq!(*c.host.events.borrow(), vec!["exec"]);
            let printed = c.out.borrow().join("\n");
            assert!(printed.contains("https://myapp-x7k.on.authproxy.app"));
            assert!(printed
                .contains("Who can sign in: you (me@x.com), alice@client.com, anyone @team.com"));
            assert!(
                !printed.contains("ap_at_live")
                    && !c.err.borrow().join("\n").contains("ap_at_live")
            );
            // Not a terminal: never asked, never opened.
            assert!(c.prompts.borrow().is_empty());
            assert!(c.host.opened.borrow().is_empty());
        });
    }

    fn share_mcp_ok(site_type: &str) -> (&'static str, u16, String) {
        let body = SHARED
            .replace("\"slug\":\"myapp\"", "\"slug\":\"myapp-mcp\"")
            .replace(
                "\"name\":\"myapp\"",
                &format!("\"name\":\"myapp-mcp\",\"siteType\":\"{site_type}\""),
            );
        ("POST https://dash.authproxy.app/api/acme/shares", 200, body)
    }

    #[test]
    fn share_mcp_runs_a_program_through_the_connector() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let argv = [
                "share", "--mcp", "--quiet", "--", "npx", "-y", "server", "--allow", "x", "--", "y",
            ];
            let code = run_with(&argv, vec![one_org(), share_mcp_ok("mcp")], &c);
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            let body = body_of(&c, "/api/acme/shares");
            assert_eq!(body.get_str("name"), Some("myapp-mcp"));
            assert_eq!(body.get_str("siteType"), Some("mcp"));
            // Nothing about the program leaves this computer, and its arguments are never ours.
            assert!(body.get("localUrlHint").is_none() && body.get("allow").is_none());
            assert_eq!(
                c.host.started.borrow()[0].join(" "),
                "run acme/myapp-mcp --mcp --quiet -- npx -y server --allow x -- y"
            );
            let printed = c.out.borrow().join("\n");
            assert!(printed.contains("https://myapp-x7k.on.authproxy.app/mcp"));
            assert!(printed.contains("every tool of this program"));
            assert!(c.prompts.borrow().is_empty());
        });
    }

    #[test]
    fn share_mcp_with_a_port_is_an_mcp_site_and_keeps_connector_options() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            c.term.set(Term {
                interactive: true,
                ..c.term.get()
            });
            let argv = ["share", "--mcp", "3000", "--", "--host-header", "preserve"];
            let code = run_with(&argv, vec![one_org(), share_mcp_ok("mcp")], &c);
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            let body = body_of(&c, "/api/acme/shares");
            assert_eq!(body.get_str("siteType"), Some("mcp"));
            assert_eq!(body.get_str("localUrlHint"), Some("http://localhost:3000"));
            assert_eq!(
                c.host.started.borrow()[0].join(" "),
                "run acme/myapp-mcp --to http://localhost:3000 --mcp --host-header preserve"
            );
            // In a terminal too: an MCP site has no page to open.
            assert!(c.prompts.borrow().is_empty() && c.host.opened.borrow().is_empty());
        });
    }

    #[test]
    fn share_mcp_refuses_an_old_connector_before_creating_anything_and_an_old_dashboard() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let mut c = cap();
            c.host.knows = "";
            let argv = ["share", "--mcp", "--", "npx", "server"];
            assert_eq!(run_with(&argv, vec![], &c), 1);
            assert!(c.requests.borrow().is_empty(), "nothing was created");
            assert!(c.err.borrow().join("\n").contains("authproxy update"));

            // One that knows `--mcp`, but not yet the newest version of the protocol.
            c.host.knows = "--mcp";
            c.err.borrow_mut().clear();
            let newer = ["share", "--mcp", "--mcp-new", "--", "npx", "server"];
            assert_eq!(run_with(&newer, vec![], &c), 1);
            assert!(c.err.borrow().join("\n").contains("too old for --mcp-new"));
            for wrong in [
                &["share", "3000", "--mcp", "--mcp-new"][..],
                &["share", "3000", "--mcp-new"],
            ] {
                assert_eq!(run_with(wrong, vec![], &c), 2, "{wrong:?}");
            }
            assert!(c.requests.borrow().is_empty(), "nothing was created");
            let c = cap();
            assert_eq!(
                run_with(&newer, vec![one_org(), share_mcp_ok("mcp")], &c),
                0
            );
            assert_eq!(
                c.host.started.borrow()[0].join(" "),
                "run acme/myapp-mcp --mcp --mcp-new -- npx server"
            );

            let c = cap();
            let code = run_with(&argv, vec![one_org(), share_mcp_ok("web")], &c);
            assert_eq!(code, 1);
            assert!(c.host.started.borrow().is_empty(), "nothing was started");
            assert!(c.err.borrow().join("\n").contains("share rm myapp-mcp"));

            // No program, and an app without --mcp stays as it was.
            let c = cap();
            assert_eq!(run_with(&["share", "--mcp"], vec![], &c), 2);
            let c = cap();
            run_with(&["share", "3000"], vec![one_org(), share_ok()], &c);
            assert!(body_of(&c, "/api/acme/shares").get("siteType").is_none());
        });
    }

    #[test]
    fn share_passes_options_after_double_dash_and_staging_to_the_connector() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Staging,
                store::DEFAULT_PROFILE,
                &Credentials {
                    resource: "https://dash.staging.authproxy.app".into(),
                    as_base: "https://staging.authproxy.app".into(),
                    api_base: "https://dash.staging.authproxy.app".into(),
                    ..future_creds()
                },
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &[
                    "share",
                    "--staging",
                    "--name",
                    "Demo",
                    "--org",
                    "acme",
                    "--to",
                    "https://localhost:8443/",
                    "--",
                    "--host-header",
                    "preserve",
                ],
                vec![(
                    "POST https://dash.staging.authproxy.app/api/acme/shares",
                    200,
                    SHARED.to_string(),
                )],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            // --org given: no org lookup.
            assert!(!c
                .requests
                .borrow()
                .iter()
                .any(|r| r.url.ends_with("/api/orgs")));
            let reqs = c.requests.borrow();
            let body = json::parse(reqs[0].body.as_deref().unwrap()).unwrap();
            assert_eq!(body.get_str("name"), Some("Demo"));
            assert_eq!(body.get_str("localUrlHint"), Some("https://localhost:8443"));
            assert!(body.get("allow").is_none());
            assert_eq!(
                c.host.started.borrow()[0],
                vec![
                    "run",
                    "acme/myapp",
                    "--to",
                    "https://localhost:8443",
                    "--staging",
                    "--host-header",
                    "preserve"
                ]
            );
        });
    }

    #[test]
    fn share_reset_allow_sends_replace_allow() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            assert_eq!(
                run_with(
                    &["share", "3000", "--reset-allow"],
                    vec![one_org(), share_ok()],
                    &c
                ),
                0
            );
            let body = body_of(&c, "/api/acme/shares");
            assert_eq!(body.get("replaceAllow").and_then(Json::as_bool), Some(true));
            assert_eq!(
                body.get("allow").unwrap().as_array().map(|a| a.len()),
                Some(0)
            );
        });
    }

    #[test]
    fn share_usage_errors_exit_2_without_any_request() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            for argv in [
                vec!["share"],
                vec!["share", "70000"],
                vec!["share", "3k"],
                vec!["share", "3000", "--bogus"],
                vec!["share", "3000", "extra"],
                vec!["share", "--to", "localhost:3000"],
            ] {
                let c = cap();
                assert_eq!(run_with(&argv, vec![], &c), 2, "{argv:?}");
                assert!(c.requests.borrow().is_empty(), "{argv:?}");
                assert!(c.host.started.borrow().is_empty());
            }
        });
    }

    #[test]
    fn share_without_the_connector_still_shares_and_prints_the_command() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let mut c = cap();
            c.host.connector = None;
            let code = run_with(&["share", "3000"], vec![one_org(), share_ok()], &c);
            assert_eq!(code, 127);
            let err = c.err.borrow().join("\n");
            assert!(err.contains(
                "Then run: authproxy-connector run acme/myapp --to http://localhost:3000"
            ));
            assert!(err.contains("install.sh"));
            assert!(c.host.events.borrow().is_empty());
        });
    }

    #[test]
    fn share_exit_code_is_the_connectors() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let mut c = cap();
            c.host.exit_code = 5;
            assert_eq!(
                run_with(&["share", "3000"], vec![one_org(), share_ok()], &c),
                5
            );
        });
    }

    #[test]
    fn share_rm_deletes_after_the_connector_exits() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "3000", "--rm"],
                vec![
                    one_org(),
                    share_ok(),
                    (
                        "DELETE https://dash.authproxy.app/api/acme/sites/myapp",
                        200,
                        r#"{"success":true}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            // Signals watched BEFORE the child exists, then the child; `--rm` runs after it.
            assert_eq!(*c.host.events.borrow(), vec!["watch", "start"]);
            let reqs = c.requests.borrow();
            let del = reqs.iter().find(|r| r.method == "DELETE").unwrap();
            assert_eq!(
                del.url,
                "https://dash.authproxy.app/api/acme/sites/myapp?confirm=myapp"
            );
            assert!(c.out.borrow().join("\n").contains("Deleted myapp."));
        });
    }

    #[test]
    fn share_rm_turns_the_site_off_for_a_member() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "3000", "--rm"],
                vec![
                    one_org(),
                    share_ok(),
                    (
                        "DELETE https://dash.authproxy.app/api/acme/sites/myapp",
                        403,
                        r#"{"message":"Forbidden"}"#.into(),
                    ),
                    (
                        "POST https://dash.authproxy.app/api/acme/sites/myapp/enabled",
                        200,
                        r#"{"success":true}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            assert_eq!(
                body_of(&c, "/sites/myapp/enabled")
                    .get("enabled")
                    .and_then(Json::as_bool),
                Some(false)
            );
            let out = c.out.borrow().join("\n");
            assert!(out.contains("Turned off myapp"));
            assert!(out.contains("Deleting needs an owner or admin"));
        });
    }

    #[test]
    fn share_rm_failure_makes_a_clean_exit_fail() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "3000", "--rm"],
                vec![
                    one_org(),
                    share_ok(),
                    (
                        "DELETE https://dash.authproxy.app/api/acme/sites/myapp",
                        500,
                        r#"{"message":"boom"}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 1);
        });
    }

    #[test]
    fn share_with_several_orgs_needs_org_without_a_terminal() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "3000"],
                vec![orgs_route(
                    r#"{"organizations":[{"slug":"acme"},{"slug":"beta"}]}"#,
                )],
                &c,
            );
            assert_eq!(code, 2);
            assert!(c.err.borrow().join("\n").contains("--org (acme, beta)"));
            assert!(!c.requests.borrow().iter().any(|r| r.method == "POST"));
        });
    }

    #[test]
    fn share_with_several_orgs_asks_in_a_terminal() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = tty_cap(&[Some("acme"), Some("n")]);
            let code = run_with(
                &["share", "3000"],
                vec![
                    orgs_route(r#"{"organizations":[{"slug":"acme"},{"slug":"beta"}]}"#),
                    share_ok(),
                ],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            assert_eq!(c.prompts.borrow()[0], "Organization (acme, beta): ");
            assert!(c.host.opened.borrow().is_empty()); // answered "n"
        });
    }

    #[test]
    fn share_server_refusal_is_shown_and_nothing_runs() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "3000", "--allow", "@gmail.com"],
                vec![one_org(), ("POST https://dash.authproxy.app/api/acme/shares", 422, r#"{"message":"@gmail.com is a public mail provider","code":"share_allow_public_domain"}"#.into())],
                &c,
            );
            assert_eq!(code, 1);
            assert!(c.err.borrow().join("\n").contains("public mail provider"));
            assert!(c.host.started.borrow().is_empty());
        });
    }

    #[test]
    fn share_mcp_names_its_flag_when_the_type_is_refused() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let refusal = r#"{"error":"validation_error","message":"Request body failed validation.","issues":[{"path":"siteType","message":"Not available here"}]}"#;
            let code = run_with(
                &["share", "--mcp", "--", "npx", "server"],
                vec![
                    one_org(),
                    (
                        "POST https://dash.authproxy.app/api/acme/shares",
                        400,
                        refusal.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 1);
            let err = c.err.borrow().join("\n");
            assert!(err.contains("--mcp: Not available here"), "{err}");
            assert!(c.host.started.borrow().is_empty());
        });
    }

    #[test]
    fn share_against_a_dashboard_without_it_says_so() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "3000"],
                vec![
                    one_org(),
                    (
                        "POST https://dash.authproxy.app/api/acme/shares",
                        404,
                        r#"{"message":"Not Found"}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 1);
            assert!(c
                .err
                .borrow()
                .join("\n")
                .contains("doesn't offer `share` yet"));
        });
    }

    #[test]
    fn share_opens_the_url_once_connected_in_a_terminal() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = tty_cap(&[Some("")]);
            let code = run_with(
                &["share", "3000"],
                vec![
                    one_org(),
                    share_ok(),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites/myapp/tunnel",
                        200,
                        r#"{"status":"connected"}"#.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            assert_eq!(
                *c.host.opened.borrow(),
                vec!["https://myapp-x7k.on.authproxy.app".to_string()]
            );
            assert_eq!(*c.host.events.borrow(), vec!["watch", "start"]);
            // --no-open: not even asked, and it works (review B2: it used to exit 2 on "unknown flag --open").
            let c2 = tty_cap(&[]);
            assert_eq!(
                run_with(
                    &["share", "3000", "--no-open"],
                    vec![one_org(), share_ok()],
                    &c2
                ),
                0,
                "{:?}",
                c2.err.borrow()
            );
            assert!(c2.prompts.borrow().is_empty());
            assert_eq!(*c2.host.events.borrow(), vec!["exec"]);
        });
    }

    #[test]
    fn share_never_opens_a_url_that_isnt_plain_https() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = tty_cap(&[Some("y")]);
            let evil = SHARED.replace("https://myapp-x7k.on.authproxy.app", "https://x.app/&calc");
            let code = run_with(
                &["share", "3000"],
                vec![
                    one_org(),
                    ("POST https://dash.authproxy.app/api/acme/shares", 200, evil),
                ],
                &c,
            );
            assert_eq!(code, 0);
            assert!(c.prompts.borrow().is_empty());
            assert!(c.host.opened.borrow().is_empty());
        });
    }

    const MY_SITES: &str = r#"{"filters":{"mine":true},"sites":[{"slug":"myapp","name":"myapp","url":"https://myapp-x7k.on.authproxy.app","enabled":true,"allowedEmails":["me@x.com","a@b.com"],"allowedDomains":[],"tunnel":{"status":"connected"}},{"slug":"notes-mcp","name":"notes-mcp","siteType":"mcp","url":"https://notes-mcp-x7k.on.authproxy.app","enabled":true,"allowedEmails":["me@x.com"],"allowedDomains":[],"tunnel":{"status":"offline"}},{"slug":"blog","name":"Blog","url":"https://blog-x7k.on.authproxy.app","enabled":true,"allowedEmails":[],"allowedDomains":[],"tunnel":null}]}"#;

    #[test]
    fn share_list_shows_only_my_tunnel_sites() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let code = run_with(
                &["share", "list"],
                vec![
                    one_org(),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites",
                        200,
                        MY_SITES.into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0);
            assert!(c
                .requests
                .borrow()
                .iter()
                .any(|r| r.url == "https://dash.authproxy.app/api/acme/sites?mine=true"));
            let out = c.out.borrow().join("\n");
            assert!(
                out.contains("myapp  https://myapp-x7k.on.authproxy.app  connected  2 allow rules")
            );
            assert!(out.contains(
                "notes-mcp  https://notes-mcp-x7k.on.authproxy.app/mcp  offline  1 allow rule"
            ));
            assert!(!out.contains("blog"));
        });
    }

    #[test]
    fn share_stop_turns_off_and_share_rm_deletes_by_name() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let list = (
                "GET https://dash.authproxy.app/api/acme/sites",
                200,
                MY_SITES.to_string(),
            );
            assert_eq!(
                run_with(
                    &["share", "stop", "MyApp"],
                    vec![
                        one_org(),
                        list.clone(),
                        (
                            "POST https://dash.authproxy.app/api/acme/sites/myapp/enabled",
                            200,
                            "{}".into()
                        )
                    ],
                    &c
                ),
                0
            );
            assert_eq!(
                body_of(&c, "/sites/myapp/enabled")
                    .get("enabled")
                    .and_then(Json::as_bool),
                Some(false)
            );

            let c2 = cap();
            assert_eq!(
                run_with(
                    &["share", "rm", "myapp"],
                    vec![
                        one_org(),
                        list.clone(),
                        (
                            "DELETE https://dash.authproxy.app/api/acme/sites/myapp",
                            403,
                            "{}".into()
                        )
                    ],
                    &c2
                ),
                3
            );
            let c3 = cap();
            assert_eq!(
                run_with(
                    &["share", "stop", "blog"],
                    vec![one_org(), list.clone()],
                    &c3
                ),
                1
            ); // not a share
            assert!(!c3.requests.borrow().iter().any(|r| r.method == "POST"));
            let c4 = cap();
            assert_eq!(run_with(&["share", "rm"], vec![], &c4), 2);
        });
    }

    #[test]
    fn share_help_is_builtin_and_needs_no_session() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(run_with(&["share", "--help"], vec![], &c), 0);
            assert!(c.out.borrow().join("\n").contains("authproxy share <port>"));
            assert!(c.requests.borrow().is_empty());
        });
    }

    #[test]
    fn share_switches_never_swallow_the_next_word() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            // `--reset-allow alice@x.com` must not silently drop alice: she is an unexpected argument (exit 2).
            let c = cap();
            assert_eq!(
                run_with(
                    &["share", "3000", "--reset-allow", "alice@x.com"],
                    vec![],
                    &c
                ),
                2
            );
            assert!(c.err.borrow().join("\n").contains("alice@x.com"));
            // And `--rm --allow …` keeps both.
            let c2 = cap();
            let code = run_with(
                &["share", "3000", "--rm", "--allow", "bob@y.com"],
                vec![
                    one_org(),
                    share_ok(),
                    (
                        "DELETE https://dash.authproxy.app/api/acme/sites/myapp",
                        200,
                        "{}".into(),
                    ),
                ],
                &c2,
            );
            assert_eq!(code, 0, "{:?}", c2.err.borrow());
            let body = body_of(&c2, "/api/acme/shares");
            assert_eq!(body.get("allow").unwrap().as_array().unwrap().len(), 1);
        });
    }

    #[test]
    fn share_rm_turns_off_a_reused_site_instead_of_deleting_it() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            let reused = SHARED.replace(r#""created":true"#, r#""created":false"#);
            let code = run_with(
                &["share", "3000", "--rm"],
                vec![
                    one_org(),
                    (
                        "POST https://dash.authproxy.app/api/acme/shares",
                        200,
                        reused,
                    ),
                    (
                        "POST https://dash.authproxy.app/api/acme/sites/myapp/enabled",
                        200,
                        "{}".into(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0, "{:?}", c.err.borrow());
            assert!(!c.requests.borrow().iter().any(|r| r.method == "DELETE"));
            assert_eq!(
                body_of(&c, "/sites/myapp/enabled")
                    .get("enabled")
                    .and_then(Json::as_bool),
                Some(false)
            );
            assert!(c
                .out
                .borrow()
                .join("\n")
                .contains("existed before this run"));
        });
    }

    #[test]
    fn share_list_stop_rm_refuse_a_list_that_doesnt_say_mine() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            // An older dashboard: `mine` ignored, every site of the org returned, no `filters`.
            let unfiltered = MY_SITES.replace(r#""filters":{"mine":true},"#, "");
            for argv in [
                vec!["share", "list"],
                vec!["share", "stop", "myapp"],
                vec!["share", "rm", "myapp"],
            ] {
                let c = cap();
                let code = run_with(
                    &argv,
                    vec![
                        one_org(),
                        (
                            "GET https://dash.authproxy.app/api/acme/sites",
                            200,
                            unfiltered.clone(),
                        ),
                    ],
                    &c,
                );
                assert_eq!(code, 1, "{argv:?}");
                assert!(
                    !c.requests.borrow().iter().any(|r| r.method != "GET"),
                    "{argv:?}"
                );
            }
        });
    }

    #[test]
    fn share_stop_prefers_the_slug_and_refuses_an_ambiguous_name() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let two = r#"{"filters":{"mine":true},"sites":[{"slug":"demo","name":"Demo","url":"https://a","tunnel":{"status":"connected"}},{"slug":"demo-k3x9","name":"demo","url":"https://b","tunnel":{"status":"connected"}},{"slug":"other","name":"Demo-k3x9","url":"https://c","tunnel":{"status":"connected"}}]}"#;
            let list = (
                "GET https://dash.authproxy.app/api/acme/sites",
                200,
                two.to_string(),
            );
            // "demo" is a slug: it wins over the two sites named demo / Demo.
            let c = cap();
            assert_eq!(
                run_with(
                    &["share", "stop", "demo"],
                    vec![
                        one_org(),
                        list.clone(),
                        (
                            "POST https://dash.authproxy.app/api/acme/sites/demo/enabled",
                            200,
                            "{}".into()
                        )
                    ],
                    &c
                ),
                0
            );
            // "DEMO" is no slug and names two shares: refused, nothing sent.
            let c2 = cap();
            assert_eq!(
                run_with(
                    &["share", "stop", "DEMO"],
                    vec![one_org(), list.clone()],
                    &c2
                ),
                2
            );
            assert!(c2.err.borrow().join("\n").contains("demo, demo-k3x9"));
            assert!(!c2.requests.borrow().iter().any(|r| r.method == "POST"));
        });
    }

    #[test]
    fn share_rm_refuses_to_start_when_signals_cant_be_watched() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let mut c = cap();
            c.host.watch_fails = true;
            let code = run_with(&["share", "3000", "--rm"], vec![one_org(), share_ok()], &c);
            assert_eq!(code, 1);
            assert_eq!(*c.host.events.borrow(), vec!["watch"]); // never started: nothing left detached
            assert!(c.err.borrow().join("\n").contains("Run without --rm"));
        });
    }

    #[test]
    fn share_rm_says_what_ctrl_c_does() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            signed_in();
            let c = cap();
            run_with(
                &["share", "3000", "--rm"],
                vec![
                    one_org(),
                    share_ok(),
                    (
                        "DELETE https://dash.authproxy.app/api/acme/sites/myapp",
                        200,
                        "{}".into(),
                    ),
                ],
                &c,
            );
            let out = c.out.borrow().join("\n");
            assert!(out.contains("then --rm removes the share"));
            assert!(!out.contains("the URL stays yours"));
        });
    }

    #[test]
    fn auth_print_access_token_prints_the_bare_token() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            assert_eq!(run_with(&["auth", "print-access-token"], vec![], &c), 0);
            assert_eq!(c.out.borrow().join("\n"), "ap_at_live");
            assert!(
                c.requests.borrow().is_empty(),
                "a fresh token needs no request"
            );
        });
    }

    #[test]
    fn auth_print_access_token_json_names_the_origin_env_and_profile() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut work = future_creds();
            work.access_token = "ap_at_work".into();
            store::save_credentials(&config::EnvName::Prod, "work", &work).unwrap();
            store::save_credentials(
                &config::EnvName::Prod,
                store::DEFAULT_PROFILE,
                &future_creds(),
            )
            .unwrap();
            let c = cap();
            let code = run_with(
                &[
                    "auth",
                    "print-access-token",
                    "--format",
                    "json",
                    "--profile",
                    "work",
                ],
                vec![],
                &c,
            );
            assert_eq!(code, 0);
            let out = json::parse(&c.out.borrow().join("")).unwrap();
            assert_eq!(out.get_str("accessToken"), Some("ap_at_work"));
            assert_eq!(out.get_str("apiBase"), Some("https://dash.authproxy.app"));
            assert_eq!(out.get_str("environment"), Some("prod"));
            assert_eq!(out.get_str("profile"), Some("work"));
            assert_eq!(
                out.get("expiresAt").and_then(Json::as_i64),
                Some(work.expires_at)
            );
        });
    }

    #[test]
    fn auth_print_access_token_without_a_sign_in_exits_4_and_never_asks() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            c.answers.borrow_mut().push(Some("y".into()));
            assert_eq!(
                run_with(
                    &["auth", "print-access-token", "--profile", "ci"],
                    vec![],
                    &c
                ),
                4
            );
            assert!(c.out.borrow().is_empty(), "nothing on stdout");
            assert!(c.prompts.borrow().is_empty(), "no question");
            assert!(c.err.borrow().join("\n").to_lowercase().contains("login"));
        });
    }

    #[test]
    fn auth_usage_errors_exit_2() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let c = cap();
            assert_eq!(run_with(&["auth"], vec![], &c), 2);
            assert_eq!(run_with(&["auth", "token"], vec![], &c), 2);
            assert_eq!(
                run_with(&["auth", "print-access-token", "extra"], vec![], &c),
                2
            );
            assert_eq!(
                run_with(
                    &["auth", "print-access-token", "--format", "yaml"],
                    vec![],
                    &c
                ),
                2
            );
            assert_eq!(
                run_with(&["status", "--profile", "Bad Name"], vec![], &c),
                2
            );
            assert!(c.out.borrow().is_empty());
        });
    }

    #[test]
    fn profile_is_a_global_flag_not_an_api_parameter() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut work = future_creds();
            work.access_token = "ap_at_work".into();
            store::save_credentials(&config::EnvName::Prod, "work", &work).unwrap();
            let c = cap();
            let code = run_with(
                &["sites", "list", "--org", "acme", "--profile", "work"],
                vec![
                    (
                        "GET https://dash.authproxy.app/api/_manifest",
                        200,
                        sample_manifest_str().to_string(),
                    ),
                    (
                        "GET https://dash.authproxy.app/api/acme/sites",
                        200,
                        r#"{"sites":[]}"#.to_string(),
                    ),
                ],
                &c,
            );
            assert_eq!(code, 0);
            let reqs = c.requests.borrow();
            let sites = reqs
                .iter()
                .find(|r| r.url.contains("/api/acme/sites"))
                .unwrap();
            assert!(!sites.url.contains("profile"), "{}", sites.url);
            let auth = sites
                .headers
                .iter()
                .find(|(k, _)| k == "Authorization")
                .map(|(_, v)| v.clone());
            assert_eq!(auth.as_deref(), Some("Bearer ap_at_work"));
        });
    }

    #[test]
    fn a_bare_profile_flag_is_a_usage_error_not_a_profile_named_true() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            for argv in [
                vec!["status", "--json", "--profile"],
                vec!["status", "--json", "--no-profile"],
                vec!["login", "--profile"],
                vec!["auth", "print-access-token", "--profile"],
            ] {
                let c = cap();
                assert_eq!(run_with(&argv, vec![], &c), 2, "{argv:?}");
                assert!(c.requests.borrow().is_empty(), "{argv:?}");
                assert!(
                    c.err.borrow().join("\n").contains("--profile needs a name"),
                    "{argv:?}"
                );
            }
            assert!(!store::credentials_path().exists(), "nothing saved");
        });
    }

    #[test]
    fn share_with_a_named_profile_is_refused_before_anything_runs() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut work = future_creds();
            work.access_token = "ap_at_work".into();
            store::save_credentials(&config::EnvName::Prod, "work", &work).unwrap();
            let c = cap();
            assert_eq!(
                run_with(&["share", "3000", "--profile", "work"], vec![], &c),
                2
            );
            assert!(c.requests.borrow().is_empty());
            assert!(
                c.host.started.borrow().is_empty(),
                "the connector didn't start"
            );
            assert!(c.err.borrow().join("\n").contains("default sign-in"));
        });
    }

    #[test]
    fn a_temporary_refresh_failure_exits_5_and_keeps_the_sign_in() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut expired = future_creds();
            expired.expires_at = 0;
            store::save_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE, &expired)
                .unwrap();
            for (status, body) in [
                (503u16, "<html>Bad gateway</html>"),
                (500, r#"{"error":"server_error"}"#),
                (502, ""),
            ] {
                let c = cap();
                let code = run_with(
                    &["auth", "print-access-token"],
                    vec![(
                        "POST https://authproxy.app/_as/token",
                        status,
                        body.to_string(),
                    )],
                    &c,
                );
                assert_eq!(code, 5, "HTTP {status}");
                assert!(c.out.borrow().is_empty());
                assert!(c.err.borrow().join("\n").contains("Retry"), "HTTP {status}");
            }
            assert!(
                store::load_credentials(&config::EnvName::Prod, store::DEFAULT_PROFILE).is_some()
            );

            // A real OAuth refusal is still "sign in again" (exit 4).
            let c = cap();
            let code = run_with(
                &["auth", "print-access-token"],
                vec![(
                    "POST https://authproxy.app/_as/token",
                    400,
                    r#"{"error":"invalid_grant"}"#.to_string(),
                )],
                &c,
            );
            assert_eq!(code, 4);
        });
    }
}
