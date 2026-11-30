//! CLI entry logic.
//!
//! `login` / `logout` are the only built-in commands (plus the `tunnel` shortcut, handled in
//! `main` before this runs: see `tunnel.rs`). Everything else is
//! generated at runtime from the deployed `/api/_manifest`, so the command set
//! never drifts from the API. Global flags: `--staging`, `--json`, `--verbose`,
//! `--help`, `--version`.

use crate::args::{self, Flags};
use crate::config::{self, EnvConfig};
use crate::error::AppError;
use crate::httpcore::{Http, TransportFn};
use crate::json::{self, num_from_i64, Json};
use crate::manifest::{self, Command};
use crate::oauth::{self, PollHooks};
use crate::output::{self, sanitize};
use crate::session;
use crate::store::{self, Credentials};

const DEFAULT_SCOPE: &str = "dashboard:read dashboard:write offline_access";
const MANIFEST_TTL_MS: i128 = 5 * 60_000;

/// Injectable side effects so the whole flow is unit-testable without network,
/// real time, or real stdout/stderr.
pub struct Deps<'a> {
    pub transport: &'a TransportFn<'a>,
    pub out: &'a dyn Fn(&str),
    pub err: &'a dyn Fn(&str),
    pub sleep: &'a dyn Fn(u64),
    pub now_ms: &'a dyn Fn() -> i128,
}

/// Parse the CLI args and run. Returns a process exit code (0 = success).
pub fn run(argv: &[String], deps: &Deps) -> i32 {
    let parsed = args::parse_args(argv);
    let flags = &parsed.flags;

    let env = match config::resolve_env(args::has_flag(flags, "staging")) {
        Ok(e) => e,
        Err(e) => {
            (deps.err)(&format!("fatal: {e}"));
            return 1;
        }
    };
    let json = args::has_flag(flags, "json");
    let verbose = args::has_flag(flags, "verbose");
    let http = Http {
        transport: deps.transport,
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

    let cmd = parsed.positionals.first().map(|s| s.as_str());

    // No command (or `--help` with no command) → top-level help.
    if cmd.is_none() {
        (deps.out)(&top_level_help(&env, &http).unwrap_or_else(|_| top_level_help_static()));
        return 0;
    }
    let cmd = cmd.unwrap();

    let result = match cmd {
        "login" => cmd_login(&env, flags, &http, deps),
        "logout" => cmd_logout(&env, &http, deps),
        "help" => {
            (deps.out)(&top_level_help(&env, &http).unwrap_or_else(|_| top_level_help_static()));
            Ok(0)
        }
        _ => cmd_dynamic(&env, &parsed.positionals, flags, json, &http, deps),
    };

    match result {
        Ok(code) => code,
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
    }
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
    let existing = store::load_credentials(&env.name);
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
    store::save_credentials(&env.name, &creds).map_err(AppError::from)?;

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
    let creds = store::clear_credentials(&env.name).map_err(AppError::from)?;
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

// --------------------------------------------------------------------------
// dynamic (manifest-driven) commands
// --------------------------------------------------------------------------

const GLOBAL_FLAGS: &[&str] = &[
    "staging",
    "prod",
    "json",
    "verbose",
    "help",
    "version",
    "scope",
    "read-only",
    "write",
];

fn strip_global_flags(flags: &Flags) -> Vec<(String, Vec<String>)> {
    flags
        .iter()
        .filter(|(k, _)| !GLOBAL_FLAGS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn match_command<'a>(commands: &'a [Command], positionals: &[String]) -> Option<&'a Command> {
    let two = positionals
        .iter()
        .take(2)
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    let one = positionals.first().cloned().unwrap_or_default();
    commands
        .iter()
        .find(|c| c.name == two)
        .or_else(|| commands.iter().find(|c| c.name == one))
}

fn cmd_dynamic(
    env: &EnvConfig,
    positionals: &[String],
    flags: &Flags,
    json: bool,
    http: &Http,
    deps: &Deps,
) -> Result<i32, AppError> {
    let creds = session::get_valid_credentials(http, env, (deps.now_ms)())?;
    let commands = load_manifest_commands(env, &creds.access_token, http)?;

    let command = match match_command(&commands, positionals) {
        Some(c) => c,
        None => {
            (deps.err)(&format!("Unknown command: {}", positionals.join(" ")));
            (deps.err)("");
            (deps.err)(&render_command_list(&commands));
            return Ok(2);
        }
    };

    if args::has_flag(flags, "help") {
        (deps.out)(&render_command_help(command));
        return Ok(0);
    }

    let req = manifest::build_request(command, &env.api_base, &strip_global_flags(flags))?;
    let (status, body) = http
        .authed_request(
            &req.url,
            &req.method,
            req.body.as_ref(),
            &creds.access_token,
        )
        .map_err(|e| AppError::Generic(e.to_string()))?;

    if (200..300).contains(&status) {
        (deps.out)(&output::render(&body, json));
        return Ok(0);
    }
    Ok(handle_api_error(status, &body, command, deps))
}

/// Map an HTTP error to a clear message + exit code (scope/expiry are actionable).
fn handle_api_error(status: u16, body: &Json, command: &Command, deps: &Deps) -> i32 {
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
    if status == 403 {
        let is_scope = body
            .get_str("error")
            .map(|e| e.contains("scope"))
            .unwrap_or(false);
        if is_scope || command.scope.as_deref() == Some("dashboard:write") {
            let scope = command.scope.as_deref().unwrap_or("dashboard:write");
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
    1
}

// --------------------------------------------------------------------------
// manifest fetch + short-lived cache (keyed by x-registry-hash)
// --------------------------------------------------------------------------

fn manifest_cache_path(env: &EnvConfig) -> std::path::PathBuf {
    store::config_dir().join(format!("manifest-{}.json", env.name.as_str()))
}

fn load_manifest_commands(
    env: &EnvConfig,
    bearer: &str,
    http: &Http,
) -> Result<Vec<Command>, AppError> {
    let cache_path = manifest_cache_path(env);
    if cache_path.exists() {
        if let Ok(raw) = std::fs::read_to_string(&cache_path) {
            if let Ok(cached) = json::parse(&raw) {
                let fetched_at =
                    cached.get("fetchedAt").and_then(Json::as_i64).unwrap_or(0) as i128;
                if let Some(doc) = cached.get("doc") {
                    if ((crate::clock_now_ms()) - fetched_at) < MANIFEST_TTL_MS {
                        if let Ok(cmds) = manifest::build_commands(doc) {
                            return Ok(cmds);
                        }
                    }
                }
            }
        }
    }

    let (status, body) = http
        .authed_request(&config::manifest_url(env), "GET", None, bearer)
        .map_err(|e| AppError::Generic(e.to_string()))?;
    if status == 401 {
        return Err(AppError::Relogin(
            "Your session is no longer valid. Run `authproxy login`.".into(),
        ));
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
    let _ = store::write_private_file(&cache_path, &Json::Obj(cache).to_compact());

    manifest::build_commands(&body)
}

// --------------------------------------------------------------------------
// help
// --------------------------------------------------------------------------

fn version_string() -> String {
    format!("authproxy {}", config::cli_version())
}

fn render_command_list(commands: &[Command]) -> String {
    let mut lines = vec!["Commands:".to_string()];
    let width = commands.iter().map(|c| c.name.len()).max().unwrap_or(0);
    for c in commands {
        lines.push(format!(
            "  {}  {}",
            pad_end(&c.name, width),
            sanitize(&c.summary)
        ));
    }
    lines.join("\n")
}

fn render_command_help(command: &Command) -> String {
    let mut lines = vec![
        format!(
            "authproxy {} — {}",
            command.name,
            sanitize(&command.summary)
        ),
        String::new(),
        format!("  {} {}", command.method, command.path_template),
    ];
    if let Some(scope) = &command.scope {
        lines.push(format!("  scope: {scope}"));
    }
    if !command.flags.is_empty() {
        lines.push(String::new());
        lines.push("Flags:".to_string());
        let width = command
            .flags
            .iter()
            .map(|f| f.name.len())
            .max()
            .unwrap_or(0);
        for f in &command.flags {
            let req = if f.required { " (required)" } else { "" };
            let ty = if f.flag_type == manifest::FlagType::Array {
                format!("{}[]", f.items_type.map(|t| t.label()).unwrap_or("string"))
            } else {
                f.flag_type.label().to_string()
            };
            let en = f
                .enum_values
                .as_ref()
                .map(|e| format!(" [{}]", sanitize(&e.join("|"))))
                .unwrap_or_default();
            let desc = f
                .description
                .as_ref()
                .map(|d| format!(" — {}", sanitize(d)))
                .unwrap_or_default();
            lines.push(format!(
                "  --{}  {}{}{}{}",
                pad_end(&f.name, width),
                ty,
                en,
                req,
                desc
            ));
        }
    }
    lines.join("\n")
}

fn top_level_help_static() -> String {
    [
        version_string(),
        String::new(),
        "Usage: authproxy [--staging] [--json] [--verbose] <command> [flags]".to_string(),
        String::new(),
        "Built-in commands:".to_string(),
        "  login            Sign in via the device grant (opens a browser code flow).".to_string(),
        "  logout           Revoke and clear the cached session.".to_string(),
        "  help             Show this help (lists API commands when logged in).".to_string(),
        "  tunnel ...       Run the AuthProxy connector (authproxy-connector) with these arguments."
            .to_string(),
        String::new(),
        "All other commands are generated from the deployed API manifest.".to_string(),
        "Run `authproxy help` while logged in to list them, or `authproxy <command> --help`."
            .to_string(),
        String::new(),
        "Global flags:".to_string(),
        "  --staging        Target the staging environment (default: production).".to_string(),
        "  --json           Print raw JSON output.".to_string(),
        "  --verbose        Log requests to stderr (secrets are redacted).".to_string(),
        "  --version        Print the CLI version.".to_string(),
    ]
    .join("\n")
}

fn top_level_help(env: &EnvConfig, http: &Http) -> Result<String, AppError> {
    let base = top_level_help_static();
    let creds = match store::load_credentials(&env.name) {
        Some(c) => c,
        None => return Ok(base),
    };
    let commands = load_manifest_commands(env, &creds.access_token, http)?;
    let list = render_command_list(&commands);
    let body = list.split('\n').skip(1).collect::<Vec<_>>().join("\n");
    Ok(format!(
        "{base}\n\nAPI commands ({}):\n{body}",
        env.name.as_str()
    ))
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
    use crate::fixtures::sample_manifest_str;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use crate::testutil::{env_lock, with_temp_config_dir};
    use std::cell::RefCell;

    struct Captured {
        out: RefCell<Vec<String>>,
        err: RefCell<Vec<String>>,
        requests: RefCell<Vec<HttpRequest>>,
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
        let transport = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
            cap.requests.borrow_mut().push(req.clone());
            let base = req.url.split('?').next().unwrap_or(&req.url);
            let key = format!("{} {}", req.method, base);
            for (k, status, body) in &routes {
                if *k == key {
                    return Ok(HttpResponse {
                        status: *status,
                        body: body.clone(),
                    });
                }
            }
            Err(std::io::Error::other(format!("unexpected request: {key}")))
        };
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let deps = Deps {
            transport: &transport,
            out: &out,
            err: &err,
            sleep: &sleep,
            now_ms: &now,
        };
        run(&argv, &deps)
    }

    fn cap() -> Captured {
        Captured {
            out: RefCell::new(vec![]),
            err: RefCell::new(vec![]),
            requests: RefCell::new(vec![]),
        }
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

            let creds = store::load_credentials(&config::EnvName::Prod).unwrap();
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
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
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
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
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

    #[test]
    fn write_scope_403_prompts_relogin() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut creds = future_creds();
            creds.scope = "dashboard:read offline_access".into();
            store::save_credentials(&config::EnvName::Prod, &creds).unwrap();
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
    fn api_401_reports_relogin() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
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
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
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
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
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
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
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
            store::save_credentials(&config::EnvName::Prod, &future_creds()).unwrap();
            let c = cap();
            let code = run_with(
                &["logout"],
                vec![("POST https://authproxy.app/_as/revoke", 200, "{}".into())],
                &c,
            );
            assert_eq!(code, 0);
            assert!(store::load_credentials(&config::EnvName::Prod).is_none());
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
}
