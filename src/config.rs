//! Environment + path configuration.
//!
//! Two deployment targets. For each we need three origins:
//!   - `as_base`  — the OAuth 2.1 Authorization Server issuer. DCR, device auth,
//!                  token and revocation all live under `${as_base}/_as/*`.
//!   - `api_base` — the dashboard origin serving `/api/[org]/…` and `/api/_manifest`.
//!   - `resource` — the RFC 8707 audience the token is bound to (= `api_base`).
//!
//! The AS endpoint PATHS are stable routes; only the origins change
//! per environment. Command definitions, by contrast, are NOT hardcoded — they
//! are generated from `/api/_manifest` at runtime (so commands never drift from the API).

use crate::error::AppError;
use crate::urlenc;
use std::env;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvName {
    Prod,
    Staging,
}

impl EnvName {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnvName::Prod => "prod",
            EnvName::Staging => "staging",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EnvConfig {
    pub name: EnvName,
    /// OAuth AS issuer origin, e.g. `https://authproxy.app`.
    pub as_base: String,
    /// Dashboard API origin, e.g. `https://dash.authproxy.app`.
    pub api_base: String,
    /// RFC 8707 audience the token is bound to (= the dashboard origin).
    pub resource: String,
    /// The named sign-in to use (`--profile`, `AUTHPROXY_PROFILE`; `default` otherwise).
    pub profile: String,
}

fn prod() -> EnvConfig {
    EnvConfig {
        name: EnvName::Prod,
        as_base: "https://authproxy.app".into(),
        api_base: "https://dash.authproxy.app".into(),
        resource: "https://dash.authproxy.app".into(),
        profile: crate::store::DEFAULT_PROFILE.into(),
    }
}

fn staging() -> EnvConfig {
    EnvConfig {
        name: EnvName::Staging,
        as_base: "https://staging.authproxy.app".into(),
        api_base: "https://dash.staging.authproxy.app".into(),
        resource: "https://dash.staging.authproxy.app".into(),
        profile: crate::store::DEFAULT_PROFILE.into(),
    }
}

/// Resolve the active environment config. `--staging` (or `AUTHPROXY_ENV=staging`)
/// selects staging; prod is the default. `--profile <name>` (or `AUTHPROXY_PROFILE`) selects
/// a named sign-in within it; `default` otherwise.
///
/// Origins can be overridden by `AUTHPROXY_AS_BASE` / `AUTHPROXY_API_BASE` /
/// `AUTHPROXY_RESOURCE` (test/dev only). This is the ONLY way to point the CLI at
/// a non-AuthProxy host — a property the security model relies on.
pub fn resolve_env(staging_flag: bool, profile_flag: Option<&str>) -> Result<EnvConfig, AppError> {
    let env_var = env::var("AUTHPROXY_ENV")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let use_staging = staging_flag || env_var == "staging";
    let mut base = if use_staging { staging() } else { prod() };
    let profile = match profile_flag {
        Some(p) => p.to_string(),
        None => env::var("AUTHPROXY_PROFILE")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| crate::store::DEFAULT_PROFILE.to_string()),
    };
    if profile_flag.is_some() && (profile == "true" || profile == "false") {
        return Err(AppError::Usage(
            "--profile needs a name, e.g. --profile work".into(),
        ));
    }
    if !crate::store::valid_profile(&profile) {
        return Err(AppError::Usage(format!(
            "invalid profile name {profile:?}: use 1-32 lowercase letters, digits, '_' or '-' (not true or false)"
        )));
    }
    base.profile = profile;

    let as_base = env::var("AUTHPROXY_AS_BASE").ok();
    let api_base = env::var("AUTHPROXY_API_BASE").ok();
    let resource = env::var("AUTHPROXY_RESOURCE").ok();
    if as_base.is_some() || api_base.is_some() || resource.is_some() {
        return Ok(EnvConfig {
            name: base.name.clone(),
            as_base: normalize_origin(&as_base.unwrap_or_else(|| base.as_base.clone()))?,
            api_base: normalize_origin(&api_base.unwrap_or_else(|| base.api_base.clone()))?,
            resource: normalize_origin(&resource.unwrap_or_else(|| base.resource.clone()))?,
            profile: base.profile.clone(),
        });
    }
    Ok(base)
}

pub struct AsEndpoints {
    pub registration: String,
    pub device_authorization: String,
    pub token: String,
    pub revocation: String,
    #[allow(dead_code)]
    pub verification_base: String,
}

/// AS endpoint URLs for an environment (stable paths).
pub fn as_endpoints(env: &EnvConfig) -> AsEndpoints {
    AsEndpoints {
        registration: format!("{}/_as/register", env.as_base),
        device_authorization: format!("{}/_as/device_authorization", env.as_base),
        token: format!("{}/_as/token", env.as_base),
        revocation: format!("{}/_as/revoke", env.as_base),
        verification_base: format!("{}/_as/device", env.as_base),
    }
}

/// The manifest URL for an environment.
pub fn manifest_url(env: &EnvConfig) -> String {
    format!("{}/api/_manifest", env.api_base)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

/// Reject anything that is not an absolute http(s) origin and return the
/// normalized `scheme://host[:port]` form. Plain `http:` is allowed ONLY for
/// loopback hosts — a non-loopback http override would send the bearer in
/// cleartext (security review M1).
fn normalize_origin(raw: &str) -> Result<String, AppError> {
    let lower = raw.to_ascii_lowercase();
    let origin = urlenc::origin_of(raw)
        .ok_or_else(|| AppError::Generic(format!("Invalid origin: {raw}")))?;
    if lower.starts_with("https://") {
        return Ok(origin);
    }
    if lower.starts_with("http://") {
        // Pull the host out of the normalized origin to test loopback.
        if let Some((host, _port)) = urlenc::host_port_of(raw) {
            if is_loopback_host(&host) {
                return Ok(origin);
            }
        }
    }
    Err(AppError::Generic(format!(
        "Origin must be https (or http on loopback only): {raw}"
    )))
}

/// True when any origin-override env var is set (test/dev escape hatch).
pub fn has_origin_override() -> bool {
    env::var("AUTHPROXY_AS_BASE").is_ok()
        || env::var("AUTHPROXY_API_BASE").is_ok()
        || env::var("AUTHPROXY_RESOURCE").is_ok()
}

pub fn cli_version() -> String {
    env::var("AUTHPROXY_CLI_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string())
}

/// Env vars that AI coding agents set for the commands they run. Any of them set (to anything but empty, `0` or
/// `false`) adds `agent` to the User-Agent comment. `CURSOR_TRACE_ID` is left out on purpose: Cursor sets it in its
/// integrated terminal for humans too.
pub const AGENT_ENV_VARS: &[&str] = &[
    "AI_AGENT",        // the generic one, set by several agents
    "CLAUDECODE",      // Claude Code
    "CLAUDE_CODE",     // Claude Code (older name)
    "CURSOR_AGENT",    // Cursor's agent / cursor-agent CLI
    "CODEX_SANDBOX",   // OpenAI Codex CLI
    "GEMINI_CLI",      // Gemini CLI
    "AUGMENT_AGENT",   // Augment
    "OPENCODE_CLIENT", // opencode
];

/// The product token alone (`authproxy-cli/<version>`). Sent as is to third parties (GitHub, by `authproxy
/// update`), which get no comment.
pub fn product_token() -> String {
    format!("authproxy-cli/{}", cli_version())
}

/// The User-Agent sent to the AuthProxy origin on every request (a bare/default UA can trip the WAF):
/// `authproxy-cli/<version> (<os>-<arch>[; ci][; agent])`, or the product token alone under `DO_NOT_TRACK`
/// (ADR-072 §5, the README's "What the CLI sends").
pub fn user_agent() -> String {
    user_agent_with(&product_token(), &|k: &str| env::var(k).ok())
}

/// [`user_agent`] with the environment injected (tests).
pub fn user_agent_with(product: &str, env: &dyn Fn(&str) -> Option<String>) -> String {
    let set = |k: &str| crate::term::is_ci(env(k).as_deref());
    if set("DO_NOT_TRACK") {
        return product.to_string();
    }
    let mut comment = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    if set("CI") {
        comment.push_str("; ci");
    }
    if AGENT_ENV_VARS.iter().any(|k| set(k)) {
        comment.push_str("; agent");
    }
    format!("{product} ({comment})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_https_and_loopback_http() {
        assert_eq!(
            normalize_origin("https://dash.authproxy.app/x").unwrap(),
            "https://dash.authproxy.app"
        );
        assert_eq!(
            normalize_origin("http://localhost:8787").unwrap(),
            "http://localhost:8787"
        );
        assert!(normalize_origin("http://evil.example").is_err());
        assert!(normalize_origin("ftp://x").is_err());
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    fn platform() -> String {
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    }

    #[test]
    fn user_agent_carries_the_platform_by_default() {
        let ua = user_agent_with("authproxy-cli/0.7.0", &env_of(&[]));
        assert_eq!(ua, format!("authproxy-cli/0.7.0 ({})", platform()));
    }

    #[test]
    fn user_agent_adds_ci_and_agent_in_that_order() {
        let ua = user_agent_with(
            "authproxy-cli/0.7.0",
            &env_of(&[("CI", "true"), ("CLAUDECODE", "1")]),
        );
        assert_eq!(
            ua,
            format!("authproxy-cli/0.7.0 ({}; ci; agent)", platform())
        );
        let ua = user_agent_with("authproxy-cli/0.7.0", &env_of(&[("CI", "1")]));
        assert_eq!(ua, format!("authproxy-cli/0.7.0 ({}; ci)", platform()));
        let ua = user_agent_with("authproxy-cli/0.7.0", &env_of(&[("GEMINI_CLI", "1")]));
        assert_eq!(ua, format!("authproxy-cli/0.7.0 ({}; agent)", platform()));
    }

    #[test]
    fn every_agent_variable_marks_the_agent() {
        for k in AGENT_ENV_VARS {
            let env = move |n: &str| (n == *k).then(|| "1".to_string());
            assert!(user_agent_with("p/1", &env).ends_with("; agent)"), "{k}");
        }
    }

    #[test]
    fn empty_zero_and_false_do_not_count() {
        for v in ["", "0", "false", "FALSE"] {
            let env = move |n: &str| (n == "CI" || n == "AI_AGENT").then(|| v.to_string());
            assert_eq!(
                user_agent_with("p/1", &env),
                format!("p/1 ({})", platform()),
                "{v:?}"
            );
        }
    }

    #[test]
    fn cursor_trace_id_alone_is_not_an_agent() {
        let ua = user_agent_with("p/1", &env_of(&[("CURSOR_TRACE_ID", "abc")]));
        assert!(!ua.contains("agent"));
    }

    #[test]
    fn do_not_track_drops_the_comment_but_keeps_name_and_version() {
        let all = &[("DO_NOT_TRACK", "1"), ("CI", "true"), ("CLAUDECODE", "1")];
        assert_eq!(
            user_agent_with("authproxy-cli/0.7.0", &env_of(all)),
            "authproxy-cli/0.7.0"
        );
        assert_eq!(
            user_agent_with("p/1", &env_of(&[("DO_NOT_TRACK", "yes")])),
            "p/1"
        );
        for v in ["", "0", "false"] {
            let env = move |n: &str| (n == "DO_NOT_TRACK").then(|| v.to_string());
            assert_eq!(
                user_agent_with("p/1", &env),
                format!("p/1 ({})", platform()),
                "{v:?}"
            );
        }
    }

    #[test]
    fn product_token_is_name_and_version() {
        assert!(product_token().starts_with("authproxy-cli/"));
        assert!(!product_token().contains(' '));
    }
}
