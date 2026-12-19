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

/// The User-Agent sent on every request (a bare/default UA can trip the WAF).
pub fn user_agent() -> String {
    format!("authproxy-cli/{}", cli_version())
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
}
