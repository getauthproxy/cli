//! The CLI's error taxonomy. Each variant maps to a distinct, stable exit code
//! (see `cli::run`) so scripts can react: `2` usage, `3` oauth/permission,
//! `4` sign in (again), `5` temporary (retry), `1` anything else.

use std::fmt;

/// Why a command can't run without signing in first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginReason {
    /// No saved session for this environment.
    NotSignedIn,
    /// The saved session can't be refreshed any more.
    Expired,
}

impl LoginReason {
    /// The first sentence: what happened.
    pub fn headline(&self) -> &'static str {
        match self {
            LoginReason::NotSignedIn => "You're not signed in.",
            LoginReason::Expired => "Your session expired.",
        }
    }

    /// The full message: what happened and what to do.
    pub fn message(&self) -> &'static str {
        match self {
            LoginReason::NotSignedIn => {
                "You're not signed in. Run `authproxy login` to get started."
            }
            LoginReason::Expired => "Your session expired. Run `authproxy login` to sign in again.",
        }
    }
}

#[derive(Debug)]
pub enum AppError {
    /// Signing in would fix it: no session, or an expired one. In a terminal the CLI offers
    /// to sign in; otherwise it exits 4.
    NeedsLogin(LoginReason),
    /// No usable session for another reason (e.g. the origins changed) — exit 4, no prompt.
    Relogin(String),
    /// Bad invocation: unknown/ missing flag, bad value (exit 2).
    Usage(String),
    /// OAuth flow failure, optionally carrying the RFC error code (exit 3).
    OAuth {
        message: String,
        code: Option<String>,
    },
    /// A temporary failure worth retrying: AuthProxy unreachable or answering 5xx / non-JSON during a
    /// refresh (exit 5). Not a reason to sign in again.
    Transient(String),
    /// Anything else (exit 1).
    Generic(String),
}

impl AppError {
    pub fn oauth(message: impl Into<String>, code: Option<String>) -> Self {
        AppError::OAuth {
            message: message.into(),
            code,
        }
    }
    pub fn oauth_code(&self) -> Option<&str> {
        match self {
            AppError::OAuth { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::NeedsLogin(r) => write!(f, "{}", r.message()),
            AppError::Relogin(m) => write!(f, "{m}"),
            AppError::Usage(m) => write!(f, "{m}"),
            AppError::OAuth { message, .. } => write!(f, "{message}"),
            AppError::Generic(m) => write!(f, "{m}"),
            AppError::Transient(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Generic(e.to_string())
    }
}
