//! Secure, on-disk credential cache. Model: `aws sso login` —
//! short-lived access token + rotating refresh token under the user config dir,
//! re-login when the refresh lapses.
//!
//! Security invariants:
//!   - config dir created `0700`, credential file written `0600` (owner only;
//!     on Windows the per-user `%APPDATA%` ACL applies instead).
//!   - the file is written atomically (temp + rename) with the restrictive mode
//!     applied BEFORE any secret is written — no permissive window.
//!   - tokens live ONLY in this file; never another path, never a URL, never
//!     printed (see `httpcore::redact`).
//!   - one file holds per-environment slots so prod and staging never clobber.
//!   - every read-modify-write of the file, and every refresh, runs under an exclusive
//!     advisory lock on `credentials.lock` (`lock_credentials`): the AS rotates refresh
//!     tokens and revokes the whole chain when one is reused, so two processes must never
//!     both spend the same refresh token (`authproxy auth print-access-token` makes the CLI a
//!     credential source for other tools, e.g. the Terraform provider).
//!
//! File format (`credentials.json`). Version 1: `{ "version": 1, "envs": { "<env>": <creds> } }`.
//! Version 2 adds named profiles in a separate top-level map, so a CLI that only knows
//! version 1 still reads (and keeps) the default profile and leaves the rest alone:
//! `{ "version": 2, "envs": { "<env>": <creds> }, "profiles": { "<env>": { "<name>": <creds> } } }`.
//! The profile `default` is always the `envs.<env>` slot.

use crate::config::EnvName;
use crate::json::{self, num_from_i64, Json};
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The profile used when none is named: the version-1 `envs.<env>` slot.
pub const DEFAULT_PROFILE: &str = "default";

/// How long a command waits for another process holding the sign-in lock. Above the worst case of
/// one refresh (15 s connect + 20 s I/O, `tls.rs`), so a waiter never times out behind a refresh
/// that is still going.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(60);

/// A profile name: 1–32 of `a-z 0-9 _ -`, starting with a letter or digit. `true` and `false` are
/// reserved: the argument parser turns a bare `--profile` / `--no-profile` into them.
pub fn valid_profile(name: &str) -> bool {
    let b = name.as_bytes();
    name != "true"
        && name != "false"
        && !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// One environment's cached credentials.
#[derive(Debug, Clone, PartialEq)]
pub struct Credentials {
    /// The DCR-registered public client id reused across logins for this env.
    pub client_id: String,
    /// The OAuth access token (opaque, audience-bound, short-lived).
    pub access_token: String,
    /// The rotating refresh token, if `offline_access` was granted.
    pub refresh_token: Option<String>,
    /// Space-separated granted scopes.
    pub scope: String,
    /// Absolute epoch-ms at which the access token expires.
    pub expires_at: i64,
    /// The RFC 8707 resource/audience the token is bound to.
    pub resource: String,
    /// The AS issuer the token was minted by (origin-binding guard on reuse).
    pub as_base: String,
    /// The dashboard API origin the token may be sent to (origin-binding guard).
    pub api_base: String,
}

impl Credentials {
    fn to_json(&self) -> Json {
        let mut o: Vec<(String, Json)> = vec![
            ("clientId".into(), Json::Str(self.client_id.clone())),
            ("accessToken".into(), Json::Str(self.access_token.clone())),
        ];
        if let Some(rt) = &self.refresh_token {
            o.push(("refreshToken".into(), Json::Str(rt.clone())));
        }
        o.push(("scope".into(), Json::Str(self.scope.clone())));
        o.push(("expiresAt".into(), num_from_i64(self.expires_at)));
        o.push(("resource".into(), Json::Str(self.resource.clone())));
        o.push(("asBase".into(), Json::Str(self.as_base.clone())));
        o.push(("apiBase".into(), Json::Str(self.api_base.clone())));
        Json::Obj(o)
    }

    fn from_json(v: &Json) -> Option<Credentials> {
        Some(Credentials {
            client_id: v.get_str("clientId")?.to_string(),
            access_token: v.get_str("accessToken")?.to_string(),
            refresh_token: v.get_str("refreshToken").map(|s| s.to_string()),
            scope: v.get_str("scope")?.to_string(),
            expires_at: v.get("expiresAt")?.as_i64()?,
            resource: v.get_str("resource")?.to_string(),
            as_base: v.get_str("asBase")?.to_string(),
            api_base: v.get_str("apiBase")?.to_string(),
        })
    }
}

/// Resolve the config directory (`~/.config/authproxy`, XDG-aware, overridable;
/// `%APPDATA%\authproxy` on Windows).
pub fn config_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("AUTHPROXY_CONFIG_DIR") {
        if !override_dir.is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("authproxy");
        }
    }
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(x) if !x.trim().is_empty() => PathBuf::from(x),
        _ => {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".config")
        }
    };
    base.join("authproxy")
}

pub fn credentials_path() -> PathBuf {
    config_dir().join("credentials.json")
}

/// Create the config dir `0700` if absent, and tighten it if it already exists.
pub fn ensure_dir() -> io::Result<PathBuf> {
    let dir = config_dir();
    fs::create_dir_all(&dir)?;
    // `create_dir_all` does not re-chmod an existing dir; enforce it explicitly.
    set_mode(&dir, DIR_MODE);

    // SECURITY (review L3): if the config dir is a symlink, or owned by another
    // user, do NOT write secrets into it — fail loudly. Matters most when
    // AUTHPROXY_CONFIG_DIR points at a shared/attacker path.
    let st = fs::symlink_metadata(&dir)?;
    if st.file_type().is_symlink() || !st.is_dir() {
        return Err(io::Error::other(format!(
            "Config dir is not a real directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    if let Some(uid) = current_uid() {
        if st.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Refusing to use a config dir owned by another user: {}",
                    dir.display()
                ),
            ));
        }
    }
    Ok(dir)
}

fn read_store() -> Json {
    let empty = || {
        Json::Obj(vec![
            ("version".into(), num_from_i64(1)),
            ("envs".into(), Json::Obj(vec![])),
        ])
    };
    let path = credentials_path();
    if !path.exists() {
        return empty();
    }
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(_) => return empty(),
    };
    match json::parse(&raw) {
        Ok(v) if v.get("envs").map(|e| e.is_object()).unwrap_or(false) => v,
        _ => empty(), // corrupt file → treat as empty; a fresh login overwrites it
    }
}

/// The store before a write: like `read_store`, but a file that exists and can't be read or parsed is an
/// error, not an empty store, so a save never wipes the sign-ins it couldn't read.
fn read_store_for_write() -> io::Result<Json> {
    let path = credentials_path();
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(read_store()),
        Err(e) => return Err(e),
    };
    match json::parse(&raw) {
        Ok(v) if v.get("envs").map(|e| e.is_object()).unwrap_or(false) => Ok(v),
        _ => Err(io::Error::other(format!(
            "{} can't be read: fix or delete it, then run `authproxy login`",
            path.display()
        ))),
    }
}

/// Write the store atomically with `0600`. The temp file is created with the
/// restrictive mode up-front (O_CREAT|O_EXCL), fsync'd, chmod'd again to defeat a
/// permissive umask, then renamed over the target.
fn write_store(store: &Json) -> io::Result<()> {
    let dir = ensure_dir()?;
    let path = credentials_path();
    let tmp = dir.join(format!(".credentials.{}.tmp", rand_hex()));
    let data = store.to_pretty();

    let write_result = (|| -> io::Result<()> {
        // O_CREAT | O_EXCL — no symlink follow on the final component.
        let mut f = open_private_new(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        drop(f);
        set_mode(&tmp, FILE_MODE);
        fs::rename(&tmp, &path)?;
        set_mode(&path, FILE_MODE);
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// The slot of one environment + profile in a parsed store.
fn get_slot<'a>(store: &'a Json, env: &str, profile: &str) -> Option<&'a Json> {
    if profile == DEFAULT_PROFILE {
        store.get("envs")?.get(env)
    } else {
        store.get("profiles")?.get(env)?.get(profile)
    }
}

/// Load the cached credentials for an environment and profile, or `None`.
pub fn load_credentials(env: &EnvName, profile: &str) -> Option<Credentials> {
    let store = read_store();
    Credentials::from_json(get_slot(&store, env.as_str(), profile)?)
}

/// Persist (replace) the credentials for an environment and profile, under the lock.
pub fn save_credentials(env: &EnvName, profile: &str, creds: &Credentials) -> io::Result<()> {
    let lock = lock_credentials(LOCK_TIMEOUT)?;
    save_credentials_locked(&lock, env, profile, creds)
}

/// `save_credentials` for a caller that already holds the lock (a refresh).
pub fn save_credentials_locked(
    _lock: &CredentialsLock,
    env: &EnvName,
    profile: &str,
    creds: &Credentials,
) -> io::Result<()> {
    let mut store = read_store_for_write()?;
    set_slot(&mut store, env.as_str(), profile, Some(creds.to_json()))?;
    write_store(&store)
}

/// Remove the cached credentials for an environment and profile, under the lock. Returns
/// what was removed.
pub fn clear_credentials(env: &EnvName, profile: &str) -> io::Result<Option<Credentials>> {
    let _lock = lock_credentials(LOCK_TIMEOUT)?;
    let mut store = read_store_for_write()?;
    let existing = get_slot(&store, env.as_str(), profile).and_then(Credentials::from_json);
    if existing.is_some() {
        set_slot(&mut store, env.as_str(), profile, None)?;
        write_store(&store)?;
    }
    Ok(existing)
}

/// An exclusive hold on `credentials.lock`; released when dropped (or when the process
/// exits: it is an OS advisory lock on an open file, never a file whose presence is the lock).
#[derive(Debug)]
pub struct CredentialsLock {
    _file: fs::File,
}

pub fn lock_path() -> PathBuf {
    config_dir().join("credentials.lock")
}

/// Take the exclusive sign-in lock, waiting up to `timeout` for another process.
pub fn lock_credentials(timeout: Duration) -> io::Result<CredentialsLock> {
    let dir = ensure_dir()?;
    let path = dir.join("credentials.lock");
    if let Ok(st) = fs::symlink_metadata(&path) {
        if st.file_type().is_symlink() || !st.is_file() {
            return Err(io::Error::other(format!(
                "Refusing to use a lock that is not a regular file: {}",
                path.display()
            )));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(FILE_MODE);
    let file = opts.open(&path)?;
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(CredentialsLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => {
                if start.elapsed() >= timeout {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Another authproxy process holds the sign-in lock (credentials.lock). Retry in a moment.",
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Octal permission bits of the credential file (for diagnostics/tests), or None.
/// Always None on non-Unix platforms, which have no mode bits.
pub fn credentials_file_mode() -> Option<u32> {
    let path = credentials_path();
    if !path.exists() {
        return None;
    }
    #[cfg(unix)]
    {
        fs::metadata(&path).ok().map(|m| m.mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

// -- helpers ---------------------------------------------------------------

/// Create a new file that must not already exist, owner-only on Unix (`0600`).
/// On Windows the file inherits the ACL of the per-user config dir
/// (`%APPDATA%` is private to the user by default).
fn open_private_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(FILE_MODE);
    opts.open(path)
}

/// Best-effort chmod on Unix; a no-op elsewhere.
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

/// Set (or remove, with `None`) one environment + profile slot. A named profile lives under
/// `profiles.<env>.<name>` and marks the file version 2.
fn set_slot(store: &mut Json, env: &str, profile: &str, value: Option<Json>) -> io::Result<()> {
    if profile == DEFAULT_PROFILE {
        set_env_slot(store, env, value);
        return Ok(());
    }
    let malformed =
        || io::Error::other("credentials.json has a malformed `profiles` entry: fix or delete it");
    let Json::Obj(top) = store else {
        return Err(malformed());
    };
    let has_value = value.is_some();
    if !top.iter().any(|(k, _)| k == "profiles") {
        if !has_value {
            return Ok(());
        }
        top.push(("profiles".into(), Json::Obj(vec![])));
    }
    let Some((_, Json::Obj(envs))) = top.iter_mut().find(|(k, _)| k == "profiles") else {
        return Err(malformed());
    };
    if !envs.iter().any(|(ek, _)| ek == env) {
        if !has_value {
            return Ok(());
        }
        envs.push((env.to_string(), Json::Obj(vec![])));
    }
    let Some((_, Json::Obj(names))) = envs.iter_mut().find(|(ek, _)| ek == env) else {
        return Err(malformed());
    };
    names.retain(|(nk, _)| nk != profile);
    if let Some(val) = value {
        names.push((profile.to_string(), val));
    }
    // No empty maps left behind once the last profile goes.
    let env_empty = names.is_empty();
    if env_empty {
        envs.retain(|(ek, _)| ek != env);
    }
    if envs.is_empty() {
        top.retain(|(k, _)| k != "profiles");
    }
    if has_value {
        top.retain(|(k, _)| k != "version");
        top.insert(0, ("version".into(), num_from_i64(2)));
    }
    Ok(())
}

fn set_env_slot(store: &mut Json, env: &str, value: Option<Json>) {
    if let Json::Obj(top) = store {
        // Ensure an `envs` object exists.
        if !top.iter().any(|(k, _)| k == "envs") {
            top.push(("envs".into(), Json::Obj(vec![])));
        }
        for (k, v) in top.iter_mut() {
            if k == "envs" {
                if let Json::Obj(envs) = v {
                    envs.retain(|(ek, _)| ek != env);
                    if let Some(val) = value {
                        envs.push((env.to_string(), val));
                    }
                }
                return;
            }
        }
    }
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    // std has no getuid. On Linux, /proc/self is owned by the process's uid, which
    // also works in images without an `id` binary (distroless). Elsewhere, shell out
    // to `id -u` (best-effort).
    if let Ok(m) = fs::metadata("/proc/self") {
        return Some(m.uid());
    }
    let out = std::process::Command::new("id").arg("-u").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

/// 16 hex chars of randomness for a temp file name. Reads `/dev/urandom`; falls
/// back to time+pid if that is unavailable (still unpredictable enough for a
/// same-dir temp name that is immediately renamed).
fn rand_hex() -> String {
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 8];
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{:02x}", b)).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:x}", nanos, std::process::id())
}

// Used by the manifest cache in cli.rs (same dir, same 0600 posture).
pub fn write_private_file(path: &Path, contents: &str) -> io::Result<()> {
    let dir = ensure_dir()?;
    let tmp = dir.join(format!(".cache.{}.tmp", rand_hex()));
    let r = (|| -> io::Result<()> {
        let mut f = open_private_new(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        drop(f);
        set_mode(&tmp, FILE_MODE);
        fs::rename(&tmp, path)?;
        set_mode(path, FILE_MODE);
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{env_lock, with_temp_config_dir};

    fn creds() -> Credentials {
        Credentials {
            client_id: "ap_client_1".into(),
            access_token: "ap_at_secret".into(),
            refresh_token: Some("ap_rt_secret".into()),
            scope: "dashboard:read dashboard:write offline_access".into(),
            expires_at: 1_000_000_000_000,
            resource: "https://dash.authproxy.app".into(),
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
        }
    }

    #[test]
    fn named_profiles_are_separate_and_leave_the_v1_slot_alone() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            let mut work = creds();
            work.access_token = "ap_at_work".into();
            save_credentials(&EnvName::Prod, "work", &work).unwrap();
            assert_eq!(
                load_credentials(&EnvName::Prod, DEFAULT_PROFILE),
                Some(creds())
            );
            assert_eq!(load_credentials(&EnvName::Prod, "work"), Some(work.clone()));
            assert_eq!(load_credentials(&EnvName::Staging, "work"), None);

            // On disk: the default stays where a version-1 CLI reads it; the profile is apart.
            let raw = json::parse(&fs::read_to_string(credentials_path()).unwrap()).unwrap();
            assert_eq!(raw.get("version").and_then(Json::as_i64), Some(2));
            assert_eq!(
                raw.get("envs")
                    .and_then(|e| e.get("prod"))
                    .and_then(|p| p.get_str("accessToken")),
                Some("ap_at_secret")
            );
            assert_eq!(
                raw.get("profiles")
                    .and_then(|p| p.get("prod"))
                    .and_then(|p| p.get("work"))
                    .and_then(|w| w.get_str("accessToken")),
                Some("ap_at_work")
            );

            assert_eq!(
                clear_credentials(&EnvName::Prod, "work").unwrap(),
                Some(work)
            );
            assert_eq!(load_credentials(&EnvName::Prod, "work"), None);
            assert_eq!(
                load_credentials(&EnvName::Prod, DEFAULT_PROFILE),
                Some(creds())
            );
        });
    }

    #[test]
    fn reads_a_version_1_file_as_the_default_profile() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            ensure_dir().unwrap();
            let v1 = r#"{"version":1,"envs":{"staging":{"clientId":"ap_client_1","accessToken":"ap_at_v1","refreshToken":"ap_rt_v1","scope":"dashboard:read","expiresAt":1000,"resource":"https://dash.staging.authproxy.app","asBase":"https://staging.authproxy.app","apiBase":"https://dash.staging.authproxy.app"}}}"#;
            fs::write(credentials_path(), v1).unwrap();
            let c = load_credentials(&EnvName::Staging, DEFAULT_PROFILE).unwrap();
            assert_eq!(c.access_token, "ap_at_v1");
            assert_eq!(load_credentials(&EnvName::Staging, "work"), None);
        });
    }

    #[test]
    fn a_version_1_writer_keeps_named_profiles() {
        // What an older CLI does: rewrite `envs.<env>` and keep the rest of the object.
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, "work", &creds()).unwrap();
            let mut store = read_store();
            set_env_slot(&mut store, "prod", Some(creds().to_json()));
            write_store(&store).unwrap();
            assert_eq!(load_credentials(&EnvName::Prod, "work"), Some(creds()));
        });
    }

    #[test]
    fn profile_names() {
        for ok in ["default", "work", "ci-staging", "a", "acme_2"] {
            assert!(valid_profile(ok), "{ok}");
        }
        for bad in [
            "",
            "Work",
            "-x",
            "_x",
            "a b",
            "a/b",
            "../x",
            &"x".repeat(33),
        ] {
            assert!(!valid_profile(bad), "{bad}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn the_lock_file_is_private() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            drop(lock_credentials(Duration::from_secs(1)).unwrap());
            let mode = fs::metadata(lock_path()).unwrap().mode() & 0o777;
            assert_eq!(mode & 0o077, 0);
        });
    }

    #[test]
    fn the_lock_outlasts_a_refresh() {
        // A waiter (Terraform) must not time out behind a refresh that is still within its own limits.
        assert!(LOCK_TIMEOUT > crate::tls::CONNECT_TIMEOUT + crate::tls::IO_TIMEOUT);
    }

    #[test]
    fn concurrent_saves_to_different_profiles_lose_nothing() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            ensure_dir().unwrap();
            let names: Vec<String> = (0..12).map(|i| format!("p{i}")).collect();
            let barrier = std::sync::Barrier::new(names.len());
            std::thread::scope(|scope| {
                for n in &names {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let mut c = creds();
                        c.access_token = format!("ap_at_{n}");
                        barrier.wait();
                        save_credentials(&EnvName::Prod, n, &c).unwrap();
                    });
                }
            });
            for n in &names {
                assert_eq!(
                    load_credentials(&EnvName::Prod, n).map(|c| c.access_token),
                    Some(format!("ap_at_{n}")),
                    "{n} was lost"
                );
            }
        });
    }

    #[test]
    fn a_save_never_wipes_a_file_it_cannot_read() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            ensure_dir().unwrap();
            fs::write(credentials_path(), "{ not json").unwrap();
            let err = save_credentials(&EnvName::Prod, "work", &creds()).unwrap_err();
            assert!(err.to_string().contains("can't be read"), "{err}");
            assert_eq!(
                fs::read_to_string(credentials_path()).unwrap(),
                "{ not json"
            );
            assert!(clear_credentials(&EnvName::Prod, DEFAULT_PROFILE).is_err());
        });
    }

    #[test]
    fn a_malformed_profiles_entry_is_an_error_not_a_silent_no_op() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            ensure_dir().unwrap();
            fs::write(
                credentials_path(),
                r#"{"version":2,"envs":{},"profiles":[]}"#,
            )
            .unwrap();
            assert!(save_credentials(&EnvName::Prod, "work", &creds()).is_err());
            fs::write(
                credentials_path(),
                r#"{"version":2,"envs":{},"profiles":{"prod":"x"}}"#,
            )
            .unwrap();
            assert!(save_credentials(&EnvName::Prod, "work", &creds()).is_err());
        });
    }

    #[test]
    fn removing_the_last_profile_leaves_no_empty_map() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, "work", &creds()).unwrap();
            clear_credentials(&EnvName::Prod, "work").unwrap();
            let raw = fs::read_to_string(credentials_path()).unwrap();
            assert!(!raw.contains("profiles"), "{raw}");
        });
    }

    #[test]
    fn round_trips_credentials() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            assert_eq!(load_credentials(&EnvName::Prod, DEFAULT_PROFILE), None);
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            assert_eq!(
                load_credentials(&EnvName::Prod, DEFAULT_PROFILE),
                Some(creds())
            );
        });
    }

    #[test]
    fn separate_prod_and_staging_slots() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            let mut staging = creds();
            staging.access_token = "ap_at_staging".into();
            save_credentials(&EnvName::Staging, DEFAULT_PROFILE, &staging).unwrap();
            assert_eq!(
                load_credentials(&EnvName::Prod, DEFAULT_PROFILE)
                    .unwrap()
                    .access_token,
                "ap_at_secret"
            );
            assert_eq!(
                load_credentials(&EnvName::Staging, DEFAULT_PROFILE)
                    .unwrap()
                    .access_token,
                "ap_at_staging"
            );
            clear_credentials(&EnvName::Prod, DEFAULT_PROFILE).unwrap();
            assert_eq!(load_credentials(&EnvName::Prod, DEFAULT_PROFILE), None);
            assert!(load_credentials(&EnvName::Staging, DEFAULT_PROFILE).is_some());
        });
    }

    #[test]
    #[cfg(unix)]
    fn file_0600_dir_0700() {
        let _g = env_lock();
        with_temp_config_dir(|dir| {
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            assert_eq!(credentials_file_mode(), Some(0o600));
            let dir_mode = fs::metadata(dir).unwrap().mode() & 0o777;
            assert_eq!(dir_mode & 0o077, 0); // no group/other bits
            let file_mode = fs::metadata(credentials_path()).unwrap().mode() & 0o777;
            assert_eq!(file_mode & 0o004, 0); // no world-read
        });
    }

    #[test]
    fn clear_returns_removed_and_is_idempotent() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            assert_eq!(
                clear_credentials(&EnvName::Prod, DEFAULT_PROFILE).unwrap(),
                Some(creds())
            );
            assert_eq!(
                clear_credentials(&EnvName::Prod, DEFAULT_PROFILE).unwrap(),
                None
            );
        });
    }

    #[test]
    fn tolerates_corrupt_store() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            fs::write(credentials_path(), "not json").unwrap();
            assert_eq!(load_credentials(&EnvName::Prod, DEFAULT_PROFILE), None);
        });
    }

    #[test]
    fn no_stray_temp_files() {
        let _g = env_lock();
        with_temp_config_dir(|dir| {
            save_credentials(&EnvName::Prod, DEFAULT_PROFILE, &creds()).unwrap();
            let only = fs::read_to_string(credentials_path()).unwrap();
            assert!(only.contains("ap_at_secret"));
            let mut entries: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            entries.sort();
            // The lock file stays (an OS lock on an open file, empty): never a temp file.
            assert_eq!(
                entries,
                vec![
                    "credentials.json".to_string(),
                    "credentials.lock".to_string()
                ]
            );
        });
    }
}
