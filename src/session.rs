//! Session helper: produce a valid bearer for API calls, refreshing transparently
//! when the cached access token is near expiry, and surfacing a clear "re-login"
//! signal when the refresh token is gone or rejected.

use crate::config::EnvConfig;
use crate::error::{AppError, LoginReason};
use crate::httpcore::Http;
use crate::oauth;
use crate::store::{self, Credentials};

/// Refresh when fewer than this many ms remain on the access token.
const REFRESH_SKEW_MS: i128 = 60_000;

/// Return valid credentials for an environment, refreshing the access token in
/// place if it is expired/near-expiry. Returns `AppError::NeedsLogin` if there is no cached
/// session or it can't be refreshed, and `AppError::Relogin` if the origins changed.
pub fn get_valid_credentials(
    http: &Http,
    env: &EnvConfig,
    now_ms: i128,
) -> Result<Credentials, AppError> {
    let creds = store::load_credentials(&env.name, &env.profile)
        .ok_or(AppError::NeedsLogin(LoginReason::NotSignedIn))?;
    check_origins(&creds, env)?;
    if now_ms < (creds.expires_at as i128) - REFRESH_SKEW_MS {
        return Ok(creds);
    }

    // Refresh under the lock, and read the file again once we hold it: another process (a
    // second CLI, a Terraform run) may have refreshed in the meantime. Its rotated token is
    // the only live one; sending ours would be a reuse, which revokes the whole chain.
    let lock = store::lock_credentials(store::LOCK_TIMEOUT).map_err(AppError::from)?;
    let creds = store::load_credentials(&env.name, &env.profile)
        .ok_or(AppError::NeedsLogin(LoginReason::NotSignedIn))?;
    check_origins(&creds, env)?;
    refresh_locked(http, env, &lock, creds, now_ms)
}

fn check_origins(creds: &Credentials, env: &EnvConfig) -> Result<(), AppError> {
    // SECURITY (review M1): the token is audience-bound to the origins it was
    // minted for. If the active env's origins differ from what the token was
    // cached against (e.g. an AUTHPROXY_* override slipped into the shell), REFUSE
    // to send the bearer rather than leak it to the new (possibly hostile) host.
    if creds.as_base != env.as_base
        || creds.api_base != env.api_base
        || creds.resource != env.resource
    {
        return Err(AppError::Relogin(
            "The configured AuthProxy origins differ from your cached session. Run `authproxy login` again (and check any AUTHPROXY_* override env vars)."
                .into(),
        ));
    }
    Ok(())
}

/// Refresh with the lock held (the caller re-read `creds` under it). A token another process
/// refreshed while we waited is fresh: returned as is, with no request.
fn refresh_locked(
    http: &Http,
    env: &EnvConfig,
    lock: &store::CredentialsLock,
    creds: Credentials,
    now_ms: i128,
) -> Result<Credentials, AppError> {
    if now_ms < (creds.expires_at as i128) - REFRESH_SKEW_MS {
        return Ok(creds);
    }

    let refresh_token = match &creds.refresh_token {
        Some(rt) => rt.clone(),
        None => return Err(AppError::NeedsLogin(LoginReason::Expired)),
    };

    match oauth::refresh_access_token(http, env, &creds.client_id, &refresh_token) {
        Ok(refreshed) => {
            let updated = Credentials {
                access_token: refreshed.access_token,
                // The AS rotates refresh tokens; keep the new one (fall back to old).
                refresh_token: refreshed.refresh_token.or(Some(refresh_token)),
                scope: if refreshed.scope.is_empty() {
                    creds.scope.clone()
                } else {
                    refreshed.scope
                },
                expires_at: (now_ms + (refreshed.expires_in as i128) * 1000) as i64,
                ..creds
            };
            store::save_credentials_locked(lock, &env.name, &env.profile, &updated)
                .map_err(AppError::from)?;
            Ok(updated)
        }
        Err(AppError::OAuth { .. }) => Err(AppError::NeedsLogin(LoginReason::Expired)),
        Err(other) => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use crate::testutil::{env_lock, with_temp_config_dir};
    use std::sync::{Arc, Barrier, Mutex};
    use std::time::Duration;

    const NOW: i128 = 1_900_000_000_000;

    fn env() -> EnvConfig {
        config::resolve_env(false, None).unwrap()
    }

    fn creds(at: &str, rt: &str, expires_at: i64) -> Credentials {
        Credentials {
            client_id: "ap_client_1".into(),
            access_token: at.into(),
            refresh_token: Some(rt.into()),
            scope: "dashboard:read dashboard:write offline_access".into(),
            expires_at,
            resource: "https://dash.authproxy.app".into(),
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
        }
    }

    /// The AS's refresh rule: one live refresh token; a rotated one sent again is a reuse,
    /// which revokes the chain (`rotateRefreshToken` → `revokeRefreshChain` in the proxy).
    struct FakeAs {
        live: String,
        next: u32,
        refreshes: u32,
        reused: bool,
    }

    fn refresh_transport(
        state: Arc<Mutex<FakeAs>>,
        delay: Duration,
    ) -> impl Fn(&HttpRequest) -> std::io::Result<HttpResponse> {
        move |req: &HttpRequest| {
            assert!(req.url.ends_with("/_as/token"), "unexpected {}", req.url);
            let body = req.body.clone().unwrap_or_default();
            let sent = body
                .split('&')
                .find_map(|kv| kv.strip_prefix("refresh_token="))
                .unwrap_or("")
                .to_string();
            let answer = {
                let mut s = state.lock().unwrap();
                s.refreshes += 1;
                if sent == s.live && !s.reused {
                    s.next += 1;
                    s.live = format!("rt{}", s.next);
                    Ok(format!(
                        r#"{{"access_token":"at{}","refresh_token":"{}","expires_in":3600,"scope":"dashboard:read dashboard:write offline_access"}}"#,
                        s.next, s.live
                    ))
                } else {
                    s.reused = true;
                    Err(r#"{"error":"invalid_grant"}"#.to_string())
                }
            };
            // Answer slowly, so a second refresher that didn't wait would send the old token.
            std::thread::sleep(delay);
            Ok(match answer {
                Ok(b) => HttpResponse {
                    status: 200,
                    body: b,
                    headers: Vec::new(),
                },
                Err(b) => HttpResponse {
                    status: 400,
                    body: b,
                    headers: Vec::new(),
                },
            })
        }
    }

    #[test]
    fn concurrent_refreshers_spend_the_refresh_token_once() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let env = env();
            store::save_credentials(&env.name, &env.profile, &creds("at1", "rt1", 0)).unwrap();
            let state = Arc::new(Mutex::new(FakeAs {
                live: "rt1".into(),
                next: 1,
                refreshes: 0,
                reused: false,
            }));
            let barrier = Arc::new(Barrier::new(4));
            let results: Vec<Result<Credentials, AppError>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..4)
                    .map(|_| {
                        let (state, barrier, env) = (state.clone(), barrier.clone(), env.clone());
                        scope.spawn(move || {
                            let transport = refresh_transport(state, Duration::from_millis(80));
                            let http = Http {
                                transport: &transport,
                                verbose: false,
                            };
                            barrier.wait();
                            get_valid_credentials(&http, &env, NOW)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let s = state.lock().unwrap();
            assert_eq!(s.refreshes, 1, "exactly one refresh request");
            assert!(!s.reused, "no refresh token was sent twice");
            for r in results {
                assert_eq!(r.unwrap().access_token, "at2");
            }
            let saved = store::load_credentials(&env.name, &env.profile).unwrap();
            assert_eq!(saved.refresh_token.as_deref(), Some("rt2"));
        });
    }

    #[test]
    fn rereads_under_the_lock_and_uses_a_token_refreshed_meanwhile() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let env = env();
            store::save_credentials(&env.name, &env.profile, &creds("at1", "rt1", 0)).unwrap();
            let state = Arc::new(Mutex::new(FakeAs {
                live: "rt1".into(),
                next: 1,
                refreshes: 0,
                reused: false,
            }));
            // Another process holds the lock and refreshes while we wait.
            let held = store::lock_credentials(Duration::from_secs(1)).unwrap();
            let result = std::thread::scope(|scope| {
                let (state2, env2) = (state.clone(), env.clone());
                let h = scope.spawn(move || {
                    let transport = refresh_transport(state2, Duration::ZERO);
                    let http = Http {
                        transport: &transport,
                        verbose: false,
                    };
                    get_valid_credentials(&http, &env2, NOW)
                });
                std::thread::sleep(Duration::from_millis(150));
                let fresh = creds("at_other", "rt_other", (NOW + 3_600_000) as i64);
                store::save_credentials_locked(&held, &env.name, &env.profile, &fresh).unwrap();
                drop(held);
                h.join().unwrap()
            });
            assert_eq!(result.unwrap().access_token, "at_other");
            assert_eq!(
                state.lock().unwrap().refreshes,
                0,
                "no request: the token was fresh"
            );
        });
    }

    #[test]
    fn a_fresh_token_needs_neither_the_lock_nor_a_request() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let env = env();
            let fresh = creds("at_live", "rt_live", (NOW + 3_600_000) as i64);
            store::save_credentials(&env.name, &env.profile, &fresh).unwrap();
            let _held = store::lock_credentials(Duration::from_secs(1)).unwrap();
            let transport = |_: &HttpRequest| -> std::io::Result<HttpResponse> {
                panic!("no request expected")
            };
            let http = Http {
                transport: &transport,
                verbose: false,
            };
            assert_eq!(get_valid_credentials(&http, &env, NOW).unwrap(), fresh);
        });
    }

    #[test]
    fn the_lock_times_out_with_a_clear_error() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let _held = store::lock_credentials(Duration::from_secs(1)).unwrap();
            let err = store::lock_credentials(Duration::from_millis(100)).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(err.to_string().contains("credentials.lock"));
        });
    }

    #[test]
    fn each_profile_refreshes_its_own_chain() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            let mut env = env();
            env.profile = "work".into();
            store::save_credentials(&env.name, "work", &creds("at1", "rt1", 0)).unwrap();
            let fresh = creds("at_default", "rt_default", (NOW + 3_600_000) as i64);
            store::save_credentials(&env.name, store::DEFAULT_PROFILE, &fresh).unwrap();
            let state = Arc::new(Mutex::new(FakeAs {
                live: "rt1".into(),
                next: 1,
                refreshes: 0,
                reused: false,
            }));
            let transport = refresh_transport(state, Duration::ZERO);
            let http = Http {
                transport: &transport,
                verbose: false,
            };
            assert_eq!(
                get_valid_credentials(&http, &env, NOW)
                    .unwrap()
                    .access_token,
                "at2"
            );
            assert_eq!(
                store::load_credentials(&env.name, store::DEFAULT_PROFILE).unwrap(),
                fresh,
                "the default profile is untouched"
            );
        });
    }
}
