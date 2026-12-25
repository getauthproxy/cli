# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0](https://github.com/getauthproxy/cli/compare/v0.7.0...v0.8.0) - 2026-12-25

### Added

- flags that hold an object take JSON, a file or standard input ([#27](https://github.com/getauthproxy/cli/pull/27))
- trust the system's CA store and SSL_CERT_FILE on networks that re-sign TLS ([#20](https://github.com/getauthproxy/cli/pull/20))

### Fixed

- [**breaking**] print answers for people unless --json is given, and never hide a new secret ([#29](https://github.com/getauthproxy/cli/pull/29))
- sites sign-out-all, members remove and other commands were always refused ([#28](https://github.com/getauthproxy/cli/pull/28))
- say which flag was refused and why, and let number flags be set and emptied ([#26](https://github.com/getauthproxy/cli/pull/26))
- commands no longer take several seconds to start ([#25](https://github.com/getauthproxy/cli/pull/25))
- try every address of a host, not only the first ([#21](https://github.com/getauthproxy/cli/pull/21))

## [0.7.0](https://github.com/getauthproxy/cli/compare/v0.6.0...v0.7.0) - 2026-12-21

### Added

- authproxy login --operator for the operator's read-only view ([#18](https://github.com/getauthproxy/cli/pull/18))
- send platform, CI and agent hints in the User-Agent comment ([#16](https://github.com/getauthproxy/cli/pull/16))

### Fixed

- drop authproxy login --operator before its release ([#19](https://github.com/getauthproxy/cli/pull/19))

## [0.6.0](https://github.com/getauthproxy/cli/compare/v0.5.0...v0.6.0) - 2026-12-19

### Added

- authproxy update and an update notice from the API's release headers ([#14](https://github.com/getauthproxy/cli/pull/14))

## [0.5.0](https://github.com/getauthproxy/cli/compare/v0.4.0...v0.5.0) - 2026-12-19

### Added

- `authproxy auth print-access-token [--format json]` ([#12](https://github.com/getauthproxy/cli/pull/12)): a valid access token from your sign-in for other tools (the Terraform provider, scripts), refreshed when needed, never prompting (exit 4 without a sign-in).
- `--profile <name>` (and `AUTHPROXY_PROFILE`): named sign-ins next to the default one (`authproxy login --profile work`). `credentials.json` becomes format version 2: profiles live in a separate `profiles` map, the default stays in the version-1 slot, so older CLIs keep working. `true` and `false` are reserved, and a bare `--profile` is a usage error. `authproxy share` and `authproxy tunnel` refuse a named profile for now: the connector reads only the default sign-in (profile support in the connector is a follow-up).
- Exit code `5`: a temporary failure while refreshing (AuthProxy unreachable, a 5xx or a non-OAuth answer). Retry; it is not a reason to sign in again (that stays `4`).

### Fixed

- Two commands refreshing at the same moment could both send the same refresh token, which makes AuthProxy revoke the whole sign-in. Refreshes and writes now run under an exclusive lock (`credentials.lock`, waited for up to 60 s), and the CLI re-reads the session under it before refreshing. Upgrade every copy of the CLI on a machine: 0.4.0 and older take no lock, so an old copy can still race a new one.
- A `credentials.json` that exists but can't be read is no longer treated as empty before a save (which would drop the other sign-ins): the save fails and says to fix or delete the file.

### Changed

- The minimum supported Rust version is 1.89 (for the standard library's file locks).

## [0.4.0](https://github.com/getauthproxy/cli/compare/v0.3.0...v0.4.0) - 2026-12-18

### Added

- authproxy share <port>, share list, stop and rm ([#10](https://github.com/getauthproxy/cli/pull/10))

### Other

- install with Homebrew ([#6](https://github.com/getauthproxy/cli/pull/6))
- make the macOS jobs best effort on pull requests ([#9](https://github.com/getauthproxy/cli/pull/9))

### Added

- `authproxy share <port>`: share an app on this machine with named people behind a sign-in (`--allow`, `--reset-allow`, `--name`, `--org`, `--to`, `--rm`, `--no-open`), plus `share list`, `share stop` and `share rm`. Runs the connector as a child process. New dependency: `ctrlc` (SIGINT only), so `--rm` runs after Ctrl-C.

## [0.3.0](https://github.com/getauthproxy/cli/compare/v0.2.0...v0.3.0) - 2026-11-30

### Added

- *(cli)* tiered help, one-token resource groups and a sign-in prompt ([#7](https://github.com/getauthproxy/cli/pull/7))

## [0.2.0](https://github.com/getauthproxy/cli/compare/v0.1.0...v0.2.0) - 2026-11-30

### Added

- add the authproxy tunnel shortcut to the connector ([#4](https://github.com/getauthproxy/cli/pull/4))

### Other

- verify attestations against the reusable release workflow ([#3](https://github.com/getauthproxy/cli/pull/3))

## [0.1.0](https://github.com/getauthproxy/cli/releases/tag/v0.1.0) - 2026-11-30

### Added

- initial open-source release of the authproxy CLI

### Fixed

- container volume docs, uid check without `id`, Rosetta smoke test

### Other

- automate releases with release-plz and harden CI ([#1](https://github.com/getauthproxy/cli/pull/1))
- accept static-pie as a static binary
