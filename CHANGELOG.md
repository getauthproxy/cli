# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0](https://github.com/getauthproxy/cli/compare/v0.10.0...v0.11.0) - 2026-12-27

### Added

- `authproxy share --mcp --mcp-new -- <program>` lets in apps that speak only MCP 2026-07-28 ([#35](https://github.com/getauthproxy/cli/pull/35)). All your conversations in one
  app then share a copy of the program, and what it remembers; two people never do. Without `--mcp-new` nothing changes. It needs `authproxy-connector` 0.7.0 or later;
  `authproxy update` updates both.

### Fixed

- A command that AuthProxy got a moment ago works at once: when the CLI doesn't know a command, it reads the list of commands again before it answers
  ([#37](https://github.com/getauthproxy/cli/pull/37)).

## [0.10.0](https://github.com/getauthproxy/cli/compare/v0.9.0...v0.10.0) - 2026-12-26

### Added

- use the HTTP proxy named by HTTPS_PROXY or ALL_PROXY, except for NO_PROXY hosts ([#23](https://github.com/getauthproxy/cli/pull/23))

### Fixed

- refuse a word that belongs to no flag instead of dropping it ([#33](https://github.com/getauthproxy/cli/pull/33))

## [0.9.0](https://github.com/getauthproxy/cli/compare/v0.8.0...v0.9.0) - 2026-12-26

### Added

- `authproxy share --mcp` shares an MCP server that runs on your computer, at an `https` address with a sign-in ([#24](https://github.com/getauthproxy/cli/pull/24)):
  `authproxy share --mcp -- npx -y some-mcp-server` for a program that speaks stdio, `authproxy share 3000 --mcp` for a server that speaks HTTP. Only you can use it until
  you add people with `--allow`. **Whoever you add can use all its tools, with your rights and your files**: give a file server one folder, never your home directory.
  It needs `authproxy-connector` 0.6.0 or later; `authproxy update` updates both. Tried with Claude Code on Linux.

### Changed

- `authproxy share list` prints the full address of a shared MCP server, with `/mcp`.
- `authproxy share stop` says that the URL can take a minute to answer "not found". Nobody can use the share in the meantime.

## [0.8.0](https://github.com/getauthproxy/cli/compare/v0.7.0...v0.8.0) - 2026-12-25

### Breaking

- JSON is printed only with `--json` ([#29](https://github.com/getauthproxy/cli/pull/29)). Some commands, such as `sites list` and `sites get`, used to print JSON without it. They now print text for people. **If a script reads the CLI's output, add `--json`**: that output has not changed.

### Added

- Flags that hold an object take JSON: typed on the command line, from a file (`--rules @rules.json`) or from standard input (`--rules -`) ([#27](https://github.com/getauthproxy/cli/pull/27)). Until now `access-policies create`, `sites update-path-rules` and `sites update-mcp-tool-rules` were refused whatever you typed, and `sites update-backend-auth` and `sites update-identity-assertion` had no flags for their settings. A mistake in the JSON is shown with its place, before anything is sent.
- On networks that re-sign TLS, the CLI can use the system's trusted certificates, or `SSL_CERT_FILE` ([#20](https://github.com/getauthproxy/cli/pull/20)). `AUTHPROXY_BUILTIN_CA_ONLY=1` turns this off.

### Fixed

- **These commands did not work in 0.7.0 and earlier, and now do** ([#28](https://github.com/getauthproxy/cli/pull/28)). They ended with "Request body must be valid JSON" or "Missing required flag --scope", and changed nothing. The service now accepts them from older versions too, except the rate-limit ones, which need this release. If you used one of them to cut someone's access, check that it was done:
  - Access: `sites sign-out-all`, `members remove`, `invitations revoke`, `registered-clients revoke-all-tokens`, `access-requests deny`.
  - Secrets and keys: `registered-clients rotate-secret` (without `--overlap`), `export-destinations rotate-secret`, `sites rotate-identity-key`.
  - Checks and tokens: `sites verify-origin-protection`, `sites verify-identity-assertion`, `sites mint-test-token`, `sites tunnel-check`, `sites tunnel-connect-ticket`, `export-destinations test`.
  - Rate limits: `sites attach-rate-limit-policy`, `sites detach-rate-limit-policy`. `access-policies replay` ignored `--scope`.
- A new secret is always printed ([#29](https://github.com/getauthproxy/cli/pull/29)). `mcp-servers update --rotate-secret true` could change the secret of a server in use without showing it. If that happened to you, rotate it again.
- After a change, the CLI says what changed. It could say "(no results)" for a change that had worked, and `mcp-servers list-tool-changes` did not show the changes ([#29](https://github.com/getauthproxy/cli/pull/29)).
- A refused request names the flag and the reason, not only "Request body failed validation" ([#26](https://github.com/getauthproxy/cli/pull/26)).
- Number flags such as `--requests-per-minute` can be set; they were sent as text and refused. `null` removes a value where the API allows it ([#26](https://github.com/getauthproxy/cli/pull/26)).
- Commands no longer take several seconds to start ([#25](https://github.com/getauthproxy/cli/pull/25)).
- When a host has several addresses, the CLI tries each one, not only the first ([#21](https://github.com/getauthproxy/cli/pull/21)).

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
