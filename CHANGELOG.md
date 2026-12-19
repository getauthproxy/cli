# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
