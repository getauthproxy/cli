# authproxy CLI

[![CI](https://github.com/getauthproxy/cli/actions/workflows/ci.yml/badge.svg)](https://github.com/getauthproxy/cli/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/getauthproxy/cli/badge)](https://scorecard.dev/viewer/?uri=github.com/getauthproxy/cli)

The command-line client for the [AuthProxy](https://authproxy.app) control plane. AuthProxy is an
edge authentication proxy: it adds Google, GitHub, Microsoft or OIDC sign-in in front of any
backend, MCP server or API, without changing the backend's code.

`authproxy` manages your AuthProxy organization from a terminal or a script: sites, access
policies, identity providers, service accounts, MCP servers, logs and more. It holds **no
hand-maintained command list**. After you sign in, it fetches the deployed OpenAPI manifest
(`https://dash.authproxy.app/api/_manifest`) and builds its commands from it at runtime, so a new
API operation becomes a command without a CLI release.

Product documentation: **<https://authproxy.app/docs>**.

> **Tunnels:** AuthProxy Tunnel, which puts a backend on a laptop, a LAN or a container network
> behind AuthProxy with no inbound port, is run by a separate program, the connector
> (`authproxy-connector`, with its own releases and container image; repository coming soon).
> `authproxy tunnel …` is a shortcut to it (see [below](#tunnels-the-connector-shortcut)).

## Install

### Homebrew (macOS and Linux)

```bash
brew install getauthproxy/tap/authproxy
```

Upgrade with `brew upgrade authproxy`. The formula, in
[getauthproxy/homebrew-tap](https://github.com/getauthproxy/homebrew-tap), installs the same
release archives as the installer script below and is updated for each new release.

### Installer script

Linux and macOS:

```bash
curl -fsSL https://github.com/getauthproxy/cli/releases/latest/download/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://github.com/getauthproxy/cli/releases/latest/download/install.ps1 | iex
```

Both download the archive for your platform from the latest release, check it against
`SHA256SUMS`, and install `authproxy` into `~/.local/bin` (Windows:
`%LOCALAPPDATA%\Programs\authproxy\bin`, added to your user `PATH`). Set `AUTHPROXY_VERSION` to
pin a version and `AUTHPROXY_INSTALL_DIR` to change the directory. Read the script first if you
prefer: it is [`install.sh`](install.sh) / [`install.ps1`](install.ps1) in this repository.

### Release archives

Each [release](https://github.com/getauthproxy/cli/releases) has an archive per platform, a
`SHA256SUMS` file, and a signed build-provenance attestation for every file.

| Platform | Archive |
|----------|---------|
| Linux x86_64 (static, musl) | `authproxy-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, musl) | `authproxy-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `authproxy-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `authproxy-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `authproxy-x86_64-pc-windows-msvc.zip` |

```bash
TARGET=x86_64-unknown-linux-musl
BASE=https://github.com/getauthproxy/cli/releases/latest/download
curl -fsSLO "$BASE/authproxy-$TARGET.tar.gz"
curl -fsSLO "$BASE/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS      # macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf "authproxy-$TARGET.tar.gz"
install "authproxy-$TARGET/authproxy" ~/.local/bin/
```

To check that an archive was built from this repository by its release workflow:

```bash
gh attestation verify "authproxy-$TARGET.tar.gz" --repo getauthproxy/cli \
  --signer-workflow getauthproxy/.github/.github/workflows/rust-release-publish.yml
```

The attestation is signed by the shared, reusable release workflow in
[getauthproxy/.github](https://github.com/getauthproxy/.github), so `--repo` alone is not enough:
`--signer-workflow` names that workflow, and `--repo` checks the source repository. Every file in
`SHA256SUMS` is attested, including the installers.

Each archive also holds `LICENSE`, `NOTICE` and `THIRD-PARTY-LICENSES.txt` (the licenses of the
crates linked into the binary).

### From source

With Rust 1.85 or newer:

```bash
cargo install --locked --git https://github.com/getauthproxy/cli authproxy
```

The CLI is not on crates.io.

## Usage

```bash
authproxy login                      # sign in (OAuth device grant, in your browser)
authproxy sites list --org acme      # read commands
authproxy sites create --org acme --name Blog --slug blog --backend-url https://blog.internal
authproxy status                     # who is signed in, where, until when
authproxy logout                     # revoke and forget the session
```

Every API command is `authproxy <group> <command> [flags]`: the group is the resource
(`sites`, `access-policies`, `identity-providers`, `mcp-servers`, `rate-limit-policies`,
`service-accounts`, `orgs`, …) and the command is what to do with it (`list`, `get`, `create`,
`update`, `attach-access-policy`, …). Commands and flags come from the manifest. Help comes in
three levels:

```bash
authproxy help                       # the built-in commands and the resource groups
authproxy sites help                 # the commands of one group (or: authproxy help sites)
authproxy sites create --help        # one command: description, flags, an example
```

`authproxy help --all` lists every command on one line each, and `authproxy help --json` prints
every command with its flags as JSON, for scripts and agents. A mistyped name gets a "did you
mean" suggestion.

#### Signing in

The commands come from the API, so listing them needs a session. Signed out, `authproxy help`
says so and shows the built-in commands (and the groups from your last session, if any). A
command that needs a session, run in a terminal, asks `Sign in now? [Y/n]`, signs you in, and
carries on. Without a terminal, with `--no-input`, or when `CI` is set, it never asks: it prints
`You're not signed in. Run authproxy login to get started.` (or `Your session expired. …`) to
stderr and exits with `4`.

#### Renamed commands (v0.3)

Before v0.3, multi-word resources were split at the first word: `authproxy identity
providers-list`, `authproxy access policies-get`, `authproxy site stats`. They are now one group
each: `authproxy identity-providers list`, `authproxy access-policies get`, `authproxy sites
stats` (and `org …` is now `orgs …`). The old names still work for now and print a note on
stderr with the new one; they will be removed in a later release.

### Global flags

| Flag | Meaning |
|------|---------|
| `--json` | Print the raw JSON response. |
| `--verbose` | Log requests to stderr (tokens are always redacted). |
| `--no-input` | Never ask a question; fail instead (also when `CI` is set). |
| `--version` | Print the CLI version. |
| `--staging` | Target AuthProxy's staging environment instead of production (used to develop AuthProxy itself). |

Help and other human output is plain text when stdout is not a terminal or `NO_COLOR` is set,
and wraps to the terminal width (`COLUMNS` overrides it).

### Tunnels: the connector shortcut

```bash
authproxy tunnel <args…>    # same as: authproxy-connector <args…>
```

`authproxy tunnel` runs `authproxy-connector` from your `PATH` with the same arguments; on
Linux and macOS it replaces the `authproxy` process, on Windows it waits and returns the
connector's exit code. If the connector is not installed, it prints how to install it and exits
with `127`.

- `tunnel` must be the first argument. It is handled before anything else, so it always wins over
  a command generated from the manifest (the manifest's tunnel operations are under `sites`, such
  as `authproxy sites tunnel-get`).
- The CLI passes nothing of its own: not its session, not a token, and nothing in the arguments.
  The connector authenticates by itself: interactively, or headless with a connector key from
  the dashboard in `AUTHPROXY_CONNECTOR_KEY`, for example as an always-on container:

  ```bash
  docker run -d --restart unless-stopped -e AUTHPROXY_CONNECTOR_KEY=<connector key> ghcr.io/getauthproxy/connector run <org>/<slug> --to http://<service>:3000
  ```
- Only absolute `PATH` entries are searched, so a file in the current directory is never run.

### Exit codes

`0` success · `1` generic error · `2` usage error (including an unknown command) · `3` OAuth or permission error (for example, a
write command with a read-only token) · `4` sign in first (not signed in, or the session expired) · `127` `authproxy tunnel` could not
find the connector (otherwise `authproxy tunnel` exits with the connector's own code).

### Files

The session lives in `~/.config/authproxy/credentials.json` (`$XDG_CONFIG_HOME` is honoured;
`%APPDATA%\authproxy` on Windows). `AUTHPROXY_CONFIG_DIR` overrides the directory. The last
manifest is cached next to it (`manifest-prod.json`): commands reuse it for five minutes, and help
falls back to it when you are signed out or offline.

## Security

- The bearer token is only ever sent to the configured AuthProxy origin, in the `Authorization`
  header, never in a URL. Redirects are not followed, so a 3xx can never replay the bearer or a
  form body to another host.
- On Linux and macOS the credential file is written `0600` (directory `0700`), atomically, with
  the restrictive mode applied before any secret is written. A symlinked or foreign-owned config
  directory is refused. On Windows the file relies on the per-user `%APPDATA%` permissions.
- Tokens are never printed, even with `--verbose`.
- The manifest is treated as data: it only shapes commands and flags, nothing in it is executed,
  and a route path that is not server-relative is refused, so no generated command can send the
  bearer elsewhere.
- TLS certificates are validated against Mozilla's root set, embedded in the binary. There is no
  option to turn validation off.

Report vulnerabilities privately, as described in the
[security policy](https://github.com/getauthproxy/cli/security/policy).

### Pointing the CLI at another server

`AUTHPROXY_AS_BASE`, `AUTHPROXY_API_BASE` and `AUTHPROXY_RESOURCE` point the CLI at a
non-production AuthProxy (plain `http` is accepted on loopback only). This is the only way to send
the bearer to a host other than the built-in ones; the CLI prints a warning and refuses to reuse a
token issued for different origins.

## How it is built

Everything is hand-written on the Rust standard library (JSON, argument parsing, URL and form
encoding, the OAuth 2.1 device-grant flow, the OpenAPI-to-command generator, output, the
credential store and the HTTP/1.1 client) except TLS:

| Crate | Why |
|-------|-----|
| `rustls` (with the `ring` backend) | TLS 1.2 and 1.3 in pure Rust, static-musl friendly |
| `webpki-roots` | Mozilla's CA roots, compiled into the binary |

There is no `curl`, no OpenSSL and no system trust store, so the static Linux binary depends on
no system packages. The crate forbids `unsafe` code; the only `unsafe` is inside the TLS crates.
See [BENCHMARKS.md](BENCHMARKS.md) for size, speed and memory figures.

## Releases

Releases are fully automatic and driven by [Conventional Commits](https://www.conventionalcommits.org/).
Nobody tags by hand.

1. Every pull request title is a Conventional Commit (a CI check enforces it), and pull requests are
   squash-merged, so each commit on `main` is one.
2. On every push to `main`, [release-plz](https://release-plz.dev) opens or updates a **release
   pull request**: the next version in `Cargo.toml`, and the new `CHANGELOG.md` section. `feat`,
   `fix`, `perf` and breaking (`!`) changes open one; `docs`, `chore`, `ci` and the like wait for
   the next release.
3. Merging the release pull request tags `vX.Y.Z` and creates a draft GitHub release with the
   changelog. The same workflow builds the five binaries from the tag, writes `SHA256SUMS`,
   attests build provenance for every file, attaches them with the installers, and publishes the
   release.

Every pull request also runs the full release build as a dry run, so a release can't fail on a
build problem that CI didn't see. The macOS legs of that dry run (and the macOS tests) are best
effort: they run, but they don't block a merge, because GitHub Free shares a few macOS runners
across the organization. The release itself still builds all five targets, and fails rather than
publish a release without the macOS binaries.

**Why release-plz:** it is made for Rust. It reads versions through Cargo's own metadata, updates
`Cargo.toml` and `Cargo.lock` in the release PR, writes the changelog with git-cliff, has a
git-only mode for a crate that is not on crates.io, and can run cargo-semver-checks if we ever
publish a library. release-please also supports Rust, but it is a general-purpose tool configured
through its own manifest files, and it adds nothing we need here. The binaries are built by our own job matrix (shared with other
getauthproxy repositories through reusable workflows in
[getauthproxy/.github](https://github.com/getauthproxy/.github)) rather than cargo-dist: the
matrix is about a hundred lines we control, builds static musl binaries without extra tooling, and
attests and publishes in the same run that release-plz tags. cargo-dist would generate its own
release workflow, triggered by a tag push, which a tag created with the default `GITHUB_TOKEN`
does not start.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the organization's
[contribution guide](https://github.com/getauthproxy/.github/blob/main/CONTRIBUTING.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).

The AuthProxy name and logo are not covered by this license; see [TRADEMARKS.md](TRADEMARKS.md).
