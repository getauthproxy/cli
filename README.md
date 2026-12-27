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
> (`authproxy-connector`), with its own repository
> ([getauthproxy/connector](https://github.com/getauthproxy/connector)), releases and container
> image. Install it with `brew install getauthproxy/tap/authproxy-connector` or as described in
> [its documentation](https://authproxy.app/docs/connector).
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

Each [release](https://github.com/getauthproxy/cli/releases) has an archive per platform (and the
bare binary, which `authproxy update` uses), a `SHA256SUMS` file, and a signed build-provenance attestation for every file.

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

With Rust 1.89 or newer:

```bash
cargo install --locked --git https://github.com/getauthproxy/cli authproxy
```

The CLI is not on crates.io.

### Updating

```bash
authproxy update           # asks first; --yes to skip the question, --check to only look
```

It updates the CLI, and the connector (`authproxy-connector`) when it is on your `PATH`, the way each was
installed:

| Installed with | `authproxy update` |
|---|---|
| Homebrew | runs `brew upgrade getauthproxy/tap/authproxy` (prints it first) |
| `cargo install` | runs `cargo install --locked --force --git … --tag vX.Y.Z authproxy` |
| The installer script, a release binary | downloads the new release binary from GitHub, checks it against the release's `SHA256SUMS`, checks that it runs, then replaces the old one in place (on Windows the old `.exe` is renamed to `authproxy.exe.old` and removed on the next run) |
| A package manager, the container image, a directory you can't write | changes nothing and tells you what to run |

`authproxy update --check` exits `0` when everything is up to date and `10` when an update exists.

**Update notice.** The AuthProxy API tells the CLI which release is current (`X-AuthProxy-CLI-Latest` and
`-Minimum` headers). When yours is older, the CLI says so on stderr at the end of a command, at most once a
day. It never does in `--json` output, when stderr isn't a terminal, or in CI. `AUTHPROXY_NO_UPDATE_NOTICE=1`
turns it off. The CLI makes no request of its own for this, and contacts GitHub only when you run
`authproxy update`.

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

**Emptying a field.** An empty value empties it: `--description ""` for a text, `--emails ""` for a list. To remove a value
altogether (no limit, any host, the default), use `null`. The help shows which flags take it:

```bash
authproxy rate-limit-policies update --org acme --policy team --requests-per-hour null
```

For a number, `""` does the same. For a text or a list, empty and `null` can mean different things: the flag's description says so.

**Objects.** A flag whose help says `<json>` takes JSON: the text itself, `@file.json` to read a file, or `-` for standard
input. The help lists the keys and shows an example.

```bash
authproxy access-policies create --org acme --name Team --rules '{"domains":["acme.com"]}'
authproxy sites update-path-rules --org acme --slug blog --rules @path-rules.json
```

PowerShell and `cmd.exe` treat quotes differently: a file is the simplest there. `@file` is read only for these flags, and only
from your command line.

When the API refuses a request, the error names each flag and the reason.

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

**Operator access (AuthProxy staff).** The CLI never asks for it: an AuthProxy operator account opts in on the
approval page. `authproxy status` then says `Operator access: yes`, and `--org <slug>` reads any customer organization
read-only (a write answers that the organization is read-only).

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
| `--profile <name>` | Use a named sign-in (`authproxy login --profile <name>`), for several accounts or orgs. Also `AUTHPROXY_PROFILE`. Not yet for `share` and `tunnel` (the connector reads the default sign-in only). |

### Tokens for other tools: `authproxy auth print-access-token`

Tools that call AuthProxy as you (the Terraform provider, scripts) get a token from your sign-in instead of
storing one, like `gcloud auth print-access-token`:

```sh
authproxy auth print-access-token                  # the bare access token
authproxy auth print-access-token --format json    # {accessToken, expiresAt, scope, apiBase, ...}
authproxy auth print-access-token --profile work --staging
```

It refreshes the token when needed and never asks a question: without a sign-in it exits `4`. Refreshes
run under a lock (`credentials.lock`), so several commands at once never spend the same refresh token
(AuthProxy revokes the whole sign-in when one is reused).

Without `--json`, an answer is printed for a person: values, tables, and after a change what was changed. A
one-time credential is always shown. What is left out is named in a note on stderr. This output may change
between versions: scripts should use `--json`.

Help and other human output is plain text when stdout is not a terminal or `NO_COLOR` is set,
and wraps to the terminal width (`COLUMNS` overrides it).

### Share an app on this machine: `authproxy share`

```bash
authproxy share 3000 --allow alice@client.com,@myteam.com
```

```
✓ Shared myapp → https://myapp-x7k.on.authproxy.app
  Who can sign in: you (sam@example.com), alice@client.com, anyone @myteam.com
  Ctrl-C stops the tunnel; the URL stays yours.
```

`share` serves `http://localhost:<port>` at a stable https URL that only you can open, plus the people and domains
you allow, each with a verified Google, GitHub or Microsoft sign-in. It creates (or reuses) **your** tunnel site for
this project, named after the current directory, then runs the connector (`authproxy-connector`, which must be on
your `PATH`) until Ctrl-C. The site, its URL and its access log stay after Ctrl-C.

| Flag | Meaning |
|---|---|
| `--allow <list>` | Emails and `@domains` to **add** (comma-separated, repeatable). `*` and public mail domains (`@gmail.com`) are refused: name the people |
| `--reset-allow` | The list becomes you + this run's `--allow` |
| `--name <name>` | The project name (default: the current directory's name) |
| `--org <org>` | The organization (default: your only one; asked in a terminal when you have several) |
| `--to <url>` | Another local target, such as `https://localhost:8443` |
| `--rm` | On exit, delete the site this run created (owners and admins), else turn it off |
| `--mcp` | Share an [MCP server](#share-an-mcp-server) |
| `--quiet`, `--takeover` | Passed to the connector |
| `--no-open` | Don't offer to open the URL in your browser once the tunnel is up |
| `-- <options>` | Passed to the connector unchanged, e.g. `-- --host-header preserve` |

```bash
authproxy share list           # your shares in the organization
authproxy share stop <name>    # turn one off (nothing is deleted)
authproxy share rm <name>      # delete it (owners and admins)
```

Like `authproxy tunnel`, `share` gives the connector no credential: the connector uses its own login or reads this
CLI's session. Without `--rm` (and the browser offer), `authproxy` hands over to the connector as `authproxy tunnel`
does. With them, the connector runs as a child: Ctrl-C, SIGTERM and SIGHUP to `authproxy` are forwarded to it once each, it
stops cleanly, and `--rm` runs afterwards (a Ctrl-C during `--rm` stops `authproxy` with status 130). `--rm` deletes only a site this run created; a site that already existed
is turned off instead. `share list | stop | rm` act only when AuthProxy confirms the list is yours alone. `share` exits with the connector's exit code, or `127` when the connector
is not installed (the site is shared anyway, and the exact command to run is printed).

#### Share an MCP server

```bash
authproxy share --mcp -- npx -y @modelcontextprotocol/server-filesystem ~/notes   # a program that speaks stdio
authproxy share 3000 --mcp                                                        # a server that speaks HTTP
```

```
✓ Shared notes-mcp → https://notes-mcp-x7k.on.authproxy.app/mcp
  Who can sign in: you (sam@example.com)
  Add this address to your MCP client, as a remote server (some call it a custom connector).
  ⚠ Whoever can sign in can use every tool of this program. It runs as you, on this computer, with your files.
```

`--mcp` makes a site of type MCP, which MCP clients sign in to with OAuth. The project name is the directory's name plus
`-mcp`, so a project can share its app too; use `--name` for a second MCP server from the same directory. A share that
already exists with another type is refused, never changed.

With a program after `--`, the connector starts one per MCP session and stops it with the connector. The program
comes from your command line only and isn't sent to AuthProxy. It gets your environment, without the `AUTHPROXY_*`
variables, and can't see who is calling. Limit what it can do with its own options (a directory, read-only…). How
sessions, crashes and limits work, and `--mcp-new` for apps that speak only MCP 2026-07-28, is in the
[connector's README](https://github.com/getauthproxy/connector#--mcp-an-mcp-server-that-speaks-stdio). An older
connector is refused before anything is created: `authproxy update` updates both.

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
- `authproxy tunnel` stays as it is. To share a local app with named people, use `authproxy share` (above).

### Exit codes

`0` success · `1` generic error · `2` usage error (including an unknown command) · `3` OAuth or permission error (for example, a
write command with a read-only token) · `4` sign in first (not signed in, or the session expired) · `5` temporary failure while
refreshing the sign-in (retry) · `127` `authproxy tunnel` or `authproxy share` could not
find the connector (otherwise both exit with the connector's own code) · `10` `authproxy update --check` found an update.

### Networks with an HTTP proxy

When the way out is an HTTP proxy, name it in `HTTPS_PROXY`:

```bash
HTTPS_PROXY=http://proxy.example.com:3128 authproxy login
```

- The first of `https_proxy`, `HTTPS_PROXY`, `all_proxy` and `ALL_PROXY` that is set is used, for sign-in, API calls
  and `authproxy update`.
- The value is `http://host:port` (`http://` can be left out, and the port is 80 by default). A user name and password go before
  the host, as `user:password@`, with special characters percent-encoded (`@` is `%40`). Only `http://` proxies and
  Basic sign-in are supported: not `https://` or SOCKS proxies, nor NTLM or Kerberos.
- A value that can't be used is ignored: `authproxy` warns, without showing it, and connects directly.
- `NO_PROXY` (or `no_proxy`, read first) lists the hosts to reach directly, separated by commas or spaces. A name covers its subdomains, `name:port`
  that port only, and `*` everything. Address ranges (`10.0.0.0/8`) are not supported.
- `localhost` and loopback addresses never go through the proxy.
- `HTTP_PROXY` isn't read, because everything `authproxy` connects to is HTTPS, and neither are the proxy settings of Windows or macOS.
- `authproxy share` and `authproxy tunnel` also need the connector to use the proxy: `authproxy-connector` 0.5.0 or later does, with the same variables.

> **If you already have one of these variables set:** versions up to 0.9.0 ignored it and connected directly. If `authproxy` can't connect any more
> and this computer doesn't need the proxy, unset the variable, or set `NO_PROXY=authproxy.app,github.com,githubusercontent.com`.

The proxy learns which host `authproxy` connects to, and its version (`User-Agent: authproxy-cli/<version>`). TLS runs end to
end through it, so it can't read the traffic. The exception is a proxy that inspects HTTPS and whose CA this computer trusts: it can read
everything, your AuthProxy tokens included.

### Networks that inspect HTTPS (company proxies)

Some company networks, and some antivirus programs, decrypt HTTPS and sign it again with their own certificate
authority (CA). `authproxy` works there when this computer trusts that CA:

1. The CA roots built into the binary (Mozilla's set) are always trusted, and tried first.
2. If they don't recognize the server's certificate, `authproxy` also accepts the operating system's trust store:
   the macOS keychain's trusted roots, the Windows "Trusted Root Certification Authorities" store, or the Linux
   distribution's CA bundle. Company-managed computers usually have the CA there already.
3. `SSL_CERT_FILE` (a PEM file) and `SSL_CERT_DIR` (directories of PEM files) replace the system's store in step 2:

```bash
SSL_CERT_FILE=/path/to/company-ca.pem authproxy login
```

> **What this means:** whoever controls a CA in that store can read and change what `authproxy` sends and receives
> through their proxy, **your AuthProxy tokens included**, as they can for every other program that uses the
> system's store. To refuse, set `AUTHPROXY_BUILTIN_CA_ONLY=1`: only the built-in roots are trusted, the system's
> store, `SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored, and `authproxy` stops with an error on such a network.

`authproxy update` always trusts the built-in roots only: a program and its checksums come over the same connection,
so such a proxy could replace both. On these networks, update with Homebrew or the installer.

There is no option to turn certificate verification off. This section is about `authproxy` itself; the connector is
a separate program with its own documentation.

### Files

The session lives in `~/.config/authproxy/credentials.json` (`$XDG_CONFIG_HOME` is honoured;
`%APPDATA%\authproxy` on Windows). `AUTHPROXY_CONFIG_DIR` overrides the directory. Named profiles live
in the same file (format version 2; the default profile stays where version 1 put it), and
`credentials.lock` next to it serializes refreshes. Other tools should call
`authproxy auth print-access-token` rather than read the file: its format is not a public interface. The last
manifest is cached next to it (`manifest-prod.json`): commands reuse it for five minutes (a command it
doesn't know makes the CLI read the list again), and help falls back to it when you are signed out or offline. `update-notice.json` remembers when the update notice was last shown.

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
- TLS certificates are always verified: against Mozilla's root set, embedded in the binary, then, if that is not
  enough, against the system's trust store or `SSL_CERT_FILE` / `SSL_CERT_DIR` too. A company's inspection proxy
  trusted there can read the traffic, tokens included; `AUTHPROXY_BUILTIN_CA_ONLY=1` refuses it (see
  [above](#networks-that-inspect-https-company-proxies)). No request byte is sent before the certificate is
  accepted, and there is no option to turn verification off.
- `authproxy update` sends no token anywhere. It downloads only over HTTPS from `github.com` and GitHub's
  release-asset hosts, following at most five redirects and only between those hosts. It replaces a binary only
  after the SHA-256 from the release's `SHA256SUMS` matches and the new binary prints the expected version. It
  never overwrites a Homebrew or cargo install (it runs their own command instead), never asks for `sudo`, and
  refuses a directory it can't write. It trusts the built-in CA roots only, never the system's store or
  `SSL_CERT_FILE`: a proxy that inspects HTTPS could otherwise replace both the binary and `SHA256SUMS`.

Report vulnerabilities privately, as described in the
[security policy](https://github.com/getauthproxy/cli/security/policy).

### What the CLI sends

The CLI has no telemetry: no analytics service, no usage pings, no identifier of its own. Besides the API calls you
ask for, the only thing it tells the AuthProxy server about itself is its `User-Agent` header:

```
authproxy-cli/0.7.0 (macos-aarch64; ci; agent)
```

- `authproxy-cli/<version>`: always sent (the server's firewall refuses requests without a real User-Agent, and the
  version tells AuthProxy which releases are still in use).
- `<os>-<arch>`: the platform the binary was built for (`linux-x86_64`, `macos-aarch64`, `windows-x86_64`, …).
- `ci`: present when the `CI` environment variable is set (to anything but empty, `0` or `false`).
- `agent`: present when the CLI runs under an AI coding agent, detected from the environment variables those agents
  set for the commands they run (`AI_AGENT`, `CLAUDECODE`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_SANDBOX`,
  `GEMINI_CLI`, `AUGMENT_AGENT`, `OPENCODE_CLIENT`; the list is in `src/config.rs`).

AuthProxy reads it into its product analytics as a closed set of values (the tool, its `major.minor` version, the
platform, `ci`, `agent`), never as the raw header; the
[privacy policy](https://authproxy.app/privacy) covers it. Set `DO_NOT_TRACK=1` (any value but empty, `0` or `false`) to send `authproxy-cli/<version>` alone.
`authproxy update` always sends `authproxy-cli/<version>` alone to GitHub.

### Pointing the CLI at another server

`AUTHPROXY_AS_BASE`, `AUTHPROXY_API_BASE` and `AUTHPROXY_RESOURCE` point the CLI at a
non-production AuthProxy (plain `http` is accepted on loopback only). This is the only way to send
the bearer to a host other than the built-in ones; the CLI prints a warning and refuses to reuse a
token issued for different origins.

## How it is built

Everything is hand-written on the Rust standard library (JSON, argument parsing, URL and form
encoding, the OAuth 2.1 device-grant flow, the OpenAPI-to-command generator, output, the
credential store and the HTTP/1.1 client) except TLS, SHA-256 and signals:

| Crate | Why |
|-------|-----|
| `rustls` (with the `ring` backend) | TLS 1.2 and 1.3 in pure Rust, static-musl friendly |
| `webpki-roots` | Mozilla's CA roots, compiled into the binary |
| `rustls-native-certs` | Reads the system's trust store and `SSL_CERT_FILE` / `SSL_CERT_DIR`, only when the built-in roots are not enough |
| `ring` | SHA-256 of a downloaded release in `authproxy update` (the same `ring` as above) |
| `ctrlc` | Ctrl-C and termination signals while `authproxy share` runs the connector |

There is no `curl` and no OpenSSL, and the system's trust store is optional, so the static Linux
binary depends on no system packages. The crate forbids `unsafe` code; the only `unsafe` is inside
its dependencies and the standard library.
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
   release once CI's macOS installer check has passed on that commit (if it hasn't: CONTRIBUTING.md).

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
