# authproxy CLI

The command-line client for [AuthProxy](https://authproxy.app), the edge authentication proxy
that adds Google, GitHub, Microsoft or OIDC sign-in in front of any backend without changing its
code.

`authproxy` drives the AuthProxy control plane from a terminal or a script: sites, access
policies, identity providers, service accounts, MCP servers, logs and more. It holds **no
hand-maintained command list**. After you sign in, it fetches the deployed OpenAPI manifest
(`https://dash.authproxy.app/api/_manifest`) and builds its commands from it at runtime, so a new
API operation becomes a command without a CLI release.

Product documentation: **<https://authproxy.app/docs>**.

## Install

### Release binaries

Each [release](https://github.com/getauthproxy/cli/releases) has an archive per platform, a
`SHA256SUMS` file, and a signed build-provenance attestation.

| Platform | Archive |
|----------|---------|
| Linux x86_64 (static, musl) | `authproxy-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, musl) | `authproxy-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `authproxy-<version>-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `authproxy-<version>-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `authproxy-<version>-x86_64-pc-windows-msvc.zip` |

```bash
VERSION=0.1.0
TARGET=x86_64-unknown-linux-musl
curl -fsSLO "https://github.com/getauthproxy/cli/releases/download/v${VERSION}/authproxy-${VERSION}-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/getauthproxy/cli/releases/download/v${VERSION}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "authproxy-${VERSION}-${TARGET}.tar.gz"
sudo install "authproxy-${VERSION}-${TARGET}/authproxy" /usr/local/bin/
```

On macOS, check with `shasum -a 256 --check --ignore-missing SHA256SUMS`.

To check that an archive was built by this repository's release workflow:

```bash
gh attestation verify "authproxy-${VERSION}-${TARGET}.tar.gz" --repo getauthproxy/cli
```

### Container image

A multi-arch image (linux/amd64, linux/arm64) is published to
`ghcr.io/getauthproxy/authproxy` on every release; `latest` follows the newest stable release. It
is built on `distroless/static` (no shell), runs as a non-root user (uid 65532), and carries
provenance and SBOM attestations.

```bash
docker run --rm ghcr.io/getauthproxy/authproxy:latest --version
```

To keep a signed-in session between runs, mount a named volume at the image user's home
(`/home/nonroot`, owned by uid 65532, so a new volume gets the same owner):

```bash
docker volume create authproxy-home
docker run --rm -it -v authproxy-home:/home/nonroot \
  ghcr.io/getauthproxy/authproxy:latest login
docker run --rm -v authproxy-home:/home/nonroot \
  ghcr.io/getauthproxy/authproxy:latest sites list --org acme
```

A bind mount must be a directory writable by uid 65532.

To check the image's provenance:

```bash
gh attestation verify oci://ghcr.io/getauthproxy/authproxy:latest --repo getauthproxy/cli
```

### From source

With a Rust toolchain (1.80 or newer):

```bash
cargo install --locked --git https://github.com/getauthproxy/cli authproxy
```

The CLI is not on crates.io yet.

## Usage

```bash
authproxy login                      # sign in (OAuth device grant, in your browser)
authproxy sites list --org acme      # read commands
authproxy sites create --org acme --name Blog --slug blog --backend-url https://blog.internal
authproxy logout                     # revoke and forget the session
```

Commands and flags come from the manifest. Discover them with:

```bash
authproxy help                       # every command (when signed in)
authproxy sites create --help        # flags for one command
```

### Global flags

| Flag | Meaning |
|------|---------|
| `--json` | Print the raw JSON response. |
| `--verbose` | Log requests to stderr (tokens are always redacted). |
| `--version` | Print the CLI version. |
| `--staging` | Target AuthProxy's staging environment instead of production (used to develop AuthProxy itself). |

### Exit codes

`0` success · `1` generic error · `2` usage error · `3` OAuth or permission error (for example, a
write command with a read-only token) · `4` sign in again.

### Files

The session lives in `~/.config/authproxy/credentials.json` (`$XDG_CONFIG_HOME` is honoured;
`%APPDATA%\authproxy` on Windows). `AUTHPROXY_CONFIG_DIR` overrides the directory.

## Always-on tunnel connector (coming with the tunnel release)

AuthProxy Tunnel will put a backend on a laptop, a LAN or a container network behind AuthProxy
with no inbound port, through an outbound connection that this CLI holds open. The `authproxy
tunnel` command is not in this release yet. When it ships, the container image above becomes the
way to run an always-on connector, with the tunnel key passed in the `AUTHPROXY_TUNNEL_KEY`
environment variable (never on the command line), and this section will document the exact
`docker run` and Compose setup.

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

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).

The AuthProxy name and logo are not covered by this license; see [TRADEMARKS.md](TRADEMARKS.md).
