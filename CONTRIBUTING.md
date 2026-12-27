# Contributing to the authproxy CLI

Thanks for your interest. The organization-wide rules (Conventional Commit pull request titles,
squash merges, the Code of Conduct, licensing of contributions, security reports) are in
[getauthproxy/.github](https://github.com/getauthproxy/.github/blob/main/CONTRIBUTING.md). This
file covers this repository.

## Ground rules

- **No new dependencies without a strong reason.** The CLI is hand-written on the Rust standard
  library; the only crates are the TLS stack (`rustls` with `ring`, `webpki-roots`, and `rustls-native-certs` for the
  system's trust store; `ring` is also used directly for SHA-256 in `authproxy update`) and `ctrlc`. Discuss a new
  crate in an issue first. `deny.toml` bans OpenSSL, native-tls and aws-lc outright.
- **No `unsafe`.** The crate sets `unsafe_code = "forbid"`.
- **No per-route code.** Commands are generated from the server's OpenAPI manifest. If a feature
  needs knowledge of one specific API route, it belongs in the API, not in the CLI.
- **Security invariants stay intact:** the bearer only goes to the configured origin, in a header;
  no redirects are followed on API calls (`authproxy update` follows them only between GitHub's release hosts,
  with no token); tokens are never printed; TLS validation cannot be turned off; `authproxy update` trusts the
  built-in CA roots only.

## Development

You need Rust 1.89 or newer (the MSRV, checked in CI) and, for `make deny`,
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny).

```bash
make check       # fmt --check, clippy -D warnings, tests
make test        # unit and end-to-end tests, no network (on Linux they need the openssl command)
make deny        # licenses, advisories, bans, sources
make msrv        # tests on the MSRV toolchain (rustup installs it)
make build       # release build for this machine
```

`make test-live` also runs one smoke test against production (`dash.authproxy.app`, expecting an
unauthenticated 401 challenge).

To try the CLI against a local AuthProxy, see "Pointing the CLI at another server" in the README.

### Static Linux builds

```bash
make build-static TARGET=x86_64-unknown-linux-musl    # or aarch64-unknown-linux-musl
```

`musl` targets link statically by default. `ring` needs a C compiler for the target: on Linux
install `musl-tools`; from macOS use a musl cross toolchain or [`cross`](https://github.com/cross-rs/cross).

## CI

On every pull request (`.github/workflows/`):

- `ci.yml`: fmt, clippy `-D warnings`, tests on Linux/macOS/Windows, the MSRV, cargo-deny, a
  static musl build, the system trust store on each OS (a throwaway CA is installed on the runner), a TruffleHog secret scan of the whole history, the release build for all five
  targets as a dry run, and the installers run against that dry-run release. The macOS jobs are
  best effort and not required (GitHub Free shares a few macOS runners across the organization),
  so a queued macOS runner never blocks a merge; the release build itself still requires them;
- `pr-title.yml`: the title is a Conventional Commit.

Most jobs are reusable workflows from
[getauthproxy/.github](https://github.com/getauthproxy/.github), pinned by commit SHA.
`scorecard.yml` runs OpenSSF Scorecard on `main`. Renovate keeps dependencies, action pins and
images current (preset in getauthproxy/.github).

## Releases

Don't bump the version or edit `CHANGELOG.md` yourself: release-plz does it in the release pull
request, from the Conventional Commit titles (see "Releases" in the README).

A release is published only once CI's `installer (macos-15)` job has passed on its commit. GitHub may have no macOS machine in
time, or a later push to `main` may cancel that CI run: the release run then stops, with the tag and a draft release. To finish it:

1. Run the CI workflow on the tag (`gh workflow run ci.yml --ref vX.Y.Z`), and its failed jobs again until `installer (macos-15)` passes.
   Not the old run on `main`: it and the current one would cancel each other.
2. In the release run, choose **Re-run failed jobs**, within 7 days: the binaries it built are kept no longer. Not "Re-run all jobs": the tag
   exists by then, so that run would publish nothing and still be green.

Version bumps here, including while the version is `0.x` (`features_always_increment_minor` in
`release-plz.toml`):

- `fix:` / `perf:` → patch (`0.2.0` → `0.2.1`);
- `feat:` → minor (`0.2.1` → `0.3.0`);
- a breaking change (`!`) → minor while at `0.x`, major from `1.0`.
