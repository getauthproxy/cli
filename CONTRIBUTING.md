# Contributing

Thanks for your interest in the `authproxy` CLI. Issues and pull requests are welcome.

## Ground rules

- **No new dependencies without a strong reason.** The CLI is hand-written on the Rust standard
  library; the only crates are the TLS stack (`rustls` with `ring`, `webpki-roots`). Discuss a new
  crate in an issue first.
- **No `unsafe`.** The crate sets `unsafe_code = "forbid"`.
- **No per-route code.** Commands are generated from the server's OpenAPI manifest. If a feature
  needs knowledge of one specific API route, it belongs in the API, not in the CLI.
- **Security invariants stay intact:** the bearer only goes to the configured origin, in a header;
  no redirects are followed; tokens are never printed; TLS validation cannot be turned off.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and pull
  request titles (`feat: …`, `fix: …`, `docs: …`).

## Development

You need a stable Rust toolchain (1.80 or newer).

```bash
make test        # unit tests, no network
make clippy      # cargo clippy --all-targets -- -D warnings
make fmt         # cargo fmt
make build       # release build for this machine
```

`make test-live` also runs one smoke test against production (`dash.authproxy.app`, expecting an
unauthenticated 401 challenge).

To try the CLI against a local or self-run AuthProxy, see "Pointing the CLI at another server" in
the README.

### Static Linux builds

```bash
make build-static TARGET=x86_64-unknown-linux-musl    # or aarch64-unknown-linux-musl
```

`musl` targets link statically by default. `ring` needs a C compiler for the target: on Linux
install `musl-tools`; from macOS use a musl cross toolchain or [`cross`](https://github.com/cross-rs/cross).

## CI and releases

- **CI** (`.github/workflows/ci.yml`) runs on every push and pull request: `cargo fmt --check`,
  `clippy -D warnings`, tests on Linux, macOS and Windows, a static musl build, and a TruffleHog
  secret scan of the whole history.
- **Releases** (`.github/workflows/release.yml`) run on a `v*` tag that matches the version in
  `Cargo.toml`. They build the five release binaries, write `SHA256SUMS`, attest build provenance,
  create the GitHub release, and publish the multi-arch image `ghcr.io/getauthproxy/authproxy`
  with provenance and SBOM attestations. Running the workflow by hand
  (`workflow_dispatch`) is a dry run that builds everything and publishes nothing.
- Dependencies, GitHub Actions and the base image digest are kept current by Renovate
  (`renovate.json`).

To cut a release: bump `version` in `Cargo.toml` (and `Cargo.lock`), merge, then tag
`vX.Y.Z` on `main` and push the tag.

## Tunnel protocol test vectors (upcoming)

The `authproxy tunnel` connector is not here yet. When it lands, its wire protocol
(`authproxy-tunnel.v1`) will be tested against shared vectors that AuthProxy's server-side
implementation also runs: JSON files (frames, headers, tables, scenarios and so on) maintained in
AuthProxy's private service repository.

They will be **vendored** here, not fetched at build or test time:

- a copy under `tests/vectors/tunnel/`, read by `cargo test`;
- a `SOURCE` file next to them recording the upstream commit they were copied from;
- a sync script, run by maintainers with access to the service repository, that copies the
  vectors, updates `SOURCE`, and is reviewed like any other change. Vectors are protocol data
  only, checked before each sync for anything that is not.

A protocol change therefore lands in the service repository first, and the vectors reach this
repository in a pull request that also updates the Rust code.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License, Version 2.0](LICENSE), like the rest of the project (see section 5 of the
license).
