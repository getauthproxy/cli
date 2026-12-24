# authproxy CLI: build and test helpers.
# TLS is pure Rust (rustls + ring) with CA roots embedded; no curl, no OpenSSL in the binary.

TARGET ?= x86_64-unknown-linux-musl

.PHONY: build build-static test test-live fmt fmt-check clippy deny msrv check run clean

## Native release binary (links only the OS libc).
build:
	cargo build --release --locked

## Fully static Linux binary: no system packages at all.
## Needs the musl target and a C toolchain for `ring` (see CONTRIBUTING.md).
build-static:
	rustup target add $(TARGET)
	cargo build --release --locked --target $(TARGET)
	@echo "built: target/$(TARGET)/release/authproxy"

## Unit and end-to-end tests (no network; the TLS trust tests need the openssl command on Linux).
test:
	cargo test --locked

## Unit tests + the live TLS smoke test (hits production, expects a 401 challenge).
test-live:
	cargo test --locked
	cargo test --locked --release -- --ignored live_tls_smoke --nocapture

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

clippy:
	cargo clippy --all-targets --locked -- -D warnings

## Licenses, advisories, bans and sources (needs cargo-deny).
deny:
	cargo deny --locked check

## Tests on the minimum supported Rust version (rust-version in Cargo.toml).
MSRV := $(shell sed -n 's/^rust-version = "\(.*\)"$$/\1/p' Cargo.toml)
msrv:
	rustup toolchain install $(MSRV) --profile minimal
	cargo +$(MSRV) test --locked

## The core of what CI runs (CI adds the OS matrix, MSRV, deny, release build and secret scan).
check: fmt-check clippy test

run:
	cargo run --release -- $(ARGS)

clean:
	cargo clean
