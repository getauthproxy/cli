# authproxy CLI: build and test helpers.
# TLS is pure Rust (rustls + ring) with CA roots embedded; no curl, no OpenSSL.

TARGET ?= x86_64-unknown-linux-musl

.PHONY: build build-static test test-live fmt fmt-check clippy check run clean

## Native release binary (links only the OS libc).
build:
	cargo build --release --locked

## Fully static Linux binary: no system packages at all.
## Needs the musl target and a C toolchain for `ring` (see CONTRIBUTING.md).
build-static:
	rustup target add $(TARGET)
	cargo build --release --locked --target $(TARGET)
	@echo "built: target/$(TARGET)/release/authproxy"

## Unit tests (no network).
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

## What CI runs (except the cross-platform matrix and the secret scan).
check: fmt-check clippy test

run:
	cargo run --release -- $(ARGS)

clean:
	cargo clean
