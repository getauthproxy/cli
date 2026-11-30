# Benchmarks

The CLI was first written in TypeScript (Node) and rewritten in Rust in November 2026. The Rust
build was checked for identical behaviour against the original (same output, same exit codes,
same commands and flags across a differential suite) and measured against it.

Measured 2026-11-23 on macOS (Apple silicon), Node v24, rustc 1.96, `--release` build. Both CLIs
ran with the same arguments and environment against the same local mock server (the
`AUTHPROXY_AS_BASE` / `AUTHPROXY_API_BASE` / `AUTHPROXY_RESOURCE` overrides).

## Speed (50 runs each, mean)

| Scenario | TypeScript (Node) | Rust | Speedup |
|----------|------------------:|-----:|--------:|
| Startup: `authproxy --version` | 30.6 ms | **3.0 ms** | ~10× |
| Full run: `sites list --org acme` (against the mock) | 61.6 ms | **4.8 ms** | ~13× |

## Peak memory (max resident set size)

| Scenario | TypeScript (Node) | Rust | Reduction |
|----------|------------------:|-----:|----------:|
| `authproxy --version` | 47.4 MB | **2.2 MB** | ~21× |
| `sites list --org acme` | 60.3 MB | **2.6 MB** | ~23× |

## Size

| Artifact | Size | Notes |
|----------|-----:|-------|
| Rust binary (native) | **1.1 MB** | one file; TLS and CA roots embedded, no curl or OpenSSL |
| Node runtime | 110.5 MB | needed to run the TypeScript CLI |

The static Linux build is a single self-contained ELF with no runtime dependencies.
