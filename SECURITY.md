# Security policy

## Reporting a vulnerability

Please report security issues privately, by email to **hello@authproxy.app**, with "Security" in
the subject. Do not open a public issue, pull request or discussion for a vulnerability.

Include what you can of:

- the affected version (`authproxy --version`) and platform;
- what an attacker can do, and the steps to reproduce it;
- any proof of concept, logs or suggested fix.

We will acknowledge your report, keep you updated while we work on a fix, and credit you in the
release notes if you wish.

This policy covers the code in this repository: the `authproxy` CLI, its release binaries and its
container image. For issues in the AuthProxy service itself (`authproxy.app`,
`dash.authproxy.app`, `*.on.authproxy.app`), use the same address.

## Supported versions

Fixes go into the latest release. Please upgrade before reporting.

## Verifying what you run

Release archives and the container image carry signed build-provenance attestations, created by
this repository's release workflow. See the README for `gh attestation verify` commands.
