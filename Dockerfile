# syntax=docker/dockerfile:1
#
# Packages the prebuilt static musl binary; it does not compile anything. The release workflow
# builds `authproxy` for each Linux arch first and stages it at dist/<os>/<arch>/authproxy, so a
# multi-arch build needs no emulation. To build locally:
#
#   cargo build --release --target x86_64-unknown-linux-musl
#   mkdir -p dist/linux/amd64 && cp target/x86_64-unknown-linux-musl/release/authproxy LICENSE NOTICE dist/linux/amd64/
#   python3 scripts/third_party_licenses.py x86_64-unknown-linux-musl dist/linux/amd64/THIRD-PARTY-LICENSES.txt
#   docker buildx build --platform linux/amd64 -t authproxy:dev --load .
#
# distroless static (nonroot): no shell, no package manager; uid/gid 65532 with a writable
# HOME (/home/nonroot), where `authproxy` keeps ~/.config/authproxy. The CLI embeds its own
# CA roots, so the image's CA bundle is not used.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG TARGETPLATFORM
COPY --chmod=0755 dist/${TARGETPLATFORM}/authproxy /usr/local/bin/authproxy
COPY --chmod=0644 dist/${TARGETPLATFORM}/LICENSE dist/${TARGETPLATFORM}/NOTICE dist/${TARGETPLATFORM}/THIRD-PARTY-LICENSES.txt /usr/share/doc/authproxy/

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/authproxy"]
CMD ["help"]
