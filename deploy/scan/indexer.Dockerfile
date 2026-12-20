# syntax=docker/dockerfile:1.7
# Sandbox image of the code indexer (docs/design/stage2.md § 7.3, § 8.1): the static css-indexer
# binary of the workspace (crates/indexer, work package WP4) on an empty base. No shell, no
# package manager, nothing but the binary: the broker runs it as uid 10001 with a read-only root,
# no network and the scan volume read-only at /work.
# Build from the repository root (docker compose builds it as the `indexer-image` service):
#   docker build -f deploy/scan/indexer.Dockerfile -t code-security-scan/indexer:local .

# Same pinned toolchain image as deploy/backend.Dockerfile (ADR 0010).
ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7

FROM ${RUST_IMAGE} AS build
ENV RUSTUP_TOOLCHAIN=1.99.1 \
    CARGO_TERM_COLOR=never
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY migrations ./migrations
# Statically linked against glibc (the indexer does no name lookups, so glibc's static
# restrictions do not apply), built for the host triple so build scripts stay dynamic.
# --locked: the committed Cargo.lock is the source of truth (ADR 0010).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=css-indexer-target \
    target="$(rustc -vV | sed -n 's/^host: //p')" \
 && RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked -p indexer --bin css-indexer --target "$target" \
 && mkdir -p /out \
 && cp "target/$target/release/css-indexer" /out/css-indexer \
 && { ldd /out/css-indexer 2>&1 || true; } | grep -Eq "not a dynamic executable|statically linked"

FROM scratch
COPY --from=build /out/css-indexer /css-indexer
USER 10001:10001
ENTRYPOINT ["/css-indexer"]
CMD ["/work/src"]
