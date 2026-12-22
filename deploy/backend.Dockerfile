# syntax=docker/dockerfile:1.7
# Backend image: api, worker, scanctl, scan-broker and css-egress in one minimal runtime image.
# Build from the repository root:  docker build -f deploy/backend.Dockerfile -t css-backend .

ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7
ARG RUNTIME_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${RUST_IMAGE} AS build
# Must match rust-toolchain.toml. The env var makes rustup use the toolchain baked into the base
# image instead of trying to download components during the build.
ENV RUSTUP_TOOLCHAIN=1.99.1 \
    CARGO_TERM_COLOR=never
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY migrations ./migrations
# The check packs and the base semgrep rules are embedded into app-core at build time
# (crates/core/build.rs, docs/design/stage2.md § 36.9).
COPY packs ./packs
COPY analysers/semgrep ./analysers/semgrep
# --locked: the committed Cargo.lock is the source of truth (docs/adr/0010).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p api -p worker -p cli -p broker \
 && mkdir -p /out \
 && cp target/release/api target/release/worker target/release/scanctl \
       target/release/scan-broker target/release/css-egress /out/

FROM ${RUNTIME_IMAGE} AS runtime
# git: the worker clones the scanned repository (docs/design/stage2.md § 7.6); the version is
# the one of the pinned Debian release.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/css /var/lib/css/scratch
COPY --from=build /out/api /out/worker /out/scanctl /out/scan-broker /out/css-egress /usr/local/bin/
# scan-broker: the sandbox image allow-list and the bundled semgrep rules (copied into each
# scan volume; analysers/semgrep is work package WP11's rule set).
COPY deploy/scan/images.toml /etc/css/images.toml
COPY analysers/semgrep /etc/css/semgrep-rules
# The rule files of the check packs (docs/design/stage2.md § 36.9) ship next to the base rules,
# one directory per pack: /etc/css/semgrep-rules/packs/<pack-id>/<lang>.yaml. The broker copies
# every yaml file below the rules directory into each scan, so every pack rule runs; the worker
# keeps their hits only for a targeted scan whose pack applies. Manifests, notices and the rule
# test cases are not shipped.
RUN --mount=type=bind,from=build,source=/src/packs,target=/tmp/packs \
    set -eu; \
    for f in /tmp/packs/*/rules/*.yaml; do \
      [ -e "$f" ] || continue; \
      pack="$(basename "$(dirname "$(dirname "$f")")")"; \
      install -D -m 0644 "$f" "/etc/css/semgrep-rules/packs/$pack/$(basename "$f")"; \
    done
USER 10001:10001
# No secrets are baked in: everything comes from the environment or mounted files at run time.
ENV LOG_FORMAT=json
EXPOSE 8080
CMD ["api"]
