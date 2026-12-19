# syntax=docker/dockerfile:1.7
# Frontend image: builds the NSH web bundle (frontend/README.md, frontend/scripts/build-web.sh)
# and serves it with Caddy. Build from the repository root:
#   docker build -f deploy/frontend.Dockerfile -t css-frontend .

ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7
ARG SERVE_IMAGE=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

FROM ${RUST_IMAGE} AS build
ENV RUSTUP_TOOLCHAIN=1.99.1 \
    CARGO_TERM_COLOR=never
# NSH 0.10.1 is a user-approved exception to the 7-day rule (docs/adr/0010). wasm-bindgen-cli
# must equal the wasm-bindgen crate in frontend/Cargo.lock: it is read from there below.
ARG NSH_VERSION=0.10.1
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates clang \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add wasm32-unknown-unknown \
 && rustup component add llvm-tools
WORKDIR /src/frontend
COPY frontend/Cargo.lock ./Cargo.lock
# Tools are installed with their published lockfiles into ./.tools (never curl | sh).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    WBG="$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/[^0-9.]/, "", $0); print; exit}' Cargo.lock)" \
 && test -n "$WBG" \
 && echo "wasm-bindgen-cli $WBG, nsh-cli $NSH_VERSION" \
 && cargo install nsh-cli --version "=$NSH_VERSION" --locked --root .tools \
 && cargo install wasm-bindgen-cli --version "=$WBG" --locked --root .tools
# The app depends on ../crates/api-types, which inherits from the root workspace manifest, so the
# workspace (manifest and crates) must be present next to frontend/.
COPY Cargo.toml /src/Cargo.toml
COPY crates /src/crates
# Only the app's own inputs, named one by one: the development mock server (frontend/mock-server)
# and the e2e scripts with their mock-only test hooks never enter the build context's image
# layers, whatever .dockerignore says. .crate-dates.json (cached publication dates for the 7-day
# check) is optional, hence the pattern.
COPY frontend/Cargo.toml frontend/nsh.json frontend/nsh-runner.Cargo.lock ./
COPY frontend/src ./src
COPY frontend/scripts/build-web.sh frontend/scripts/check-lock-age.py frontend/scripts/.crate-dates.jso[n] ./scripts/
COPY frontend/scripts/locked-cargo ./scripts/locked-cargo
# Afterwards, the shipped bundle must not know the mock's hooks or name (defence in depth).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/frontend/target \
    test ! -e mock-server \
 && ./scripts/build-web.sh \
 && cp -r .nsh/out/CodeSecurityScan /bundle \
 && if grep -rl -e "__mock" -e "css-mock-server" /bundle; then echo "mock code in the bundle" >&2; exit 1; fi

FROM ${SERVE_IMAGE} AS runtime
COPY deploy/frontend/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /bundle /srv
# Non-root; the config disables the admin API and ACME, so Caddy writes no state.
USER 10001:10001
EXPOSE 8080
