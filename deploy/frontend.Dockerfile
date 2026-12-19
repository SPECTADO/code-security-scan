# syntax=docker/dockerfile:1.7
# Frontend image: builds the React web UI in web/ (web/README.md, docs/frontend.md) with pnpm from
# the frozen lockfile and serves the static files with Caddy. Build from the repository root:
#   docker build -f deploy/frontend.Dockerfile -t css-frontend .

ARG NODE_IMAGE=node:26.14.0-alpine3.24@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f
ARG SERVE_IMAGE=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

FROM ${NODE_IMAGE} AS build
ENV CI=true \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
# pnpm itself: the exact version named in package.json "packageManager", fetched from the npm
# registry as a tarball and checked against the sha512 recorded there before it is installed
# (never curl | sh; no install scripts).
RUN set -eu \
 && pm="$(node -p "require('./package.json').packageManager")" \
 && ver="${pm#pnpm@}" && ver="${ver%%+*}" && want="${pm##*+sha512.}" \
 && test -n "$ver" && test "${#want}" -eq 128 \
 && cd /tmp \
 && npm pack --silent "pnpm@${ver}" > /dev/null \
 && echo "${want}  pnpm-${ver}.tgz" | sha512sum -c - \
 && npm install --global --ignore-scripts "./pnpm-${ver}.tgz" \
 && rm "pnpm-${ver}.tgz" \
 && pnpm --version \
 && chown node:node /src/web
# Dependencies are installed and the app is built as the image's unprivileged "node" user.
# pnpm-workspace.yaml enforces the 7-day release age, exact pins and the build-script allowlist
# (ADR 0010, ADR 0023); --frozen-lockfile fails on any drift from pnpm-lock.yaml.
USER node
RUN --mount=type=cache,target=/home/node/.cache/pnpm-store,uid=1000,gid=1000 \
    pnpm install --frozen-lockfile --store-dir /home/node/.cache/pnpm-store
# Only the app's own inputs, named one by one: the development mock (web/mock) and the browser
# e2e scripts (web/scripts) never enter the image, whatever .dockerignore says. tests/ is needed
# because the type check (tsc -b) covers it; nothing from it reaches dist/.
COPY --chown=node:node web/index.html web/vite.config.ts web/tsconfig.json ./
COPY --chown=node:node web/public ./public
COPY --chown=node:node web/src ./src
COPY --chown=node:node web/tests ./tests
# Afterwards, the shipped bundle must not contain the mock or its fake credentials (defence in
# depth) and must not need inline scripts (CSP script-src 'self').
RUN test ! -e mock && test ! -e scripts \
 && pnpm run build \
 && if grep -rl -e "0.0.0-mock" -e "mock backend" -e "dev-setup-token" -e "e2e-setup-token" dist; then \
      echo "mock code in the bundle" >&2; exit 1; fi \
 && if grep -Eq '<script>|<script [^>]*>[^<]' dist/index.html; then \
      echo "inline script in index.html" >&2; exit 1; fi

FROM ${SERVE_IMAGE} AS runtime
COPY deploy/frontend/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /src/web/dist /srv
# Non-root; the config disables the admin API and ACME, so Caddy writes no state.
USER 10001:10001
EXPOSE 8080
