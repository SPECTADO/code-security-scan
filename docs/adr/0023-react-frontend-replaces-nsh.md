# 0023 — React (Vite + TypeScript + Tailwind + shadcn/ui) frontend replaces the NSH frontend

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision: technology change, look, responsiveness, delivery
  order); Claude (decision, open to revision: TypeScript strict, pnpm with a 7-day minimum release
  age, location `web/`, type sync mechanism, routing/state/i18n choices in `docs/frontend.md`).
- **Supersedes:** ADR 0002 (NSH frontend), ADR 0013 (NSH web glue), the NSH exception in ADR 0010.

## Context
The NSH (Rust/WASM) UI works end to end but the user found its look unsatisfactory, and NSH lacks
a router, WebSocket and WebAuthn APIs (ADR 0013), needs a user-approved exception to the
dependency policy and a custom lockfile pipeline. Browser password-manager integration failed
during setup.

## Decision
- The web UI is a classic SPA: **Vite + React + TypeScript (strict) + Tailwind CSS**, components
  from **shadcn/ui copied into the repo**. It lives in `web/`; `frontend/` (NSH app, mock server,
  NSH scripts) is removed.
- Unchanged from ADR 0002: separate static service, single origin behind the proxy, untrusted
  client; every permission is enforced by the API.
- Look: modern, minimalist dashboard (Linear/GitHub spirit), colour reserved for severities and
  states, left sidebar (drawer on phones), top bar with project switcher, language and user menu,
  light/dark theme (system default, toggle), en + cs, fully responsive and usable on a phone.
  Charts and small widgets use own SVG/canvas components, no chart library.
- Delivery: first three sample screens (sign-in with the flows needed to get in, project list,
  project detail) for the user's approval; other screens only after approval.
- npm dependencies follow ADR 0010: pnpm with `minimumReleaseAge` of 7 days configured in the
  project, exact versions, committed `pnpm-lock.yaml`, `--frozen-lockfile` in builds, dependency
  build scripts only for named packages.
- TypeScript types are **generated from `crates/api-types`** with a CI drift check (fallback:
  hand-written types plus golden-fixture contract test). Structure, routing (React Router), server
  state (TanStack Query over the WS client), own typed i18n: `docs/frontend.md`.

## Consequences
- No more NSH exception: ADR 0010 applies without exceptions to crates; the WASM toolchain and
  `wasm-bindgen` pins disappear from the frontend.
- The NSH e2e scripts and mock server go away; UI tests are rebuilt (Vitest, browser e2e against
  the real stack).
- CSP can drop `'wasm-unsafe-eval'`.
- `crates/api-types` no longer needs to compile to `wasm32` for the UI (the check may stay as a
  cheap guard, or be dropped deliberately).

## Alternatives considered
- Keep NSH and restyle: does not fix missing browser APIs and the dependency exception.
- Next.js / SSR framework: needs a Node server in production; a static bundle is enough.
- Hand-written types only: drift between Rust and TS would surface at runtime.

## Implementation notes (2026-12-19, Claude; open to revision)
- **Type sync, interim:** the TypeScript types are hand-written (`web/src/api/types.ts`). The
  method list is locked on both sides against `docs/api/ws-protocol.md` § 8 (a Vitest test for
  `web/src/api/methods.ts`, a Rust unit test for the API's method table). Field-level drift is not
  checked yet; generation (or the golden-fixture fallback) remains the decision and is still to be
  built.
- **pnpm in the Docker build:** no Corepack. The build fetches exactly the pnpm tarball named in
  `package.json` `packageManager` from the npm registry, verifies it against the sha512 recorded
  there and installs it without scripts; dependencies are installed and built as the image's
  unprivileged `node` user with `--frozen-lockfile`.
- **Removed:** `frontend/` (NSH app, its mock server, NSH build and lock-age scripts), the
  workspace `exclude`, the `wasm32` toolchain target and the NSH `.gitignore`/`.dockerignore`
  entries.

- **2026-12-19 update:** Biome replaces ESLint for lint and formatting (`pnpm lint` = `biome check`),
  decided by the user Ladislav Soukup.
