# web — Code Security Scan UI

Vite + React + TypeScript (strict) + Tailwind CSS v4, with shadcn/ui-style components copied into
`src/components/ui` (built on Radix). Managed with pnpm.

The UI talks to the backend over the `css.v1` WebSocket protocol (`docs/api/ws-protocol.md`).
REST is used only for setup, sign-in, the session (`/me`) and `/config`. Every permission is
checked by the API. The UI only hides what a user cannot do.

## Commands

| Command                                                    | What it does                                                                                                                                                                                                    |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pnpm install --frozen-lockfile`                           | Installs the locked dependencies.                                                                                                                                                                               |
| `pnpm mock`                                                | Starts the dev mock (WS protocol + auth REST) on `http://localhost:18788`.                                                                                                                                      |
| `pnpm dev`                                                 | Starts Vite. `/api` is proxied to `API_TARGET` (default: the mock).                                                                                                                                             |
| `pnpm format`                                              | Biome: apply formatting, safe lint fixes and import order (`pnpm lint` only checks).                                                                                                                            |
| `pnpm typecheck` / `pnpm lint` / `pnpm test`               | Type check, Biome, Vitest.                                                                                                                                                                                      |
| `pnpm build`                                               | Production build into `dist/`.                                                                                                                                                                                  |
| `pnpm e2e -- --base … --shots <dir>`                       | Headless Chrome (CDP) run that saves screenshots. See the header of `scripts/e2e-cdp.mjs`.                                                                                                                      |
| `node scripts/e2e-stack.mjs --base … --mode tls\|insecure` | Headless Chrome (CDP) run against a REAL, fresh, throwaway deployment (needs `SETUP_TOKEN`; creates users and credentials; `--db-container` for the re-auth checks). See the header of `scripts/e2e-stack.mjs`. |

## Dev mock

`mock/server.mjs` uses only Node built-ins. It is never part of the production build. Options:

- `--setup-token <t>`: starts uninitialised (first-run setup).
- `--seed-admin`: starts initialised with seed users and projects.
- `--static dist`: serves a build with the production CSP.
- `--tls-cert/--tls-key`: HTTPS/WSS.
- `--insecure`: `ALLOW_UNSECURE_WEB` on, so the warning bar shows.
- `--latency <ms>`: adds delay to every response.

Seed users and the TOTP code (`123456`) are fake, for local development only.

## Layout

- `src/api`: the WS client (`ws/client.ts`: ids, timeouts, in-flight cap, heartbeat, backoff, close
  codes, re-auth), the REST client, WebAuthn helpers, and the DTO types.
- `src/app`: providers, session state, guards and routes. Routes lazy-load two chunks: auth and app.
- `src/features`: screens: auth (setup, sign-in, second factor, password change, TOTP enrolment) and projects.
- `src/components`: UI primitives, layout (shell, sidebar/drawer, top bar), feedback and SVG widgets.
- `src/i18n`: `en` (source) and `cs`, aggregated from namespace files in `src/i18n/messages/{en,cs}/`. A missing key is a compile error.

## Password managers

Credential forms are real `<form>`s with stable `id`/`name`, `<label for>`, and the standard
`autocomplete` tokens (`username`, `current-password`, `new-password`, `one-time-code`, and
`username webauthn` for passkey autofill). The setup token is `autocomplete="off"`.
`tests/credential-forms.test.tsx` enforces this. Keep it passing.

## Types

`src/api/types.ts` mirrors `crates/api-types` by hand. Change both together. The method list is
locked by a test against `docs/api/ws-protocol.md` § 8. Field-level drift is caught by the wire
contract (`docs/frontend.md`, "Types shared with `crates/api-types`"):

1. After changing a DTO in Rust, run
   `UPDATE_WIRE_CONTRACT=1 cargo test -p api --test wire_contract` to regenerate
   `tests/fixtures/wire-contract.json` (`cargo test` fails while it is stale; Biome ignores it).
2. Update `src/api/types.ts` and its runtime description in `src/api/schema.ts`; `pnpm typecheck`
   fails while the two disagree.
3. `pnpm test` (`tests/wire-contract.test.ts`) checks the descriptions against the fixture: field
   names, optional vs nullable, enum values, WS method names and types, audit action labels.

## Dependencies

`pnpm-workspace.yaml` enforces the policy:

- every package version must be at least 7 days old (`minimumReleaseAge`);
- exact pins;
- no exotic sub-dependencies;
- no dependency build scripts unless listed in `allowBuilds` (currently none).
