# Frontend structure (`web/`)

Status: **implemented 2026-12-19: all stage 1 screens**: setup, sign-in with second factor,
password change, TOTP enrolment, project list, project detail with members and settings, account
(profile, password, two-step verification, recovery codes, passkeys, sessions), and for
administrators users, GitHub credentials and the audit log, plus not-found and error screens. Deviations from
the design below are marked "As built". Decisions: ADR 0023 (React frontend),
ADR 0024 (WebSocket-first transport), ADR 0025 (TLS and `ALLOW_UNSECURE_WEB`). Wire protocol:
[`docs/api/ws-protocol.md`](api/ws-protocol.md).

The web UI is a static single-page app: Vite + React + TypeScript (strict) + Tailwind CSS, with
shadcn/ui components copied into the repository. It replaced the NSH frontend (removed). It stays
an **untrusted client**: route guards and hidden buttons only shape the
UI; the API checks every permission on every message.

## Toolchain and dependency rules

- **Package manager:** pnpm, version pinned in `package.json` `packageManager` (with its sha512).
  Never `npm install` for dependencies, never `curl | sh`. As built: the Docker build does not use
  Corepack; it fetches exactly that pnpm tarball from the npm registry, checks it against the
  sha512 in `packageManager` and installs it with `--ignore-scripts` (`deploy/frontend.Dockerfile`).
- **Release age:** `minimumReleaseAge: 10080` (minutes = 7 days) in `web/pnpm-workspace.yaml`, so
  pnpm itself refuses versions younger than 7 days. Exceptions need an ADR 0010 entry.
- **Exact pins:** `savePrefix: ''` (or `save-exact`), every version in `package.json` exact;
  `pnpm-lock.yaml` committed; CI and Docker install with `pnpm install --frozen-lockfile`.
- **Build scripts:** dependency lifecycle scripts are off by default in pnpm; allow them only for
  named packages that need them (`onlyBuiltDependencies`, ideally empty or just `esbuild`) and set
  `strictDepBuilds: true` so an unapproved script fails the install.
- Verify the setting names against the docs of the pinned pnpm version, and check every version on
  the registry (publish time >= 7 days) when adding it; do not copy versions from memory.
- shadcn/ui: components are copied into `src/components/ui/` (by hand or with the shadcn CLI at a
  pinned version that meets the age rule); their runtime dependencies (Radix packages,
  `class-variance-authority`, `clsx`, `tailwind-merge`, `lucide-react`) are pinned like any other.
- No chart library: charts and status widgets are own components with generated SVG or `<canvas>`.

## Layout

```
web/
  package.json, pnpm-lock.yaml, pnpm-workspace.yaml   pins, release age, build-script allowlist
  tsconfig.json                 "strict": true, "noUncheckedIndexedAccess": true
  vite.config.ts                dev proxy for /api (ws: true); build output dist/assets/[name]-[hash]
  index.html                    no inline script or style (CSP)
  public/theme-init.js          sets the theme class before first paint (external file, not inline)
  src/
    main.tsx                    mounts <App/>; creates QueryClient, WS client, providers
    app/
      App.tsx                   providers: config, session, theme, i18n, query, router
      routes.tsx                route table (React Router, declarative mode)
      guards.tsx                RequireSession / RequireFull / RequireAdmin (UI only)
    api/
      types.ts                  DTO types, hand-written mirror of crates/api-types (see Types);
                                re-exports types.stage2.ts (stage-2 DTOs)
      schema.ts                 runtime description of the same types for the wire contract test
                                (language in schema-dsl.ts; stage-2 part in schema.stage2.ts)
      methods.ts                typed WS method map: name -> { params, result } (extends
                                Stage2Methods from methods.stage2.ts)
      rest.ts                   fetch wrapper for the remaining REST endpoints
      ws/client.ts              connection manager (one per tab, outside React)
      ws/protocol.ts            envelope types: request, response, event, hello, error
      ws/subscriptions.ts       topic subscriptions, re-subscribe after reconnect
      queries.ts                TanStack Query helpers: rpcQuery(method, params), invalidation map
                                (STAGE2_INVALIDATION for the stage-2 events)
      webauthn.ts               base64url <-> ArrayBuffer for WebAuthn options and credentials
    i18n/
      en.ts                     source dictionary (defines the key type), aggregates messages/en/*
      cs.ts                     must satisfy the type of en.ts, aggregates messages/cs/*
      messages/{en,cs}/<ns>.ts  one file per namespace (common, auth, account, admin, projects,
                                and the stage-2 llm, scanSettings, scans, findings, threatModel,
                                planned); each cs file is typed against its en file
      index.tsx                 provider, t(), Intl-based dates, numbers, relative time, plurals
    styles/
      globals.css               Tailwind entry, design tokens (CSS variables), light + .dark
    components/
      ui/                       shadcn/ui copies (button, input, dialog, sheet, dropdown-menu, switch, ...)
      layout/                   AppShell, Sidebar, MobileDrawer, TopBar, ProjectSwitcher,
                                LanguageSwitcher, ThemeToggle, UserMenu, InsecureTransportBar,
                                ConnectionStatus
      viz/                      Sparkline (SVG), Donut (SVG), SeverityBar (SVG), TrendChart (canvas)
      feedback/                 EmptyState, ErrorState, Skeleton, Toasts (top on phones, bottom
                                right from `sm`, so they never cover a sheet's buttons),
                                ConfirmDialog
    features/
      auth/                     SignIn, SecondFactor, PasswordChange, TotpEnrol, Setup, ReauthDialog
      projects/                 ProjectList, ProjectDetail (first three sample screens with SignIn)
      account/                  Profile and Security (password, TOTP, recovery codes, passkeys,
                                sessions)
      system/                   NotFound, ErrorBoundary
      admin/                    Users (list, create, detail), GitHub credentials, audit log (admin only)
      scans/                    scans list and start dialog, scan detail (phase stepper, budget gauge,
                                partial banner, tabs Summary / Not scanned / Rejected candidates /
                                Analysers / Usage / Configuration); the scan type choice (full, quick
                                or tools-only, each inactive with the backend's reason from
                                `scans.availability` when it cannot be started: availability.ts,
                                UnavailableReason.tsx), the quick-scan cards (QuickCards.tsx,
                                stage2.md § 29.1 item 28) and the tools-only cards
                                (ToolsOnlyCards.tsx, § 29.1 item 31); logic.ts holds the tolerant
                                readers of the worker JSON (stage2.md § 29.1 item 22)
      findings/                 findings list (Open / Protected / Unverified / Closed, URL filters,
                                bulk actions; the Unverified tab uses `scope: unverified`, Closed
                                `scope: all`; outcome badge "Unverified" or, for a counted secret
                                or dependency, "Not verified by a model"; severity marked "tool
                                estimate"; no severity proposal on an unverified finding),
                                finding detail (exploit path with code excerpts, facts, controls,
                                test, history, comments) and the role-action dialogs
      admin/llm/                LLM connectors (write-only key, test, models with per-1M prices,
                                OpenRouter price import) and agent groups (ordered fallback, ensemble,
                                warnings); `GroupEditor` is reused for project overrides
      admin/scan-settings/      global scan settings (budget, daily limits, sandbox, decision layer,
                                debug log)
      projects/scanning/        project Settings > Scanning (configuration, Submodules, private
                                registries with write-only token, model overrides, verdict cache) and
                                Schedules (cron with a client-side preview, the server decides);
                                `ProjectSettingsNav` switches General / Scanning / Schedules
      threat-model/             approved version, proposal review (diff, approve / edit / reject),
                                versions, change requests; `ChangeRequestDialog` for the finding detail
    lib/                        formatting, severity/state helpers, useMediaQuery
  tests/                        Vitest unit tests (ws client, i18n parity, guards, viz, wire
                                contract against fixtures/wire-contract.json)
```

## Routing

React Router (declarative `<Routes>`). Routes: `/sign-in`, `/sign-in/second-factor`,
`/sign-in/password`, `/sign-in/totp`, `/setup`, `/projects`, `/projects/:id` (sample screens), later
`/projects/:id/members`, `/account`, `/account/security`, `/admin/users`, `/admin/github`,
`/admin/audit`. On start the app calls `GET /config` and `GET /me`:

- `GET /setup/status` reports not initialised -> `/setup`;
- `401` -> `/sign-in` (remembering the target path);
- a pending state -> the matching `/sign-in/*` step (state from `MeResponse.session.state` or
  `LoginResponse.status`);
- `full` -> open the WebSocket and render the shell.

The static file server answers `index.html` for extension-less paths (deep links), as today.

## State

- **Server data:** TanStack Query. `queryFn` calls the WS client (`rpc('projects.get', {id})`);
  keys are `[method, params]`. Events invalidate keys (`invalidation map`: e.g.
  `project.updated` -> `['projects.get', {id}]`, `['projects.list']`). After a reconnect or
  `events.lagged`, all queries are invalidated. Mutations are never retried automatically.
- **Session:** a small React context holding `MeResponse`, the connection state and
  `reauthenticated_until` (from `hello` and `session.reauthenticated`). `session.ended` / close
  `4001` -> clear the query cache and route via `GET /me`.
- **UI state:** component state; theme and locale in context with `localStorage` persistence. No
  global store library.

## WebSocket client (`api/ws/client.ts`)

One instance per tab, created outside React (StrictMode double effects must not open two
sockets). Responsibilities, as specified in `ws-protocol.md` § 3 and § 6:

- connect `wss://<location.host>/api/v1/ws` (`ws://` only when the page itself is `http:`), with
  subprotocol `css.v1`; wait for `hello`;
- `rpc<M>(method, params): Promise<Result<M>>` with generated ids, a per-request timeout (35 s),
  the in-flight cap (16, queue locally beyond it) and typed errors (`ApiErrorBody`, plus
  client-side `connection_lost`);
- `reauthentication_required` -> open `ReauthDialog` (REST re-auth), then resend once;
- heartbeat (`system.ping` every 25 s), backoff with jitter, reconnect on `online` and visibility;
- subscriptions survive reconnects (re-sent after `hello`);
- after a failed handshake, `GET /me` decides between sign-in, a pending step and retry;
- never logs params or results.

REST calls (`api/rest.ts`) use `credentials: "same-origin"` and send
`x-requested-with: code-security-scan` on every write.

## Types shared with `crates/api-types`

Chosen: **generated TypeScript from the Rust types**, with a drift check.

**As built: the golden-fixture fallback** (no generator added). The types are hand-written in
`web/src/api/types.ts` and `web/src/api/ws/protocol.ts`; drift is caught by a contract test in
three parts:

- `crates/api/tests/wire_contract.rs` serialises a full example of every DTO the UI uses and
  records, per field, whether serde may omit it and whether it may be `null` (found by trying
  serde, so `skip_serializing_if`, `default` and `Option` are all reflected), the values of every
  enum (an exhaustive `match`, so a new variant fails to compile until listed), the WS method
  table with each method's params and result type (bound to the real operation functions at
  compile time and compared with the dispatcher's list), and the audit action names. It writes
  `web/tests/fixtures/wire-contract.json` and fails when the committed file is stale; regenerate
  with `UPDATE_WIRE_CONTRACT=1 cargo test -p api --test wire_contract`.
- `web/src/api/schema.ts` describes the same types as runtime checks; compile-time equality checks
  make `pnpm typecheck` fail when a description and its TS type differ.
- `web/tests/wire-contract.test.ts` checks the fixture against the descriptions: same type set,
  every field present with the right optional / nullable shape, enum values, method names and
  types, and one Czech and English label per audit action.

So a DTO change in Rust fails `cargo test` until the fixture is regenerated, and then fails
`pnpm test` until `types.ts` and `schema.ts` follow. Separately, a Vitest test checks
`web/src/api/methods.ts` against `ws-protocol.md`, and a Rust unit test checks the API's method
table against the same document.

The original plan, kept for reference:

- `crates/api-types` gets an optional `ts` feature that derives TypeScript definitions (`ts-rs`,
  if it meets the 7-day rule at the time of adding; otherwise an equivalent generator). Timestamps
  are exported as `string`, UUIDs as `string`, `serde_json::Value` as `unknown`; serde attributes
  (`rename_all`, `tag`, `skip_serializing_if`, `double_option`) must be reflected (optional vs
  `null`able fields) and covered by a test.
- `cargo test -p api-types --features ts` writes `web/src/api/generated/*.ts` and
  `web/src/api/methods.ts` (from the method table of `ws-protocol.md` § 10). CI regenerates and
  fails on `git diff --exit-code`.
- Fallback if no generator is acceptable: hand-written types in `web/src/api/types.ts` plus a
  contract test: Rust writes golden JSON fixtures of every DTO (`web/src/api/fixtures/`), and a
  Vitest test validates each fixture against a hand-written runtime check of the same type.

The frontend never invents a field: a missing field means changing `crates/api-types`,
`stage1.md`/`ws-protocol.md` and regenerating, in one change.

## i18n

Own module, no library: `en.ts` is the source of keys, `cs.ts` is typed against it, so a missing
Czech text is a compile error. Both aggregate namespace files under `messages/{en,cs}/` (one per
feature area, each owned by one work package); keys stay flat and globally unique, and each Czech
namespace file is typed against its English one (missing or extra key = compile error). Stage-2
screens that are not built yet render the shared `PlannedFeature` placeholder. Interpolation by named placeholders; plurals with
`Intl.PluralRules`; dates, numbers and relative times with `Intl.*` in the active locale. The
active locale is `users.locale` after sign-in (changed with `me.update`), before sign-in the
browser language if supported, else English. Error codes from the API map to texts
(`errors.<code>`), never showing `message`. Audit action names are translated by key.

## Look, theme and layout

- **Style:** calm, minimalist dashboard in the spirit of Linear/GitHub. Neutral greys for surfaces,
  text and borders; colour only for severities and states; one accent for primary actions and
  focus. 4/8 px spacing grid, 14 px base text, tabular numbers in tables.
- **Tokens** (CSS variables in `globals.css`, mapped into Tailwind with `@theme`): shadcn names
  (`--background`, `--foreground`, `--card`, `--muted`, `--muted-foreground`, `--border`,
  `--input`, `--ring`, `--primary`, `--primary-foreground`, `--destructive`, `--accent`) plus
  `--sev-critical`, `--sev-high`, `--sev-medium`, `--sev-low`, `--sev-info` and
  `--state-ok`, `--state-warn`, `--state-error`, `--state-info`, `--state-neutral`, each with a
  light and a `.dark` value that keeps at least WCAG AA contrast. Severity is never shown by colour
  alone (label or icon as well).
- **Theme:** `system` (default, `prefers-color-scheme`), `light`, `dark`; toggle in the top bar;
  stored in `localStorage`; `public/theme-init.js` applies the class before first paint.
- **Shell:** left sidebar (collapsible to icons on desktop; below `md` it becomes a drawer opened
  from a menu button), top bar with project switcher, language switcher, theme toggle and user
  menu. `InsecureTransportBar` sits above the top bar on every page when
  `GET /config` reports `insecure_transport_allowed` or the page is served over `http:`; it cannot
  be dismissed.
- **Responsive:** mobile first; usable from 360 px wide; tables become stacked cards below `md`;
  touch targets at least 40 px; dialogs become bottom sheets on phones; no hover-only actions.
- **Accessibility:** keyboard reachable, visible focus ring, Radix semantics, `prefers-reduced-motion`
  respected.
- **Viz:** small SVG components rendered from data (sparkline, donut, severity bar) and a canvas
  trend chart for longer series; colours from the tokens; each has a text alternative.

## Sign-in forms and password managers

The setup and sign-in forms must work with browser password managers and passkey autofill (this
failed in the NSH UI during setup):

- real `<form>` elements submitted with a submit button (`onSubmit` + `preventDefault`), stable
  `id`/`name` attributes, labels bound with `htmlFor`;
- sign-in: `autocomplete="username webauthn"` on the username (passkey conditional mediation) and
  `autocomplete="current-password"` on the password;
- setup and password change: a username field with `autocomplete="username"` in the same form
  (read-only/visible on password change), `autocomplete="new-password"` on new password and its
  confirmation;
- TOTP and recovery code: `autocomplete="one-time-code"`, `inputMode="numeric"` for TOTP;
- navigate to the next route only after the API confirms success, so the manager offers to save;
- verified manually in Chrome, Safari and Firefox (and one third-party manager) against the local
  TLS stack, because managers and passkeys behave differently without a trusted certificate.
  As built: the markup is enforced by `web/tests/credential-forms.test.tsx`; the manual check with
  real password managers has not been done yet.
- credentials an administrator types for **someone else** (a new user's initial password, a reset
  password, a GitHub token) use `autocomplete="off"`, not `new-password`: a manager would offer to
  save them as the administrator's own login and overwrite it. The token field is `type=password`
  and never prefilled; generated passwords are shown once, in the dialog that created them, and are
  not kept in the query cache (`gcTime: 0` on those mutations). As built: enforced by
  `web/tests/admin.test.tsx` and the headless walk.

## Deployment

As built: `deploy/frontend.Dockerfile` builds `web/` in a pinned Node image (by digest) as the
unprivileged `node` user with the verified pnpm (above) and `--frozen-lockfile`, runs the type
check and the Vite build, refuses a bundle that contains the dev mock or an inline script, and
serves `dist/` with Caddy as uid 10001.

- `deploy/frontend/Caddyfile`: `/assets/*` (Vite's `name-<hash>.*`) is `immutable`; every other
  file (`index.html` for all deep links, `theme-init.js`, `favicon.svg`) is `no-cache`.
- `deploy/proxy/Caddyfile` CSP: `script-src 'self'`, `connect-src 'self'`, Trusted Types,
  `style-src 'self'` plus `'unsafe-inline'` for style attributes and for style elements (Radix's
  scroll-lock `<style>`; measured: without it the browser reports a violation when a dialog
  opens). Reasons in `docs/deployment.md`.
- Local development: `pnpm dev` with the Vite proxy to an API configured with
  `PUBLIC_ORIGIN=http://localhost:5173` and `ALLOW_UNSECURE_WEB=true` (warning bar visible), or the
  full Docker stack over `https://localhost:<port>` with Caddy's internal CA.
- End to end: `web/scripts/e2e-stack.mjs` drives headless Chrome through a fresh deployment
  (setup, TOTP enrolment, sign-in, project list and detail, members and settings and archiving,
  users (create, reset password, reset two-step, lock and unlock, disable, delete), GitHub
  credentials (create, edit, replace token, refused and allowed delete), the audit log (list,
  details, filter), the account screens as a plain user (password, TOTP, recovery codes,
  passkeys through the CDP virtual authenticator, sessions), re-authentication prompts,
  admin URLs `not found` and admin methods `forbidden` for a plain user, session revocation
  closing the socket, removed REST endpoints `404`, TLS redirect, no CSP violations) and saves
  screenshots in both themes at desktop and phone sizes. Run it against a throwaway Compose
  project: it creates users and credentials. `--db-container` lets it end a re-authentication
  window early through `psql` in that container.
