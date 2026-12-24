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
                                ConnectionStatus, LlmActivityIndicator (which model works on
                                what, polled every 5 s; details in a popover, § 37)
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
                                readers of the worker JSON (stage2.md § 29.1 item 22);
                                continuing an unfinished scan (ADR 0046, stage2.md § 32.11):
                                Continue.tsx (action, confirm dialog, chain card, list markers) and
                                continuation.ts (the server's `continuation` answer turned into
                                "enabled", "disabled with the reason" or "no action"; no rule of
                                eligibility lives in the web)
      findings/                 findings list (Open / Protected / Unverified / Closed, URL filters,
                                bulk actions; the Unverified tab uses `scope: unverified`, Closed
                                `scope: all`; outcome badge "Unverified" or, for a counted secret
                                or dependency, "Not verified by a model"; severity marked "tool
                                estimate"; no severity proposal on an unverified finding),
                                finding detail (exploit path with code excerpts, facts, controls,
                                test, history, comments) and the role-action dialogs
      admin/llm/                the LLM settings page (route /admin/llm; § 34, ADR 0049) in four sections:
                                providers, models, assignment to agent groups, decision model; the
                                files are in settings/ (`logic.ts` holds the pure parts: model state,
                                places of the assignment, apply request); `GroupEditor`, `ModelDialog`
                                and `ConnectorDialog` are reused (project overrides, manual add, edit)
      projects/profile/         project Profile tab: technologies, key numbers, SVG architecture map
                                (mapModel.ts: v1 maps grouped like v2, containers opened in place,
                                one line per pair, hubs, layered layout, search; pan and zoom in
                                logic.ts; list on a phone), focus areas, model state
      admin/scan-settings/      global scan settings (budget, daily limits, sandbox, decision layer,
                                debug log)
      projects/scanning/        project Settings > Scanning (configuration, Submodules, private
                                registries with write-only token, model overrides, verdict cache) and
                                Schedules (cron with a client-side preview, the server decides);
                                `ProjectSettingsNav` switches General / Scanning / Schedules
      threat-model/             approved version, proposal review (diff, approve / edit / reject),
                                versions, change requests; `ChangeRequestDialog` for the finding detail;
                                `PreliminaryPanel`: the draft made from the profile (ADR 0050), labelled
                                "Preliminary, from the profile", its ranked threats as plain text,
                                approve / reject for project admins only
    lib/                        formatting, severity/state helpers, useMediaQuery
  tests/                        Vitest unit tests (ws client, i18n parity, guards, viz, wire
                                contract against fixtures/wire-contract.json)
```

## Routing

React Router (declarative `<Routes>`). Routes: `/sign-in`, `/sign-in/second-factor`,
`/sign-in/password`, `/sign-in/totp`, `/setup`, `/projects`, `/projects/:id` (sample screens), later
`/projects/:id/members`, `/account`, `/account/security`, `/admin/users`, `/admin/github`,
`/admin/audit`, `/projects/:id/profile`. On start the app calls `GET /config` and `GET /me`:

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

As built, the hand-written mirror is split by area: `types.ts` (stage 1), `types.stage2.ts`
(§ 21) and `types.onboarding.ts` (provider model lists and project profile, `docs/design/stage2.md`
§ 30-31), each with its `schema.*.ts` description and `methods.*.ts` map, merged in `types.ts`,
`schema.ts` and `methods.ts`; `web/tests/wire-contract.test.ts` checks all of them against
`web/tests/fixtures/wire-contract.json`.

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

## Continuing an unfinished scan (ADR 0046, `docs/design/stage2.md` § 32.11)

The web only displays what the server answers; it never decides whether a scan can be continued.
`scans.get`, every `scans.list` item and `scans.availability.continuable` carry a `continuation`
(`available`, a typed `reason`, `used_today` / `daily_cap`, `continuable_until`); `scans.continue`
is refused again on the server.

- **Where the action is.** The scan detail header (next to Cancel), each row of the scans list (a
  strip under the row, outside the row link), the last-scan card of the overview, and a pointer in
  the start dialog when `scans.availability.continuable` is available ("Open that scan").
- **What a state looks like.** `available`: an enabled "Continue scan" button. A reason that is
  specific to this scan (`no_usable_work`, `superseded`, `too_old`, `data_pruned`) or one of the
  start reasons (`project_not_ready`, `cap_reached`, `no_connector`, `no_usable_models`,
  `scan_active`): a disabled button with the reason in words under it, reusing the texts and fix
  links of `reasonView` (an administrator gets the link, a member a sentence). No action at all
  where it does not apply: a reader (`not_allowed`), a tools-only scan (`null` / `kind_not_continuable`),
  a scan that is not partial or failed (`not_unfinished`), or one that was already continued
  (`already_continued`; the chain strip links to the continuation instead).
- **Confirm dialog** (`ContinueScanDialog`): the commit (7 characters), what is taken over (units
  done of total from `scans.coverage` and candidates waiting from `scans.candidates` for a partial
  full scan; a plain sentence while they load, if the coverage page is incomplete, or for a failed
  scan, whose waiting candidates are still `pending` and not listed by `scans.candidates`; a quick scan says that
  judged locations are not paid for again), the cap as "1 of N, used" (administrators: "not limited"),
  the fresh cost ceiling from `projects.scan_config.get`, the threat-model caveat, and
  `continuable_until`. A refusal from `scans.continue` (`validation_failed` on `scan_id` with the
  reason, `too_many_requests`, `conflict`, `models`) shows inside the dialog. On success the earlier
  scan, the list and the availability are refetched (own events are not echoed) and the app opens the
  new scan.
- **Chain.** `ChainCard` on the detail: "Continues the scan of <date>" / "Continued by the scan of
  <date>" as links both ways, the links of the chain with their status, and the totals (cost with
  "(incomplete)", tokens in/out, model calls, time, new findings). The list rows carry the markers
  "Continuation" and "Continued". The Not scanned tab of a continued scan points to the
  continuation; that of a continuation says it shows what the whole chain still lacks.
- **Mock.** `mock/scans-findings.mjs` implements `scans.continue` and the same order of reasons; the
  project "Infrastructure" is seeded with one branch per state (a newer finished scan of the same
  branch supersedes an older one). `scripts/e2e-continue.mjs` walks the flow.

## Provider refusals (ADR 0047, `docs/design/stage2.md` § 33 and § 22.1.1)

The server classifies every failed model call (`LlmErrorClass`); the web words the class and never
interprets provider text.

- `src/lib/llmErrors.ts` and the keys `llm.err_class.*` (en and cs) are the only place a class becomes
  words. Hard refusals (`isHardRefusal`: credit, key, model) are the ones that stop a probe or a scan.
- **Probe step:** per model the state, counts and first refusal of `ProbeRun.models`. Not probed is never
  shown as score 0 and never with a green "Kept" (structured output reads "Not measured" unless a
  `schema` task ran); a model with all tasks skipped for the budget is not "Done". The run header
  summarises refusals; administrators see the sanitised message as plain text. (The probe wizard is gone; § 34 replaced it by the self-running evaluation.)
- **Import step** labels prices from `price_source` ("From the provider", "Catalogue, as of <date>").
- **Assign step** says why a model was not probed, from the probe run behind the proposal.
- **Scans:** the partial banner words each refusal and says the scan can be continued once the cause is
  fixed; the Usage tab has "Failed calls by reason" (message only if the server sent it); list rows carry
  the same hint. **Connectors** show `last_failure`.
- Mock and e2e: `mock/onboarding.mjs`, `mock/stage2-admin.mjs`, `mock/scans-findings.mjs`,
  `scripts/e2e-provider-errors.mjs`; unit and render tests in `tests/provider-errors.test.tsx` and
  `tests/setup-logic.test.ts`.

## LLM settings and model failover (ADR 0049, `docs/design/stage2.md` § 34)

One page, `/admin/llm` (admin only; the old wizard, the agent-groups page and `/admin/llm/next` are
gone) with three tabs, addressed by `?tab=` (`providers` is the default, `models`, `assignment`): "Providers
and decision model", "Models", "Assignment to agent groups" (ADR 0057, § 34.29). All three panels stay mounted
(the inactive ones are `hidden`), so a proposal under review survives a switch of tab. A tab badge counts what
needs a look: providers that are **out right now** (`health.state != healthy`; a recovered provider's
"Had an error" label and a failed test do not count), models out of rotation or not evaluated, groups with
an empty place, a removal or a model that is out. Methods are the ones of `web/src/api/methods.ts`:
`llm_settings.*`, `llm_connectors.*` (`test`, `put_back`, `clear_failure`, `update`, `delete`),
`llm_models.*`, `llm_assignment.propose|get|apply|discard|removals`, `llm_decision_model.set`,
`llm_probe.get` (progress only). The settings events refresh the queries (`web/src/api/queries.ts`), so the
page follows a removal or a reset live.

- **Providers tab.** Small boxes (`ProviderBox.tsx`): name, kind, host, number of models, one label. Labels:
  out of rotation (credit used up, key refused, other, for a time), trial call, "Had an error" (a
  `last_failure` while healthy), "Test failed", "Disabled". An error is only the label plus "Details"
  (`ProviderDetails`: class and HTTP status, since when, when the next trial is, the provider's text for
  administrators as plain text, "Reset error"). "Reset error" calls `llm_connectors.put_back` while the provider
  is out and `llm_connectors.clear_failure` when it is back (or only a test failed); `resetMethod` decides.
  The decision model block sits right under the boxes; when its model was removed it shows what was removed,
  why and when, and that the fixed rule decides until another is chosen.
- **Disable and delete.** `ProviderImpactDialog` lists, before anything happens, the global places held by the
  provider's models (primary, backups and ensemble, from `agent_configs.get`) and the decision model if it
  sits there, and says a new proposal is needed. The step-up prompt is the app's (`ReauthDialog`, triggered by
  the WebSocket client: the server asks for it on delete and whenever `enabled: false` is sent). A refusal
  `used_by_project_override` (a project's own configuration still uses a model) is shown in words and nothing
  is removed. Deleting a single model shows the same list for that model.
- **Models tab.** The list comes from `llm_models.list` per provider; the server returns nothing for a disabled
  provider, so its models are not listed (the web does no filtering of its own). Filters with counts: All,
  Working and ready, Out of rotation, Not evaluated (`modelBucket`: out first, then not evaluated, else ready).
  A model that is out only because of its provider is a **short row**: the label "Provider out of rotation" and a
  link "Details of <provider>" that opens that provider's details dialog (the page owns which provider is open,
  so it works from this tab); the provider's text and buttons are not repeated per model. A model that is out for
  its own reason shows its label, the next trial time and "Put back into rotation". The rest of the list
  as before: price source, score, evaluation state and its actions (enter price, evaluate, re-evaluate, cancel,
  mark or unmark as decision model, edit, delete). "Evaluate the not yet evaluated" and the per-model limit
  are in the bar; refusals such as `connector_out`, `out_of_rotation`, `in_use_as_decision_model` arrive as field
  errors and are worded through `scan-settings/reasons.ts`. On a phone an evaluated, healthy model is one
  compact line (name, score, context) that expands. A model with a thorough evaluation has a panel with a score
  from 0 to 10 per agent (`Suitability.tsx`, § 38); its details are closed at first. "Evaluate thoroughly"
  opens a confirmation with the number of cases and the ceiling.
- **Add model.** Searches the provider list on the server (`provider_models`, debounced), shows the price
  (or "no price" and the Ollama zero-price switch) and imports with `llm_models.import`.
- **Assignment tab.** Three places per group (primary, backup 1, backup 2). A place that lost its model for good
  (provider disabled or deleted, model deleted, credit used up, key refused, model not found) is shown empty with
  a note: "Removed: <model> · <provider> · <reason> · <when>" (`llm_assignment.removals`, open removals only;
  `removalsOfGroup` puts each on an empty place, ensemble removals under the group), and a banner offers
  "Propose a new assignment". The remaining models moved up; **nothing returns to an old place by itself**, not
  a model that was put back and not a provider that was enabled again: a person confirms a proposal or edits
  the group, which closes the note. A model that is out only for a time (soft failures, rate limit) **stays** in
  its place, greyed, with "Out of rotation until HH:MM". "Propose" (rule) and "Propose,
  decision model as referee" produce a proposal; a banner points at a better one the worker found. The
  review mode marks every changed place, lets a person change places by hand and confirms with
  `llm_assignment.apply`; "Discard proposal" and "Dismiss" call `llm_assignment.discard` (the proposal stays gone after a reload); hand edit of the confirmed assignment writes `agent_configs.put`.
  "Discard proposal" only hides it in this browser (there is no discard method).
- **Decision model** (in the Providers tab). Shows the current one with health and score; the picker offers only
  decision models (catalogue, decision engine, marked by hand); removing it means the fixed rule decides.
- **Scan detail.** `ModelSwitchesNotice` words `Scan.model_switches` (switched, restored, group exhausted,
  fixed decision rule; class and status, never provider text); the Usage tab shows the role of each model
  (`UsageRow.role`) and its tasks; a start blocked with `models_out_of_rotation` names the group and links
  administrators to the settings.
- **Errors.** Every action shows loading, an error alert (`ErrorNote`: class in words plus each field's
  reason from `serverFieldErrors`) and, for lists, empty and skeleton states. All permissions are the
  server's; the page is only shown to administrators.
- **Mock and tests.** `web/mock/llm-settings.mjs` (health, self-running evaluation on a timer,
  `MOCK_EVAL_TICK_MS=0` freezes it, proposals, decision model) hooks into `stage2-admin.mjs`;
  `scripts/e2e-llm-settings.mjs` walks the page (one fresh mock per run, see its header; `--flows` walks reset,
  disable, delete, a hard refusal and put back); unit tests in `tests/llm-settings-logic.test.ts`,
  `tests/llm-settings-tabs.test.tsx` and `tests/llm-scan-models.test.tsx`. The mock serves the contract's shapes
  and rules: `llm_assignment.removals` (open rows with `place`, `removed_at`, `removed_by`), `clear_failure`
  (`connector_out` conflict while out, quiet when nothing to clear), `failure_cleared_at`, step-up on disable,
  `used_by_project_override`, `out_of_rotation` on global writes, the removal procedure (remaining models move up,
  an empty group loses its row, ready proposals naming a removed model become `superseded`), resolution by a
  person's write, and the dev helpers `mock.llm_health.break|break_model|break_soft`.

## Repository access, archived projects and the model swap (ADR 0052, ADR 0051, `docs/design/stage2.md` § 35.12)

- `features/projects/repoAccess.ts` holds the pure rules (failing states, plain-reason key,
  countdown); `RepoAccessCard.tsx` the overview card and the "Check again" button (`RepoAccessCheck`,
  reused in the scan start dialog). The button follows the server's limit: disabled with a
  countdown from `next_manual_check_at` or `retry_after_seconds`. Token name, HTTP status and the
  expiry warning come only in `repo_access.admin` (instance admins); members never see them.
- The project list has an admin-only "Archived" tab (`ArchivedProjects.tsx`, helpers in
  `archived.ts`). Deleting for good needs the typed name; the step-up prompt is the app's own
  (`ReauthDialog`), triggered by the WebSocket client, not by this feature.
- The assignment table swaps two models of one row by native drag and drop and by move buttons
  (`moveSeat`). It never changes another row, and the primary place is never left empty. While a
  model is dragged, the other places of its row show the drop label in their top row, where it
  covers nothing.
- Texts: namespace `access` (`i18n/messages/{en,cs}/access.ts`). E2E: `pnpm e2e`-style script
  `scripts/e2e-access-archive.mjs` (header lists the usage).

## Targeted scan (ADR 0048, `docs/design/stage2.md` § 36)

Everything for the targeted scan is in `web/src/features/scans/targeted/`. All calls go through the
typed WebSocket method table; there is no REST path.

- **`api.ts`**: `useTargetedPreview` (`scans.targeted_preview`, resolvers only; a reader is refused
  and keeps the three plain scan types), `useScanChecks` (`scans.checks`) and `useStartTargeted`
  (`scans.start` with `kind: "targeted"`). The wire types are the ones in `src/api/types.stage2.ts`.
- **Start dialog** (`Ladder.tsx`): four steps, cheapest first. The targeted step shows the packs, why
  each applies, the counts, the cost range and which threat model orders the questions. It is off
  with a reason when nothing applies (`no_pack_applies`), a model is missing or a cap is reached.
- **Scan detail**: a targeted scan has a "Checks" tab (`ChecksTab.tsx`). A passed check says "Not
  found" under its title (the title keeps describing the flaw); a check that did not run shows the
  reason and is never counted as passed. The "Not scanned" tab (`NotCovered.tsx`) lists the checks
  that did not run and the technologies without a pack. The progress card lists only the phases a
  targeted scan runs (not Install and build, Threat model, Isolated tests); see `stepperPhases`.
  The note "What this result says" is the translated text `targeted.statement.body`, not the
  server's English `statement`, so it reads in Czech too.
- **Texts**: counts use `pluralText` (keys `<base>.one|few|other`; Czech has three forms). A cost
  under one cent is shown as "< $0.01" (`formatCost`).
- **Admin scan settings**: "Cost ceiling of a targeted scan"; empty means half of the full-scan
  ceiling and is sent as `null`.
- **Project ceiling** (Project > Scanning, `features/projects/scanning`): the field "Cost ceiling of
  a targeted scan (USD)" sits next to the other scan limits and is edited by project administrators
  only; empty inherits the global value and is sent as `null`, the inherited value is the field's
  placeholder. Members who are not administrators see the value in use in the read-only summary.
  The backend refuses every other caller (`projects.scan_config.put`); the screen only hides the
  field. Test: `tests/project-targeted-ceiling.test.tsx`.
- **Mock and e2e**: `mock/targeted.mjs` serves the same shapes. `node scripts/e2e-targeted.mjs
  --shots <dir>` needs `pnpm build`, starts a fresh mock per run and walks desktop en, desktop cs
  and phone en; the walk includes the project's ceiling field.
