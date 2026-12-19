# Frontend: Rust + Native Shell (NSH) 0.10.1, web target

The admin UI of Code Security Scan (`BRIEF.md`). It is written in Rust with NSH (ADR 0013) and
shipped as a static web app (WASM). It talks only to the stage-1 API in `docs/api/stage1.md`,
using the shared DTOs of `crates/api-types` as a path dependency. **The contract is the source of
truth:** if a page needs a change, change `docs/api/stage1.md` and `crates/api-types` together.

Status (2026-12-19): every stage-1 page is implemented. The UI is tested against the mock server
in `mock-server/` (`e2e-cdp`, `e2e-account`, `e2e-admin`) and against the real stack through the
reverse proxy (`e2e-real`).

## Toolchain (exact versions)

| tool | version | where it comes from |
|---|---|---|
| Rust | 1.99.1 (`rust-toolchain.toml`; the Docker build uses `rust:1.99.1-slim-trixie`) | rustup, with target `wasm32-unknown-unknown` and component `llvm-tools` |
| `nsh` (nsh-cli) | 0.10.1 | `cargo install --locked` into `.tools` (ADR 0010 exception) |
| `wasm-bindgen` (wasm-bindgen-cli) | 0.2.129, equal to the `wasm-bindgen` crate in `Cargo.lock` | `cargo install --locked` into `.tools` |
| crates `wasm-bindgen` / `js-sys` / `web-sys` | 0.2.129 / 0.3.106 / 0.3.106 | `Cargo.toml` (exact pins) |
| Python | 3.11 or newer (`tomllib`), tested with 3.15.2 | lockfile checks in `scripts/` |
| Node.js | 22 or newer (built-in `WebSocket`), tested with 26.13.1 | e2e scripts, no npm packages |
| Google Chrome | any current release, tested with 159.0.8154.108 | e2e scripts (headless, DevTools protocol) |

`build-web.sh` refuses other `nsh` and `wasm-bindgen` versions.

## Layout

```
frontend/
  Cargo.toml, Cargo.lock       the app crate `css-frontend` (own [workspace])
  nsh.json                     NSH app manifest (root component `App`, web base "/")
  nsh-runner.Cargo.lock        pinned lockfile of the runner workspace that `nsh package` generates
  src/
    lib.rs                     App component: i18n, AppCtx, WebSocket pump, router loop, shell
    clock.rs                   the only "now": browser clock on wasm (std clocks panic there)
    app.rs                     AppCtx: session, navigation + guard, locale, toasts, WS status
    route.rs                   Route enum, URL parsing, the route guard (pure, unit-tested)
    api/mod.rs                 HTTP client: URLs, headers, error envelope, session handling
    api/endpoints.rs           one typed function per stage-1 endpoint
    i18n/                      dictionary type, install/apply_locale, common + error texts
    web/                       browser glue: WebSocket, WebAuthn (navigator.credentials), promises
    ui/                        building blocks (see below)
    layout/                    top bar, navigation, user menu, toasts, re-auth dialog
    auth/                      setup, login, second factor, forced password change, TOTP enrolment
    pages/mod.rs               page registry: dictionaries + route -> page view
    pages/<area>/<page>/       one directory per page: mod.rs (view) + i18n.rs (texts)
  mock-server/                 development mock of the API (axum + api-types), serves the bundle;
                               never part of an image (see "Mock server")
  scripts/build-web.sh         builds the web bundle with the pinned toolchain (vets the locks first)
  scripts/locked-cargo/cargo   cargo wrapper that build-web.sh puts first on PATH: adds --locked
  scripts/check-lock-age.py    7-day and yanked check of a Cargo.lock (ADR 0010; NSH exception)
  scripts/test_check_lock_age.py, scripts/test_build_web.sh   tests of the two above (offline)
  scripts/e2e-cdp.mjs          end-to-end test in installed Chrome over DevTools (Node built-ins)
  scripts/e2e-account.mjs      e2e of /account and /account/security (mock, --seed-admin)
  scripts/e2e-admin.mjs        e2e of the admin pages and project detail (mock, --seed-admin)
  scripts/e2e-real.mjs         e2e of the whole stack (proxy + real API + PostgreSQL), see below
```

## Setup (one time)

```sh
cd frontend
# NSH CLI from crates.io, with its published Cargo.lock. Never brew/curl installs.
cargo install nsh-cli --version 0.10.1 --locked --root .tools
# Must equal the wasm-bindgen crate in the lockfiles: 0.2.129 (nsh-gpu 0.10.1 pins =0.2.129).
cargo install wasm-bindgen-cli --version 0.2.129 --locked --root .tools
rustup target add wasm32-unknown-unknown
rustup component add llvm-tools   # llvm-ar for zstd-sys's C build on wasm32
```

## Build, run, test

```sh
cd frontend
./scripts/build-web.sh                                # -> .nsh/out/CodeSecurityScan (static site)
(cd mock-server && cargo build --locked)
mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18787 --setup-token dev-token
# open http://localhost:18787 -> first-run setup with token "dev-token"; TOTP code is always 123456
# or start with --seed-admin: admin / admin-password-1 (TOTP 123456), setup already closed

cargo test --locked --lib                             # unit tests (host)
cargo clippy --locked --target wasm32-unknown-unknown --lib   # the web build of the crate only
python3 -I scripts/test_check_lock_age.py && scripts/test_build_web.sh   # supply-chain checks

# end-to-end (each needs a FRESH mock, and Google Chrome installed)
mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18787 --setup-token e2e-setup-token &
node scripts/e2e-cdp.mjs http://localhost:18787
mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18797 --seed-admin --test-hooks &
node scripts/e2e-account.mjs http://localhost:18797
mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18788 --seed-admin --test-hooks &
node scripts/e2e-admin.mjs http://localhost:18788
```

Use `localhost`, not `127.0.0.1`: WebAuthn needs a domain as RP id. Port 8787 is used by
something else on the development machine, so the mock defaults to 18787.

`build-web.sh` first runs the 7-day and yanked check on both pinned lockfiles (`Cargo.lock`,
`nsh-runner.Cargo.lock`) and `cargo metadata --locked`, before anything is compiled. Then it
copies `nsh-runner.Cargo.lock` into `.nsh/rust-describe/` and runs `nsh package` with
`scripts/locked-cargo` first on `PATH`, so every cargo call nsh makes is `--locked`: if the
pinned lockfile does not satisfy the workspace nsh generates, cargo stops with "cannot update the
lock file ... because --locked was passed" instead of resolving, downloading and building newer
crates (whose build scripts would otherwise run before any check). Afterwards it checks again that
no registry package moved. A full build takes about 3 minutes the first time; the yanked check
asks crates.io again for packages whose cached answer (`scripts/.crate-dates.json`) is older than
7 days.

### Updating the runner lockfile

When `nsh package` stops on the `--locked` error (after an NSH upgrade or a dependency change in
`Cargo.toml`), update the pins deliberately, without building:

```sh
cd frontend/.nsh/rust-describe                         # generated by the failed run
cargo update --workspace                               # or: cargo update -p <crate> --precise <ver>
python3 -I ../../scripts/check-lock-age.py Cargo.lock 7   # FIX=1 re-pins offenders
cp Cargo.lock ../../nsh-runner.Cargo.lock && cd ../.. && ./scripts/build-web.sh
```

Review the diff of `nsh-runner.Cargo.lock` before committing it. If only the names of the
generated `nsh-app-*` path crates changed, `cargo update --workspace --offline` is enough.

### Mock server

`mock-server/` is a development tool and is never shipped: `.dockerignore` excludes it,
`deploy/frontend.Dockerfile` copies only the app's own inputs (never `mock-server/` or the e2e
scripts) and fails the build if the bundle mentions the mock or its hooks, and
`deploy/tests/test_deploy.py` checks the built image. Its test hooks (`POST
/api/v1/__mock/expire-reauth`, ends the caller's re-auth window) exist only when it is started with
`--test-hooks`.

It implements the contract's shapes with `api-types`: setup, the whole login state
machine (password, TOTP, recovery code, passkey as a user's second factor, passwordless passkey,
forced password change, TOTP enrolment), `POST /auth/reauth` (+ passkey), `GET/PATCH /me`,
`POST /me/password`, TOTP enrol/verify (voluntary enrolment from a full session needs a recent
re-auth, as in the real API), passkey registration, projects (list with `q`/paging,
detail, archive, members list) and the WebSocket (hello, pong, a heartbeat event every 5 s).
Everything else answers `501 not_implemented`. It enforces CSRF like the real API (`Origin` and
`x-requested-with: code-security-scan` on writes).

It is not a security implementation: the state is in memory, TOTP accepts only `123456`, and
WebAuthn responses are checked structurally (challenge, ceremony type, known credential id), with
no signature check. Seeded users: `alice` / `alice-password-1` (user, a passkey with credential
id `alice-passkey-1`, member of Payments API and Web Shop) and `bob` / `bob-temp-password` (user,
must change the password).

### End-to-end test

`scripts/e2e-cdp.mjs` drives headless Chrome over the DevTools protocol and adds a virtual
WebAuthn authenticator holding alice's passkey. 21 steps: guard during open setup, setup (wrong
and right token), mandatory TOTP enrolment (secret, otpauth URI, QR, wrong/right code, recovery
codes), admin navigation, the nsh-base DataTable, row press -> nsh-base Dialog -> open project,
back/forward, archive through the nsh-base AlertDialog, locale switch saved by `PATCH /me` and
kept after a reload of a deep link, WebSocket, logout, deep link -> `/login` -> back to the deep
link after password + TOTP (wrong code first), a pending session held on its step, a user with a
passkey second factor (user navigation only, sees only member projects), a user on an admin page,
passwordless passkey login, forced password change (policy error, then success).

`scripts/e2e-account.mjs` and `scripts/e2e-admin.mjs` cover the account and admin pages against a
mock started with `--seed-admin` (usage in each file's header).

### End-to-end test against the real stack

`scripts/e2e-real.mjs` runs the same harness against the real backend through the reverse proxy
(the docker compose stack): TOTP codes are computed in the script (RFC 6238) from the secret the
enrolment page shows, passkeys are verified by webauthn-rs, and the step-up window is ended
through SQL to test the re-auth dialog. It needs a fresh, uninitialised deployment whose
`PUBLIC_ORIGIN` is the URL you pass (`http://localhost:<port>`, `COOKIE_SECURE=false`):

```sh
# from the repository root, with .env (PUBLIC_ORIGIN=http://localhost:18480, COOKIE_SECURE=false,
# SITE_ADDRESS=:80, HTTP_PORT=18480, HTTPS_PORT=18443, the four database passwords) and
# secrets/master_key in place (psql -U: the superuser, POSTGRES_ADMIN_USER, default postgres)
docker compose -p css-int up -d --build
TOKEN=$(docker compose -p css-int exec -T api scanctl setup-token | head -1)
SETUP_TOKEN=$TOKEN \
E2E_EXPIRE_REAUTH_CMD="docker compose -p css-int exec -T postgres psql -U postgres -d scanner -c \"UPDATE sessions SET reauthenticated_at = now() - interval '11 minutes'\"" \
  node frontend/scripts/e2e-real.mjs http://localhost:18480
docker compose -p css-int down -v
```

It covers proxy headers (CSP, nosniff, `no-store`, `x-request-id`), first-run setup with
mandatory TOTP enrolment, cookie flags behind the proxy, the WebSocket hello through the proxy,
logout/login with TOTP, user creation and the forced password change, project creation, stage URL
and members (reader, then resolver), GitHub credential creation (hint only), step-up by password
and by TOTP (cookie rotation), voluntary TOTP enrolment on a full session asking for re-auth, locale persistence over a reload, deep links and reloads, the audit
log, a user's restricted view plus direct API calls refused by the backend (403/404, CSRF),
passkey registration and passwordless and second-factor passkey login on a CDP virtual
authenticator, and an admin recovery-code login (single use).

## Architecture

- **One context, `AppCtx`** (`src/app.rs`, `Copy`): signals for the route, the session (`me`),
  setup state, toasts, the re-auth dialog and the WebSocket status. Pages get it as their first
  argument. Tasks that must survive the page (logout, locale save) use `ctx.spawn_app(..)`;
  page work uses `spawn`/`load`, which is cancelled when the page goes away.
- **Routing:** NSH 0.10 has no router. `route.rs` parses URLs into `Route`; `AppCtx::go` applies
  the guard, writes the URL with `set_app_url_with(path, Push/Replace)` and swaps the page; the
  `run` loop follows back/forward via `next_app_url_change()`. Pages render `untracked`, so a page
  is built once per navigation.
- **Guard** (`route::guard`, unit-tested): while setup is open everything goes to `/setup`;
  pending sessions are held on their step (`/login/second-factor`, `/login/change-password`,
  `/login/enrol-totp`); anonymous users go to `/login` and the requested page is kept as the
  return target; users on admin pages see "not allowed" (URL kept). The backend enforces
  everything; the guard only decides what is shown.
- **API client** (`src/api`): absolute URLs from the page origin + `/api/v1`; `accept: json`,
  `cache: no-store`; `x-requested-with: code-security-scan` on every non-GET request; the error
  envelope becomes `ApiError::Api { status, body }` with translated messages (`error.<code>`) and
  field reasons (`common.reason.<reason>`). `401 unauthenticated` anywhere ends the session
  (toast, `/login`); a pending-state `403` refreshes the session and reroutes. Login-flow calls
  handle their errors themselves.
- **WebSocket and WebAuthn** (`src/web`): NSH 0.10.1 still has no Rust WebSocket API, so the app
  uses `web-sys`. JS callbacks only queue values and wake a task started with NSH's `spawn`;
  signals are touched only in that task (touching them from a JS callback kills the engine).
  WebAuthn calls `navigator.credentials.get/create` through `web-sys`/`js-sys`, converts the
  contract's base64url JSON options to `ArrayBuffer`s and the credential back to JSON.
- **i18n:** every module has a `Dict { prefix, entries: &[(key, en, cs)] }`; `i18n::install`
  loads all of them; `t!("key", name = value)` with `%{name}` placeholders. Unit tests check that
  keys start with the module prefix, are unique, are non-empty in both languages, use the same
  placeholders, and that every `ErrorCode` has a message. The user's locale comes from `/me` and
  is saved through `PATCH /me`.

## Building blocks (`src/ui`)

| Need | Use |
|---|---|
| Page frame | `page(|| t!("x.title"), content)`, `section(title, content)`, `muted_text(..)`, `badge(..)`, `loading()` |
| Buttons | `button(label, on_press)`, `button_with(Variant::Primary/Secondary/Destructive/Ghost, label, busy: Option<Signal<bool>>, on_press)`, `link_button(label, on_press)` |
| Form fields | `text_field(label, value: Signal<String>)`, `password_field(..)`; chain `.errors(form_errors, "field_name")`, `.on_submit(f)`, `.one_time_code()`, `.new_password()`, `.username()`, `.email()`, `.max_length(n)`, `.placeholder(..)`, `.readonly()`, `.width(pt)`; `choice_field(label, Signal<T>, vec![(value, Rc::new(|| label))])` |
| Form errors | `let errors = FormErrors::new();` then `errors.set(&api_error)` (marks fields from `fields[]`), `errors.set_field(name, reason)`, `errors.clear()`, `errors.general()` (element) |
| Loading data | `let s = signal(Loadable::Loading); load(s, async move { endpoints::x(ctx, ..).await });` then `show(s, |value| view)` |
| Table | `data_table_view(vec![column("key", || t!(..), |row: &T| text).width(160.0).grow(1.0)], move || rows(), Some(Rc::new(move |row: T| ..)))` (nsh-base `DataTable`, read-only, row press; rebuilt on a language change because nsh-base 0.10.1 never redraws column titles) |
| Current time | `crate::clock::now_utc()` — never `OffsetDateTime::now_utc()`, `SystemTime::now()` or `Instant::now()`, which panic on wasm (a unit test enforces it) |
| Pagination | `pager(page: Signal<u32>, per_page, total: Signal<u64>)`; `page_count(total, per_page)` |
| Confirm | `if confirm(title, text, confirm_label, destructive).await { .. }` (nsh-base `AlertDialog`) |
| Modal | `modal(move || open(), || t!(..), on_cancel, move || content())` (nsh-base `Dialog` + backdrop) |
| Step-up | `with_reauth(ctx, || endpoints::x(ctx, ..)).await`: on `reauthentication_required` it opens the re-auth dialog (password / TOTP / passkey, as the account allows) and retries once |
| Toasts | `ctx.toast_success(text)`, `ctx.toast_error(&api_error)` |
| Passkeys | `ui::passkey::register_passkey(ctx, name).await` (start -> `navigator.credentials.create` -> finish), `assert_passkey(challenge)`, `supported()` |
| QR code | `ui::qr::qr_code(text, size)` (local SVG, never a third-party service) |
| API | `crate::api::endpoints::*`, one function per endpoint, e.g. `list_users(ctx, &UserListQuery)`, `create_user(ctx, &CreateUserRequest)`; errors are `ApiError` (`.message()`, `.is(ErrorCode::X)`, `.field_message("f")`) |
| Navigation | `ctx.navigate(Route::AdminUser { id })`, `ctx.replace(..)`; `ctx.is_admin()`, `ctx.me.get()` |

`src/pages/projects/list/mod.rs` is the reference page: search, `load`, `data_table_view`,
`pager`, row press -> `modal`, admin-only archive with `confirm`, toast, reload.

## Conventions for page authors

Every stage-1 route is already registered (`route.rs`, `pages/mod.rs`, dictionaries in
`pages::DICTS`). **Work only inside your page's directory**; no shared file needs editing.

| Route | Directory | Entry point | Key prefix |
|---|---|---|---|
| `/projects` | `src/pages/projects/list/` | `screen(ctx)` | `projects.` |
| `/projects/:id[/members\|/settings]` | `src/pages/projects/detail/` | `screen(ctx, id: String, tab: ProjectTab)` | `project_detail.` |
| `/account` | `src/pages/account/profile/` | `screen(ctx)` | `account_profile.` |
| `/account/security` | `src/pages/account/security/` | `screen(ctx)` | `account_security.` |
| `/admin/users` | `src/pages/admin/users/` | `screen(ctx)` | `admin_users.` |
| `/admin/users/:id` | `src/pages/admin/user_detail/` | `screen(ctx, id: String)` | `admin_user_detail.` |
| `/admin/projects/new` | `src/pages/admin/project_new/` | `screen(ctx)` | `admin_project_new.` |
| `/admin/github-credentials` | `src/pages/admin/github_credentials/` | `screen(ctx)` | `admin_github_credentials.` |
| `/admin/audit-log` | `src/pages/admin/audit_log/` | `screen(ctx)` | `admin_audit_log.` |

Rules:

1. Keep the signature `pub fn screen(ctx: AppCtx, ..) -> impl IntoElement`. It runs once per
   navigation (untracked); put reactive parts in closures, `when`, `dynamic`, `each`.
2. Texts go in your `i18n.rs` `DICT`, every key starts with `PREFIX` + `.`, both `en` and `cs`
   are filled, placeholders are `%{name}` and match. Use `common.*` and `error.*` keys freely;
   do not add keys to them. `cargo test --lib` checks all of this.
3. More files are fine inside your directory (declare them in your `mod.rs`), e.g.
   `detail/members.rs`, `detail/settings.rs`.
4. Call the API only through `crate::api::endpoints`. Show API errors with `ApiError::message()`
   / `FormErrors::set` so the contract's codes and field reasons are translated. Never parse
   error strings.
5. Wrap calls that the contract marks "needs re-auth" in `with_reauth`. The admin-only guard is
   already applied for `/admin/*`; inside shared pages hide admin-only controls with
   `ctx.is_admin()` (the backend still decides).
6. Long-lived work that must survive leaving the page goes through `ctx.spawn_app(..)`; normal
   page loads use `load`/`spawn` so they are cancelled with the page.
7. If you need a new endpoint function, a new building block or a contract change, ask the shell
   owner instead of editing shared files.

## NSH 0.10.1 notes

- 0.10.1 has no API changes over 0.10.0. The 0.10.0 breaking changes (ComboboxRef/SliderRef,
  macOS signing, wgpu 30, updater/package APIs, `non_exhaustive` enums, theme tokens, event and
  focus order, JS engine OOM handling, stricter style validation, testing modality) did not
  affect this code.
- Still **no Rust WebSocket API** (only the TSX/JS `WebSocket` and the `websocket` module) and
  **no router**: the `web-sys` WebSocket glue and our own routing stay.
- Useful facts: `AutoFill` and `ImageSrc` live in `nsh_core::element`, not the prelude;
  accessibility is `.role(AccessibilityRole::..)` / `.label(..)`; `overlay()` (fixed, above
  the page) is needed for popups such as the user menu, because later siblings are painted and
  hit-tested above an absolutely positioned child; `DataTableColumn` is `non_exhaustive`
  (build it from `default()`).
- Dependency rule (ADR 0010): the user granted an exception for NSH 0.10.1. Crates it forces that
  are younger than 7 days on 2026-12-18 (and only these; `check-lock-age.py` lists them as
  `EXCEPTION`, `LOCK_AGE_STRICT=1` disables the exception):
  - app `Cargo.lock`: `nsh-base`, `nsh-core`, `nsh-macros` 0.10.1;
  - `nsh-runner.Cargo.lock`: all 26 `nsh-*` 0.10.1 crates and `quickjs-jit`, `quickjs-jit-core`,
    `quickjs-jit-macro`, `quickjs-jit-stdlib`, `quickjs-jit-sys` 0.15.1 (published 2026-12-17,
    required with `=` by `nsh-js` 0.10.1).
  - `nsh-gpu` 0.10.1 pins `wasm-bindgen =0.2.129`, so the app pins `wasm-bindgen 0.2.129`,
    `js-sys`/`web-sys 0.3.106` and the CLI 0.2.129 (all older than 7 days).
- `eprintln!` does not reach the browser console; `app::log_line` is used for diagnostics.
