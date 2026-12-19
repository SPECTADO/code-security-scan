# 0010 — Dependency policy: 7-day release age, exact pins, committed lockfile

- **Status:** Accepted; the NSH 0.10.1 exception and the NSH runner lockfile parts are superseded
  by [0023](0023-react-frontend-replaces-nsh.md) (2026-12-19). npm dependencies follow the same
  rules (pnpm `minimumReleaseAge` 7 days, exact pins, committed `pnpm-lock.yaml`; ADR 0023).
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
Supply-chain attacks often ship as fresh releases that are yanked within days. The scanner
handles secrets and source code, so its own dependencies must be conservative.

## Decision
- Only versions public for at least 7 days are used (check `https://crates.io/api/v1/crates/<name>/versions`).
- Direct dependencies are pinned exactly (`=x.y.z`) in `[workspace.dependencies]` of the root
  `Cargo.toml`; crates refer to them with `workspace = true`.
- `Cargo.lock` is committed. Transitive versions are resolved with a publish-time cutoff:
  `__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS=nightly cargo generate-lockfile -Zunstable-options --publish-time <today minus 7 days>T00:00:00Z`
  (or `cargo update -Zunstable-options --publish-time …` for updates). Stage 1 used the cutoff
  `2026-12-11T00:00:00Z`.
- The toolchain is pinned in `rust-toolchain.toml`.
- **Fragility of the cutoff:** `--publish-time` is an unstable cargo flag, reached here only
  through `__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS` and `-Zunstable-options` on a stable
  toolchain. It may change or disappear in any cargo release. If it does, the fallback is to
  resolve normally and check the lockfile age afterwards (as `frontend/scripts/check-lock-age.py`
  does), downgrading any crate younger than 7 days.
- Nothing is installed via `curl | sh`. Container base images are pinned by tag (and digest in
  production).

## Exceptions
- **NSH 0.10.1** (2026-12-18, decided explicitly by the user, Ladislav Soukup): `nsh-cli`,
  `nsh-core`, `nsh-base` and whatever those strictly require are used at 0.10.1 although it was
  published less than 7 days earlier. Every other crate, including those the NSH runner workspace
  resolves on its own, still follows this policy (see ADR 0002 and ADR 0013). The crates this
  forces, checked on 2026-12-18 (`frontend/README.md` and `frontend/scripts/check-lock-age.py`
  hold the current list; the script prints them as `EXCEPTION`, and `LOCK_AGE_STRICT=1`
  disables the exception):
  - app `frontend/Cargo.lock`: `nsh-base`, `nsh-core`, `nsh-macros` 0.10.1;
  - `frontend/nsh-runner.Cargo.lock`: all 26 `nsh-*` 0.10.1 crates and `quickjs-jit`,
    `quickjs-jit-core`, `quickjs-jit-macro`, `quickjs-jit-stdlib`, `quickjs-jit-sys` 0.15.1
    (published 2026-12-17, required with `=` by `nsh-js` 0.10.1; no way to avoid them while using
    NSH 0.10.1);
  - `nsh-gpu` 0.10.1 requires `wasm-bindgen =0.2.129`, so the app pins `wasm-bindgen 0.2.129`,
    `js-sys` and `web-sys` 0.3.106, and the `wasm-bindgen-cli` 0.2.129 (all older than 7 days).
- **Accepted gap:** the transitive crates of the build tools `nsh-cli` and `wasm-bindgen-cli`,
  installed with `cargo install --locked`, are not age-checked. Only the lockfiles of the app,
  the NSH runner workspace and the backend are. These tools run at build time only and are not
  part of the shipped binaries, but they do execute on the build machine. This gap is known and
  accepted (decided 2026-12-19 together with the publication of the repository).

## Consequences
- Security fixes in very new releases need a conscious exception (record it in the PR).
- Updating needs the cutoff command above rather than a plain `cargo update`.
