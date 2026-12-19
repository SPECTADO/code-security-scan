# 0013 — Frontend web glue: own URL routing, small web module for browser-only APIs

- **Status:** Superseded by [0023](0023-react-frontend-replaces-nsh.md) (2026-12-19); the NSH
  frontend is removed.
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The NSH prototype (ADR 0002, `frontend/README.md`) showed that NSH covers rendering, input,
`fetch` and i18n for Rust app code on the web target, but has no router and no Rust API for
browser-only features: WebSocket exists only for TSX, WebAuthn not at all. Setting NSH signals
directly from JavaScript callbacks crashes the engine ("no reactive runtime: signals are used on
the engine thread"). In addition, `nsh package` generates its own runner workspace and ignores the
app's `Cargo.lock`, so a fresh build resolved crates younger than 7 days.

## Decision
- **Routing:** the app owns a `Route` enum (parse from and render to a path, unit-tested). It reads
  the URL with `app_url()` at startup, writes it with
  `set_app_url_with(path, HistoryBehavior::Push | Replace)`, and follows back/forward through
  `next_app_url_change()`. The static host serves `index.html` for extension-less paths (deep
  links). Route guards only decide what the UI shows; the backend enforces access.
- **Browser-only features** (WebSocket and WebAuthn `navigator.credentials.create/get`; see `frontend/src/web/`) live
  behind one small `web` module compiled for `wasm32` only, using `web-sys`/`wasm-bindgen`.
  The bridge is **queue plus spawn**: JS callbacks only push events into a queue and wake a waker;
  a task started with NSH's `spawn` drains the queue on the engine thread and updates signals.
  No signal is touched from a JS callback. `wasm-bindgen-cli` is pinned to the exact version of
  the linked `wasm-bindgen` crate.
- **Pinned runner lockfile:** `frontend/nsh-runner.Cargo.lock` seeds the runner workspace that
  `nsh` generates before every build; the build script checks all lockfiles for crates younger
  than 7 days afterwards (`frontend/scripts/check-lock-age.py`). NSH crates themselves are at
  0.10.1 by explicit user exception, together with the crates it strictly requires
  (`quickjs-jit*` 0.15.1, the `wasm-bindgen =0.2.129` pin; list in ADR 0010).
- **NSH 0.10.1 (2026-12-18):** verified again on 0.10.1: still no Rust WebSocket API, no WebAuthn
  API and no router, so the `web` module and the own routing stay. No Rust router or WebSocket
  API is planned to be relied on until NSH ships one.

## Consequences
- The glue is our code and runs only on the web target; native builds (out of scope) would need
  their own implementation behind the same module interface.
- NSH upgrades must re-check `app_url`/`set_app_url_with`/`next_app_url_change` and `spawn`, and
  regenerate the runner lockfile under ADR 0010.
- If NSH later ships Rust WebSocket/WebAuthn APIs, the `web` module can be replaced without
  touching screens.

## Alternatives considered
- Third-party router crate: none targets NSH; the route set is small.
- Updating signals directly from JS callbacks: crashes the engine (observed in the prototype).
- TSX components for WebSocket/WebAuthn: splits the UI across two languages and toolchains.
- Letting `nsh` resolve the runner workspace freely: violates ADR 0010 on every fresh build.
