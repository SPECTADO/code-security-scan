# 0002 — Native Shell (Rust/WASM) frontend as a separate service; React fallback

- **Status:** Superseded by [0023](0023-react-frontend-replaces-nsh.md) (2026-12-19). The single
  origin and the untrusted-client rule carry over into ADR 0023.
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The user wants the UI in Rust with Native Shell (nsh.dev), web target. NSH is young; there is a
risk it does not cover routing, forms or WebAuthn well enough.

## Decision
- The frontend is a separate service (static WASM bundle served by its own container) and talks
  to the backend only over REST and WebSocket.
- One reverse proxy exposes a **single origin**: `/api/*` -> API service, everything else ->
  frontend. This keeps cookies `SameSite=Strict`, avoids CORS entirely and allows a strict
  `Origin` check (ADR 0004).
- The frontend is an untrusted client: every authorisation and validation decision is enforced in
  the backend. The frontend reuses `crates/api-types` for request/response types.
- Stage 1 starts with an NSH prototype. If NSH fails on essential needs, the fallback is a React
  SPA against the same API; the backend does not change.
- **Prototype result (2026-12-18, `frontend/README.md`):** proven end to end in headless Chrome —
  URL routing with deep links and back/forward, login with password and then an OTP step, the
  route guard, en/cs switching without reload, the WebSocket (via our own web glue, ADR 0013) and
  sign-out. **WebAuthn (passkeys) is not yet proven** from the NSH web target; it remains the open
  prototype question and must be proven before the passkey UI is built (fallback for that screen
  only: the same web-glue module, ADR 0013).
- **NSH version:** NSH (`nsh-cli`, `nsh-core`, `nsh-base` and whatever those strictly require) is
  used at **0.10.1**, by explicit decision of the user (Ladislav Soukup) on 2026-12-18, as an
  exception to the 7-day release-age rule of ADR 0010. (The prototype itself was built with 0.9.0,
  the newest release that met the rule at the time.) All other dependencies still follow
  ADR 0010.
- UI languages: English and Czech, chosen per user (`users.locale`); built for more languages.

## Consequences
- Frontend technology can be swapped without backend changes.
- The proxy configuration is part of the deployment contract (Docker Compose).
- WebAuthn calls (`navigator.credentials`) must be reachable from the NSH web target (via
  `web-sys`/JS interop, ADR 0013); this is still unproven.
- NSH is young and fast-moving (0.5 to 0.10 in five weeks); upgrades are deliberate, pinned and,
  apart from the 0.10.1 exception, follow ADR 0010.

## Alternatives considered
- Backend serving the UI: couples release cycles and complicates the React fallback.
- Separate origins with CORS: weaker cookie/CSRF story, more configuration.
