# 0014 — Passkey registration prefers discoverable credentials

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
Passkeys are used as a second factor and for passwordless login (ADR 0004). Passwordless login
needs a discoverable (resident) credential, because the server does not know the user before the
authenticator answers. `webauthn-rs` `start_passkey_registration` sends `residentKey:
"discouraged"`. Authenticators that can choose (security keys, Chrome's virtual authenticator,
some password managers) then create a non-discoverable credential that passwordless login can
never find.

## Decision
- The registration options are changed after `webauthn-rs` creates them: `residentKey:
  "preferred"` and `requireResidentKey: false` (`crates/auth/src/passkey.rs`,
  `start_registration`).
- The authenticator creates a discoverable credential when it can, and registration still
  succeeds when it cannot. `webauthn-rs` does not check this option in
  `finish_passkey_registration`, so the change affects only the outgoing options.
- User verification stays required.

## Consequences
- Passwordless login works for passkeys created on authenticators that support discoverable
  credentials.
- Trade-off: on older security keys a discoverable credential uses one of a small, fixed number
  of resident-key slots, so a user can run out of slots.
- Credentials created by an authenticator that cannot store discoverable credentials still work
  as a second factor but not for passwordless login.
- A `webauthn-rs` upgrade must be checked for changes in how it builds or validates these options.

## Alternatives considered
- Keep the library default (`discouraged`): no slot use, but passwordless login fails for many
  credentials without a clear reason for the user.
- `required`: guarantees passwordless login but rejects authenticators without resident-key
  support and always uses a slot.
