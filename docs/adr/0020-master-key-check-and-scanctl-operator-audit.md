# 0020 — Master key check at startup; operator identity and audit for `scanctl`

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal). Decided by Claude during the stage-1
  security review, not in a prior discussion. Open for the user to revise.

## Context
ADR 0011 keys secrets by a key id. A wrong key under a known id (restored from the wrong backup,
regenerated) would pass startup, fail every decryption and seal new secrets with a different key
under the same id. Maintenance commands that change data or break glass also left no trace of who
ran them.

## Decision
1. **Keyring check** (`app_core::secrets::verify_keyring`, `crates/core/src/secrets.rs`), run by
   `api` at startup and by `scanctl reencrypt-secrets` before it touches secrets:
   - every `key_id` used in `secrets` must be in the keyring, otherwise a configuration error;
   - every key in the keyring must open its check value in `master_key_checks`
     (plaintext constant, AAD `master-key-check:<id>`). A missing check value is written on first
     sight; for an id that already sealed secrets, one of them must decrypt first. A failure stops
     the service.
2. **Operator identity:** `scanctl` takes `--operator` / `SCANCTL_OPERATOR` and `--reason`
   (`crates/cli/src/main.rs`). `user reset-mfa`, `user unlock`, `sessions revoke-all` and
   `reencrypt-secrets` refuse to run without an operator name. Audit entries have actor kind
   `cli` labelled with the operator; the user-agent field records tool version, `HOSTNAME` and
   the reason. `$USER` is deliberately not used (unset in the container, caller-controlled).
   The operator name is asserted by the caller and not authenticated.
3. **`reencrypt-secrets`** works in batches of `REENCRYPT_BATCH` (100) rows, each batch in its own
   transaction that also writes a `secrets.reencrypted` audit entry (count, source key ids, target
   key id), so a run that fails half-way leaves an exact trail.

## Consequences
- A wrong key stops the service at startup instead of failing at runtime.
- Tests: `keyring_check_refuses_a_wrong_key` and related tests in `crates/cli/tests/scanctl.rs`.
- **Known gap:** the code does not check the permissions or ownership of the master key file
  (`MASTER_KEY_FILE` and the retired-keys file are read as-is in `crates/core/src/crypto.rs`).
  Permissions are only documented in `docs/deployment.md` ("Master key file permissions").
- Because `keyed_hash` uses the active key, rotating it changes login-name labels (ADR 0018).

## Alternatives considered
- Trust the configured key: simplest, but a wrong key fails late and silently corrupts new data.
- Use `$USER` as operator: spoofable and empty in containers.
