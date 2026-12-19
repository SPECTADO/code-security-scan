# 0011 — Secrets at rest: XChaCha20-Poly1305 with a rotatable master keyring

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The database stores GitHub tokens, TOTP seeds, and later LLM keys and test-account credentials.
A database dump or backup must not reveal them.

## Decision
- Every encrypted value lives in one table, `secrets(id, purpose, key_id, ciphertext)`, referenced
  by id from the owning row (`totp_credentials.secret_id`, `github_credentials.token_secret_id`).
- AEAD XChaCha20-Poly1305 (192-bit random nonce). `ciphertext = nonce || ciphertext || tag`.
  AAD = `"<purpose>:<secret id>"`, binding each ciphertext to its row and purpose.
- Master key: 32 random bytes from `MASTER_KEY` or `MASTER_KEY_FILE` (Docker secret),
  identified by `MASTER_KEY_ID`. Rotation: deploy a new active key, keep old keys as
  decrypt-only in `MASTER_KEYS_RETIRED`, run `scanctl reencrypt-secrets`, then remove them.
- **No orphans:** deleting or replacing an owning row (TOTP credential on disable, MFA reset,
  enrolment restart or user delete; GitHub credential on delete or token replacement) deletes its
  `secrets` row in the same transaction.
- Secret values are write-only through the API; plaintext is only used server-side (worker,
  auth) and never logged or put into audit summaries.

## Consequences
- Losing the master key makes all secrets unrecoverable (admins re-enter tokens, users re-enrol
  TOTP). Back the key up separately from database backups.
- One table to re-encrypt on rotation; owning rows never change during rotation.

## Alternatives considered
- AES-256-GCM: equally fine, but 96-bit nonces need more care with random generation at volume.
- Postgres `pgcrypto`: keys would travel to the database server in queries.
- External KMS/Vault: stronger, but an extra dependency for on-prem installs; can be added later
  behind the same `Keyring` interface.
