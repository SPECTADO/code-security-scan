---
id: hunters/brief_secrets_crypto
version: 1.0
schema: none
group: hunters
inputs:
---
secrets_crypto: hard-coded secrets (gitleaks hits are given with the secret
redacted), weak or broken algorithms (MD5, SHA-1 for passwords, ECB, static IVs, short keys),
predictable randomness used for tokens or ids, disabled TLS certificate verification, and password
storage without a slow salted hash. A secret in test fixtures or examples matters less than one in
code that runs in production; say which it is.
