---
id: hunters/brief_authz
version: 1.0
schema: none
group: hunters
inputs:
---
authz: missing or broken authentication and access control. Look for routes without the
authentication their neighbours have, object access by id without an ownership or tenant check
(IDOR), role checks that can be bypassed, privilege escalation, CSRF on state-changing requests with
cookie sessions, weak session and token handling (JWT signature or algorithm not verified, tokens
that never expire, cookie flags missing in code), and mass assignment of fields such as role or
owner. Compare each entry point's middleware chain with the threat model's roles.
