# Security policy

## Status

Code Security Scan is an **experimental** project in early development. It is **not production
ready** and has **not been security audited**. APIs and the database schema change without
migration paths. Do not expose it to the internet and do not run it with data you cannot afford
to lose. See the warning at the top of [`README.md`](README.md).

There are no supported release versions yet; only the latest state of the default branch is
considered.

## Reporting a vulnerability

Please report vulnerabilities **privately** with GitHub private vulnerability reporting on the
repository SPECTADO/code-security-scan: open the repository on GitHub, choose "Security", then
"Report a vulnerability". Do not open a public issue or pull request for a vulnerability.

Please include the affected component, the steps to reproduce, the impact you expect, and the
commit you tested. We will answer as time allows; this is an early project and no response time
is promised.

## Scope

In scope: this repository's code and its Docker Compose deployment files (authentication,
sessions, access control, secrets at rest, the proxy configuration, the frontend).
Out of scope: vulnerabilities in third-party dependencies that are not reachable through this
project (report those upstream), and issues that need access to the host, the database or the
master key.

## Known limitations

Documented design limits are listed in [`docs/deployment.md`](docs/deployment.md) (for example,
the bundled proxy does not support running behind another proxy or load balancer yet) and in the
ADRs under [`docs/adr/`](docs/adr/).
