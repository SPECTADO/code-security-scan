# 0021 — Stage URL and repository URL validation; stage host policy open

- **Status:** Accepted for the stage-1 validation; Proposed for the stage-URL host policy
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal). The validation was decided by Claude during
  the stage-1 security review; open for the user to revise.

## Context
`repo_url` and `stage_url` of a project will drive stage-2 actions: building GitHub API paths and
checkout directories, and later probing the stage environment. Lenient parsing allows path
traversal (`.`, `..`), header injection (CR/LF) and parser differentials (backslash, whitespace).

## Decision (implemented, `crates/api/src/validate.rs`)
- **`repo_url`:** must be `https://github.com/<owner>/<repo>`. Owner: 1–39 ASCII letters, digits
  or hyphens, not starting with a hyphen. Repo: 1–100 of `[A-Za-z0-9_.-]`, not only dots.
  `normalise_repo_url` trims whitespace and strips a trailing `/` and `.git`. Mirrors the
  `projects_repo_url_segments` CHECK.
- **`stage_url`:** rejected if longer than 2048 characters, or if it contains any control
  character, whitespace or backslash, or if the scheme is not `http`/`https`, the host is missing,
  or it carries credentials. The stored value is the parser's serialisation (lower-cased scheme
  and host, so what is stored is what was validated), without the trailing `/` of an empty path.
- Tests: unit tests in `validate.rs`, `project_urls_are_strict` in
  `crates/api/tests/hardening.rs`.

## Open decision (Proposed, for stage 2/4)
The validation does **not** restrict which hosts a `stage_url` may name: loopback, private,
link-local and cloud-metadata addresses (e.g. `169.254.169.254`) are accepted. A host policy
must be decided before any stage-2 code fetches a stage URL: resolve and check the address at
connection time (against DNS rebinding and redirects), block loopback/internal/metadata ranges by
default, with an explicit operator allow-list for legitimate internal stages. Until then the
stage URL must not be requested by any service.

## Consequences
- Stored URLs are canonical and safe to embed in paths and headers.
- An admin- or user-entered stage URL is a latent SSRF vector until the host policy exists.

## Alternatives considered
- Check hosts at input time only: bypassed by DNS changes after validation.
- Accept any URL and sanitise later: leaves every consumer to repeat the work.
