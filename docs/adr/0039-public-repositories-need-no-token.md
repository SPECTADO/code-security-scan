# 0039 — Public repositories need no GitHub token; anonymous visibility check in the worker

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Ladislav Soukup (decision: a project whose GitHub repository is public needs no
  token), Claude (the technical design below). Extends ADR 0021 and ADR 0038.

## Context
Until now a project could only be scanned with a GitHub credential, even when its repository is
public and an anonymous clone would work. Asking for a token there adds friction and stores a
credential the scanner does not need. The backend has to find out whether a repository is public,
keep that answer current, and refuse a scan when the answer changes.

## Decision
- **Readiness** of a project is "has a GitHub credential **or** its repository was verified public"
  (`bench_local` projects need neither). `Project` carries `repo_visibility` (`unknown`, `public`,
  `private_or_missing`), `repo_visibility_checked_at` and `scan_ready`. `unknown` without a
  credential is not ready.
- **The check is anonymous and runs in the worker**, the only service with GitHub egress, as the job
  `github.repo_visibility` (payload `{project_id}`, dedupe per project, 6 attempts with backoff). It
  never sends a token, even when the project has one. The API enqueues it on project creation and
  when `repo_url` or the credential changes; a changed `repo_url` resets the stored value to
  `unknown` at once. A scan of a credential-less project re-runs the check at scan start.
- **Endpoint: git smart-HTTP discovery, not the REST API.**
  `GET https://github.com/<owner>/<repo>.git/info/refs?service=git-upload-pack`: `200` with the
  `application/x-git-upload-pack-advertisement` content type and the `# service=git-upload-pack`
  pkt-line means public; `401`/`404` mean private or missing (GitHub does not distinguish them
  anonymously); anything else, including `403`, `429`, `5xx` and network errors, means unknown.
  Reasons: anonymous REST calls are limited to 60 per hour per IP address and shared by everything
  behind the deployment's address, while this check runs on every project change and every
  credential-less scan start; the git endpoint is the one the clone uses, so "public" means exactly
  "an anonymous clone works"; it needs no second host on the egress path.
- **Network rules:** host `github.com` only (ADR 0021); every resolved address passes
  `net_policy::check_address` and the connection goes to the checked address; TLS with the bundled
  web PKI roots; redirects only within `https://github.com` (renamed repositories), at most 3; a
  redirect to another host is refused (result unknown). The worker reaches `github.com:443`
  directly (compose network `egress`), not through the sandbox proxy.
- **Storage is compare-and-set:** a result is stored only if `repo_url` is still the checked one;
  otherwise the new URL is checked. A change between known values is audited as
  `project.repo_visibility_change` (actor `system`); every stored result publishes the invalidation
  hint `project.repo_visibility.updated`.
- **A repository that turned private** fails the scan with the typed `scans.error_code`
  `repository_not_public` (`repository_visibility_unknown` when GitHub could not be asked), stores
  `private_or_missing`, and the project stops being ready until a credential is assigned or the
  repository is public again; scheduled runs are then recorded as skipped.

## Consequences
- Public projects are scanned without any stored credential; the GitHub-reported repository size
  (a REST call) is not asked for them, so only the working-tree limits apply.
- An unreachable GitHub leaves credential-less projects `unknown` (not ready) until a retry
  succeeds; projects with a credential are unaffected.
- A wrong "public" answer gains an attacker nothing: it only spares the token, and the anonymous
  clone then fails with `repository_not_accessible`.
- Rejected: the REST API (rate limit, second host); checking in the API (the API has no GitHub
  egress by design); trusting the project form (an admin's claim is not evidence).
