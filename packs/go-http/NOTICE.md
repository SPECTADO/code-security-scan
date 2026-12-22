# Notice for the go-http pack

The checks, questions and rules in this pack are our own work (Apache-2.0, see the repository
`LICENSE`). Some checks started as an idea in a public checklist. Those ideas were rewritten in our
own words as a question over Go source code or as a rule; no text was copied. The sources are listed
here so that the attribution stays with the pack.

## claude-red (MIT)

Source: the `SnailSploit/claude-red` repository, skill files `SKILL.md`. The skills describe
black-box testing steps. We took only the subject of each (what kind of mistake to look for) and
wrote a code-review check for it.

| check | source skill |
|---|---|
| `go-http.security-headers` | `api-security` (security header audit) |
| `go-http.cors-credentials-any-origin` | `offensive-api-security` (CORS testing) |
| `go-http.rate-limit` | `offensive-api-security` (brute-force and limit probing) |
| `go-http.request-body-limit` | `offensive-api-abuse` (large payloads, resource consumption) |
| `go-http.upload-handling` | `offensive-api-abuse` (file upload and resource consumption) |
| `go-http.error-text-to-client` | `offensive-api-security` (information exposure) |
| `go-http.bind-mass-assignment` | `offensive-api-security` (mass assignment) |
| `go-http.sql-owner-scope` | `offensive-idor` (object-level authorisation) |
| `go-http.request-url-fetched` | `offensive-ssrf` (server-side request forgery) |
| `go-http.redirect-to-request-value` | `offensive-open-redirect` (open redirect) |
| `go-http.debug-endpoints` | `offensive-api-security` (exposed debug endpoints) |
| `go-http.jwt-method-not-pinned` | `offensive-jwt` (algorithm confusion) |

The other checks in this pack (`go-http.server-timeouts`, `go-http.client-ip-trust`,
`go-http.cors-origin-check`, `go-http.middleware-order`, `go-http.param-error-ignored`,
`go-http.ignored-security-error`, `go-http.file-server-root`, `go-http.file-path-from-request`,
`go-http.sql-built-from-strings`) are our own.

The notice that the MIT licence asks us to keep (copied from the `LICENSE` file of
`SnailSploit/claude-red` on 2026-12-22):

    Copyright (c) 2024-2025 SnailSploit / Kai Aizen

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software
    and associated documentation files (the "Software"), to deal in the Software without
    restriction, including without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
    Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or
    substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
    BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
    DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## ARTEX (AGPL-3.0)

Ideas only, no text and no code. See the repository `NOTICE`.
