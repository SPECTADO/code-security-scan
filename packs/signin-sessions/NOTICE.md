# Notice for the signin-sessions pack

The checks, questions and rules in this pack are our own work (Apache-2.0, see the repository
`LICENSE`). Some checks started as an idea in a public checklist. Those ideas were rewritten in our
own words as a question over source code or as a rule; no text was copied. The sources are listed
here so that the attribution stays with the pack.

## claude-red (MIT)

Source: the `SnailSploit/claude-red` repository, skill files `SKILL.md`. The skills describe
black-box testing steps. We took only the subject of each (what kind of mistake to look for) and
wrote a code-review check for it.

| check | source skill |
|---|---|
| `signin-sessions.cookie-flags` | `offensive-jwt` (cookie storage advice) |
| `signin-sessions.token-in-web-storage` | `offensive-jwt` (secure token storage) |
| `signin-sessions.jwt-algorithm` | `offensive-jwt` (algorithm attacks, pin the algorithm) |
| `signin-sessions.jwt-secret-in-code` | `offensive-jwt` (weak and written-down secrets) |
| `signin-sessions.jwt-no-expiry` | `offensive-jwt` (short-lived tokens) |
| `signin-sessions.jwt-claims-unchecked` | `offensive-oauth` (strict issuer and audience validation) |
| `signin-sessions.jwt-header-trust` | `offensive-jwt` (header injection (kid, jku)) |
| `signin-sessions.jwt-sensitive-payload` | `offensive-jwt` (information disclosure through the payload) |
| `signin-sessions.secret-compare` | `offensive-jwt` (timing attacks on signatures) |
| `signin-sessions.reset-token-weak` | `offensive-business-logic` (password reset flows) |
| `signin-sessions.reset-keeps-sessions` | `offensive-jwt` (tokens that outlive a password change) |
| `signin-sessions.admin-role-check` | `offensive-api-abuse` (privileged function access (BFLA)) |
| `signin-sessions.oauth-redirect-uri` | `offensive-oauth` (redirect address validation) |
| `signin-sessions.oauth-state-missing` | `offensive-oauth` (state and PKCE) |
| `signin-sessions.oauth-account-linking` | `offensive-oauth` (account takeover chains) |

The other checks in this pack (`signin-sessions.password-hashing`, `signin-sessions.session-fixation`, `signin-sessions.login-user-enumeration`, `signin-sessions.reset-host-header`) are our own.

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
