# Notice for the Next.js pack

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
| `nextjs.server-action-no-auth` | `offensive-api-security` (function-level authorisation) |
| `nextjs.server-action-owner` | `offensive-idor` (object-level authorisation) |
| `nextjs.api-route-no-auth` | `offensive-api-security` (missing authentication) |
| `nextjs.api-route-method-gap` | `offensive-api-security` (HTTP verb tampering) |
| `nextjs.open-redirect` | `offensive-open-redirect` (redirect target from a parameter) |
| `nextjs.cors-reflected-origin` | `offensive-api-security` (CORS testing) |
| `nextjs.images-remote-wildcard` | `offensive-ssrf` (server fetches an attacker-chosen URL) |

The other checks in this pack (`nextjs.server-action-validation`, `nextjs.middleware-matcher-gap`, `nextjs.public-env-secret`, `nextjs.config-env-secret`, `nextjs.client-component-server-code`, `nextjs.props-overexpose`, `nextjs.config-exposure`, `nextjs.request-value-to-sink`) are our own.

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
