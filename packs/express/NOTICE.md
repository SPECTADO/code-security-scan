# Notice for the Express pack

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
| `express.security-headers` | `api-security` (security header audit) |
| `express.cors-credentials-any-origin` | `offensive-api-security` (CORS testing) |
| `express.rate-limit` | `offensive-api-security` (brute-force and limit probing) |
| `express.error-handler-leak` | `offensive-api-security` (information exposure) |
| `express.query-type-confusion` | `offensive-parameter-pollution` (Express query parsing) |
| `express.hpp-duplicate-params` | `offensive-parameter-pollution` (duplicate parameters) |
| `express.body-parser-limits` | `offensive-api-abuse` (large payloads, resource consumption) |
| `express.multer-without-limits` | `offensive-api-abuse` (large payloads, resource consumption) |

The other checks in this pack (`express.helmet-protections-off`, `express.trust-proxy-any`,
`express.trust-proxy-missing`, `express.cors-origin-check`, `express.middleware-order`,
`express.nosql-operator-injection`, `express.async-error-propagation`, `express.static-root`,
`express.send-file-path`, `express.regex-from-request`, `express.session-secret-in-code`) are our own.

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
