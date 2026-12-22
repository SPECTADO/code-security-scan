# Notice for the node-sql pack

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
| `node-sql.sql-built-from-strings` | `offensive-sqli` (SQL injection through string building) |
| `node-sql.prisma-raw-query` | `offensive-sqli` (SQL injection through raw queries) |
| `node-sql.dynamic-identifier` | `offensive-sqli` (injection through names that cannot be bound) |
| `node-sql.mass-assignment` | `offensive-api-security` (mass assignment) |
| `node-sql.missing-owner-scope` | `offensive-idor` (object-level authorisation) |
| `node-sql.row-overexposure` | `offensive-api-security` (excessive data exposure) |
| `node-sql.page-size-from-request` | `offensive-api-abuse` (resource consumption) |
| `node-sql.check-then-update-race` | `offensive-race-condition` (check and write in separate steps) |

The other checks in this pack (`node-sql.orm-filter-from-request`,
`node-sql.scope-bypassed-by-raw-query`) are our own.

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
