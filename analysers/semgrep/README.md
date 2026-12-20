# Own semgrep rules

Rules written from scratch for this project and released under Apache-2.0 (ADR 0037). They are
not derived from, and must never be mixed with, the Semgrep registry rules (Semgrep Rules License
v1.0: internal business use only, no redistribution). Do not copy or paraphrase registry rules into
this directory; add a rule only from your own reading of the vulnerability class.

| file | language | tests |
|---|---|---|
| `js-ts.yaml` | JavaScript, TypeScript | `js-ts.ts` |
| `go.yaml` | Go | `go.go` |

Conventions:

- ids are `css.<js|go>.<kebab-name>`; the parser keeps everything from `css.` on, so the id does
  not depend on where the rules are mounted;
- every rule has `severity`, a `message` that says what to check (never a verdict), and
  `metadata.cwe`;
- every rule has at least one `ruleid:` and one `ok:` case in its test file;
- taint rules use `req.*` (Express style) and `$R.FormValue` style sources; add sources for other
  frameworks together with test cases.

## Checking

- `ruby analysers/semgrep/validate.rb` (standard library only) parses the YAML and checks structure,
  fields, regexes, unique ids and the test annotations. CI runs it through
  `cargo test -p analysers` (the `rules` integration test also needs ruby; it is skipped with a
  notice when ruby is missing, unless `REQUIRE_RULE_CHECK=1`).
- `semgrep --test analysers/semgrep` runs the rule tests with the real engine, offline, in the
  pinned image of `deploy/scan/images.toml`:

  ```sh
  docker run --rm --network none --read-only --tmpfs /tmp --user 10001:10001 -e HOME=/tmp \
    -v "$PWD/analysers/semgrep:/rules:ro" -w /rules <semgrep image ref from images.toml> \
    semgrep --test --metrics off --disable-version-check /rules
  ```

  First run on 2026-12-20 (semgrep 1.188.0): 26/26 after two fixes. Taint sinks now focus on the
  query or URL argument (`focus-metavariable: $SINK`), so a request value passed as a bound
  parameter is no longer reported. The gin sources are typed (`*gin.Context`), so `db.Query(...)`
  no longer counts as a request source. A line that two rules rightly report carries both ids
  (`ruleid: a, b`).
