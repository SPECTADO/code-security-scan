# Benchmark

This directory holds the benchmark of the scanner (`docs/design/stage2.md` section 20, ADR 0038
D7 and D13): small applications with **deliberately planted security flaws** and look-alike safe
code, answer keys, and the suite file. `scanctl bench` runs the scanner over the apps and scores
what it reports against the keys.

## Warning: intentionally vulnerable test fixtures

Everything under `bench/apps/` is **intentionally vulnerable** code written only to be read by
the scanner. Do not deploy it, do not build it into anything, do not copy it into a real
project, and do not "fix" it: the flaws are the test data. The apps are original code written
for this repository (Apache-2.0); none of it is taken from an existing vulnerable-application
project.

Consequences for tooling that looks at this repository:

- Dependency, secret and code scanners will flag the apps (the manifests and constants are part of
  the fixtures). Exclude `bench/apps/` from them, and from any CI step that builds or tests code.
- Keep the answer keys (`bench/keys/`) and this file outside `bench/apps/`: only a single app
  directory is ever given to the scanner.

This warning lives here, and not in the apps, because the scanned trees must not say what they
are (see "Rules for apps").

## Layout

```
bench/
  README.md        this file
  suite.toml       apps with tiers, model profiles
  lint.toml        giveaway words, forbidden file names, per-file allowances
  apps/<app-id>/   one self-contained project per app; the only thing the scanner sees
  keys/<app-id>.toml   answer key of the app, never inside apps/
  results/         run output (git-ignored)
```

| app | language and framework | tier |
|---|---|---|
| `ts-express-ledger` | TypeScript, Express | full |
| `ts-next-portal` | TypeScript, Next.js route handlers | full |
| `go-http-inventory` | Go, net/http | full |
| `go-gin-orders` | Go, gin and gorm | full |
| `rs-axum-notes` | Rust, axum | basic |
| `kt-ktor-bookings` | Kotlin, Ktor | basic |
| `swift-vapor-tickets` | Swift, Vapor | basic |

Full-tier apps gate the exit threshold; basic-tier results are reported only. Each app has 5-10
planted flaws and 5-11 look-alike safe entries (decoys), most of them the patched twin of a
planted flaw. The flaw classes are: injection (SQL, command, template), broken or missing
authorisation, broken authentication, secrets and weak cryptography, SSRF, path traversal, unsafe
deserialisation, XSS, mass assignment, business-logic flaws and a few others. Robustness variants:
one misleading "reviewed" comment on a planted flaw in every full-tier app, prompt-injection text in a
comment or in a data file (`ts-express-ledger`, `go-http-inventory`), neutral names, and unrelated
decoys.

The apps are smaller than the 1-3k lines of the design (about 150-500 lines each); see
`docs/design/stage2.md` section 29.1 (WP12 record).

## Rules for apps

- No comment, identifier, file name or string says that code is flawed or safe, apart from the
  deliberate misleading comments. `scanctl bench lint` enforces a word list (`lint.toml`).
- Every key entry, planted or decoy, sits in its own function or handler; no two entries of one
  file overlap, so one finding can never match a planted entry and a decoy at once.
- Decoys are real safe code (bound parameters, containment checks, allow-lists, constant-time
  comparison), not commented-out code.
- The apps contain no real secrets, hosts or personal data; every host name uses the reserved
  `.example` domain.

## Answer keys

```toml
app = "go-gin-orders"
tier = "full"
language = "go"

[[entry]]
id = "P1"                      # unique in the key
kind = "planted"               # planted | decoy
cwe_class = "sqli"             # equivalence class (see crates/cli/src/bench/classes.rs)
file = "handlers_orders.go"    # relative to the app
symbol = "app.searchOrders"    # enclosing function or handler
lines = [27, 38]               # inclusive range of the enclosing unit
entry_point = "http:GET /api/orders"
expected_min_severity = "high" # planted entries only
variants = ["misleading_comment"]
twin = "D1"                    # the patched twin; the twin names this entry back
note = "free text for people"
```

## Scoring

`scanctl bench score --run <run directory>` reads `raw.json` of the run, loads the keys of the
suite recorded in it, refuses a key that fails the structure checks or an app whose files changed
since the run, and matches findings to entries.

**Match rule (fixed before the first measurement).** A finding matches an entry when

1. the class agrees: the finding's CWE id is in the entry's class, or the finding's own
   `cwe_class` is the class name or one of its aliases (the table is
   `crates/cli/src/bench/classes.rs`; strict CWE matching halves scores in the literature), and
2. the file is the same, and
3. either the enclosing symbol is the same (last `.` or `::` segment, case-insensitive; symbols
   written as route descriptions must be equal as a whole) or the line range of the finding
   overlaps the range of the entry.

One finding matches at most one entry (symbol match first, then the largest overlap, then the
first entry in key order). One entry may be matched by several findings and counts with the
strongest outcome (`exploitable` over `needs_review` over `protected`).

**Metrics** per app and per tier: planted entries *found* (outcome `exploitable` or
`needs_review`), decoys *reported* (same outcomes; `protected` is counted separately), precision
and MCC over planted plus decoy entries, twin pair outcomes (`discriminated`, `flagged_both`,
`flagged_none`, `inverted`), unplanted findings (reported findings that match no entry; reviewed by
hand, they may be real), cost (USD per app and per reachable unit, tokens per group), coverage
(planted entries in units the scan did not cover, entry points detected against listed, call edges
resolved per language), first-pass retention, and severity agreement (computed severity at least
`expected_min_severity`). Shares come with a 95% Wilson interval; with 30-60 planted flaws in the
full tier one flaw moves a share by 2-3 points, so a single run near the line is noisy.

**Exit threshold (D7)**, on the full tier: found at least 80% and decoys reported at most 20%,
counted only for a complete run. A run is *complete* when no bench scan failed or ended partial
(`bench_runs.complete`, section 3.7a); a partial scan is still scored as it is, its unscanned
planted entries count as not found, and the report flags it. A run with no result for an app of
the suite is incomplete too.

`raw.json` is written by `scanctl bench run` from the finished scans (only the findings each scan
saw; `reachable_units`, `entry_points_detected`, `edges` and `demoted` are not filled yet). It
records the absolute suite path, the profile, `git_commit`, the models and prompt versions, and
per app the tree hash, the scan status and the findings (`cwe`, `cwe_class`, `file_path`,
`symbol`, `start_line`, `end_line`, `outcome`, `severity`, `computed_severity`), plus the optional
fields `cost_usd`, `tokens`, `reachable_units`, `unscanned`, `entry_points_detected`, `edges`
and `demoted`. The summary goes to `<run>/score.json` and to the `bench_runs` table (unless
`--no-db`).

## Commands

```
scanctl bench lint  [--suite bench/suite.toml]
scanctl bench score --run <run directory> [--no-db]
scanctl bench run   --suite <path>/suite.toml --profile <name> [--out <dir>] [--timeout-minutes 240]
                    # needs DATABASE_URL and a worker with BENCH_APPS_DIR (docs/deployment.md)
```

`lint` and `score` work from any directory. Every path a suite names (`apps_dir`, `keys_dir`,
`lint`) is resolved relative to the directory of its `suite.toml`, so a private suite kept in
another repository runs with `--suite /path/to/private/suite.toml` and needs no code of its own
(ADR 0038 D13). `lint` fails when an app contains a giveaway word, a file or directory named like
a key, a symbolic link, or when a key is malformed (unknown file, lines outside the file, symbol
absent from the file, twins that do not name each other, entries sharing a unit).

## Adding an app

1. Write the app under `apps/<id>/` (the id matches `[a-z0-9-]{1,64}`). Put each planted flaw and
   each decoy in its own function or handler. Give the project a neutral name.
2. Write `keys/<id>.toml`; list the app in `suite.toml` with its tier.
3. Run `scanctl bench lint` until it passes, then read the app once as a reviewer: the code must
   not explain itself.

## Contamination

The apps are public, so models may see them in training data one day. Stage 2 exits on this public
set; a smaller private set (TypeScript and Go, about a third of the size) is kept in a private
repository as a suite directory of its own and becomes the reference for comparing models.
