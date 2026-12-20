# Indexer rules

Language rules of `css-indexer` (`docs/design/stage2.md` § 8.1 to § 8.3, written by work package
WP4). They are TOML tables compiled into the binary (`include_str!`, loaded once by
`src/rules.rs`); the syntax shapes they apply to (a call, a decorator, a composite literal, ...)
are matched in Rust code under `src/lang/`, not with tree-sitter query files (§ 29.1, WP4 record).

| directory | files | used for |
|---|---|---|
| `common/` | `classification.toml` | vendored / generated / test / config path patterns and generated-file header markers |
| | `injection_markers.toml` | `injection` markers: phrases in comments and strings addressed to an AI reviewer (§ 5.4 item 6) |
| | `controls.toml` | categories of middleware registrations recorded as `control` markers (first match wins) |
| `typescript/` | `entry_points.toml`, `sinks.toml` | TypeScript, TSX, JavaScript and JSX (one table for the whole family) |
| `go/` | `entry_points.toml`, `sinks.toml` | Go (net/http, chi, gin, echo, fiber, gorilla, gRPC, cobra, lambda) |
| `rust/`, `kotlin/`, `swift/` | `entry_points.toml`, `sinks.toml` | basic tier |
| `text/` | `sinks.toml` | case-sensitive substring sinks for text-tier languages |

Every entry point, sink and marker the indexer emits carries the `rule_id` of the table entry that
produced it (`ts.express.route`, `go.sql.string_building`, `any.injection.audit_claim`, ...); rule
ids are unique (checked by a unit test). Adding a sink or a framework verb usually means editing a
table only; adding a language means adding a grammar, an extractor under `src/lang/` and a rules
directory. Fixture projects under `tests/fixtures/` pin the expected output of each framework.
