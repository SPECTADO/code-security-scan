# 0032 — Language support tiers in stage 2: full for TypeScript/JavaScript and Go, basic for Rust, Swift, Kotlin

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision D8), Claude (proposal; the exact capability list per tier is
  Claude's and open to revision)

## Context
The brief asked for full index support (tree-sitter index, call graph) for five languages in stage 2.
OpenAnt's experience shows Rust and Swift are hard (regex helpers for macros) and it has no Kotlin.
Building five high-quality call graphs at once would delay the stage and dilute the benchmark.

## Decision
- **Full** support in stage 2 for TypeScript/JavaScript and Go: tree-sitter index, call graph,
  entry-point detection for common frameworks; the benchmark threshold applies.
- **Basic** support for Rust, Swift and Kotlin: file, function and import index, entry points where
  cheap, coarser relations via imports, text search and the LLM; scanned fully; benchmark apps exist
  and results are reported, but the threshold is not an exit condition.
- Full support for Rust, Swift and Kotlin moves to stage 3. This replaces the brief's statement of
  full support for five languages in stage 2.
- Details (Claude): capability table, framework rules and grammars (Kotlin via
  `tree-sitter-kotlin-ng`, compatible with current `tree-sitter`) in `docs/design/stage2.md` § 8.
  Other languages get a text tier (file-level units).

## Consequences
- Call-graph work concentrates on two languages, measured separately in the benchmark.
- Rust, Swift and Kotlin projects are still scanned end to end, with coarser prioritisation.
- No Rust, Swift or Kotlin toolchains in the sandbox in stage 2, so no install/build or isolated tests
  for them yet.

## Alternatives considered
- Full support for all five in stage 2: longer stage, uneven quality.
- Language-native analysers (ts-morph, `go/ast`) instead of tree-sitter: better resolution, but extra
  runtimes in the sandbox and no uniform rule model; can be reconsidered per language if the benchmark
  shows call-graph gaps.
