# Research: OpenAnt (knostic/OpenAnt)

Date: 2026-12-18. Purpose: input for stage 2 (full scan from code) and stage 3 (PR scans) of
`BRIEF.md`.

**How this was produced.** Three read-only research reports (pipeline, prompts, verification)
over a shallow clone of the repository. Nothing from the repository was run. The reports were
built from doc headers, docstrings, selected signatures and greps, not from tracing execution;
`core/scanner.py` and the parsers were not read end to end. Quoted passages are as relayed by
the reports and were not re-checked against the source for this document. Where the reports
disagree, the disagreement is listed in "Contradictions between the reports" at the end of
section 2 and is not resolved here.

Paths are relative to the OpenAnt repository root unless stated; `E/` means
`libs/openant-core/`.

## 1. What OpenAnt is, stack, licence

**What it is.** An open-source, LLM-based vulnerability discovery and remediation tool run as
a CLI. Its README describes it as a "harness" and summarises the method as "Stage 1 detects.
Stage 2 attacks. What survives is real." A paper is referenced (arXiv 2606.19149, Korda and
Evron) together with a blog post; neither was read, so no result numbers from them appear
here.

**Stack.**
- Go CLI (`apps/openant-cli`, Go 1.25+ per the README): owns the workspace, config,
  checkpoints, process lifecycle, HTML and SARIF report rendering, and a loopback-only web UI
  (`openant serve`).
- Python engine (`libs/openant-core`): parsing, context, prompts, LLM adapters. The CLI calls
  it over a narrow contract: one JSON envelope `{status,data,errors}` on stdout, human text on
  stderr, exit codes 0 clean / 1 findings / 2 error.
- Size: 1232 files (935 `.py`, 163 `.go`).
- LLM providers: anthropic, openai, google, bedrock, openrouter, ollama, with custom
  `base_url`. Each of seven phases binds its own provider and model.
- Languages scanned (README): Go, Python, C/C++ stable; JS/TS, PHP, Ruby, Zig, Swift, Rust
  beta. **No Kotlin.** Of our five indexed languages, only Go is stable there.

**Licence.** `LICENSE` is Apache License 2.0, "Copyright 2026 Knostic, Inc.".

What that means for us (general reading of Apache-2.0, not legal advice):
- **Ideas, structure, schemas, workflow:** free to reuse, as with any project.
- **Code and prompt text:** unlike ARTEX (AGPL v3), copying is permitted, including into a
  closed or differently licensed product, provided the licence text and copyright notice are
  kept, modified files are marked as changed, and any `NOTICE` file is carried over. The
  reports' root file listing shows no `NOTICE` file, but this was not specifically checked.
- **Practical limits:** the engine is Python and the CLI is Go; our backend is Rust, so code
  reuse would be translation, not copying. Prompt text is the only directly reusable asset.
- **Our own rule:** the brief states that all prompts are written from scratch. That sentence
  was written about ARTEX, where the licence forced it. Whether it also applies to a
  permissively licensed source is a product-owner decision (see section 7). Until decided,
  this document treats OpenAnt as a source of ideas only.

## 2. Pipeline step by step

Orchestrator: `E/core/scanner.py::scan_repository()` (an 841-line, 26-parameter function that
OpenAnt's own `ARCHITECTURE.md` calls the change hotspot).

| # | Step | What happens | Default |
|---|---|---|---|
| 0 | Language detection | `config/languages.json` is the single source of truth for extensions, skip dirs and parser mode | on |
| 1 | Parse | Per language: repository scanner, function extractor, call-graph builder, unit generator. Output: `dataset.json`, `analyzer_output.json`, call graph and reverse call graph | on |
| 1b | Merge | Per-language datasets merged into one; no cross-language call edges | on |
| 1c | Diff filter | Marks units `diff_selected` from a diff manifest; later steps skip unmarked units | diff modes only |
| 1d | LLM reachability | Batched LLM pass (25 units, code trimmed to 1500 bytes) that can only promote units to entry points, never remove them | off |
| 2 | App context | LLM classifies the app (`web_app`, `cli_tool`, `library`, `agent_framework`, `unsupported`) and lists intended behaviours, trust boundaries and `not_a_vulnerability`. Optional agentic threat-model step with attacker profiles | on |
| 3 | Enhance | Agentic loop (max 20 iterations, repo-navigation tools) that classifies each unit as `exploitable`, `vulnerable_internal`, `security_control` or `neutral` and adds missed callers/callees | on |
| 4 | Stage 1 detect | One tool-less call per unit; JSON verdict | on |
| 4b | Stage 1 consistency | Groups similar functions with different verdicts and normalises them | on |
| 5 | Stage 2 verify | Agentic attacker simulation with repo tools, max 20 iterations | off (`--verify`) |
| 6 | Bridge output | `pipeline_output.json` | on |
| 7 | Dynamic test | LLM-generated exploit test run in Docker | disputed, see below |
| 8 | Report | Summary, per-finding disclosure, HTML, CSV, SARIF 2.1.0 | on |

**Unit of analysis.** A function, method, or a synthetic `__module__` unit. Each unit's
`code.primary_code` is the function plus its callees inlined to a configurable depth (default
3), plus caller information and origin metadata. Stage 1 therefore needs no tools.

**Parsers.** Python uses stdlib `ast`; Go uses a native `go/ast` tool; C/C++, PHP and Ruby use
tree-sitter; Zig, Swift and Rust use tree-sitter plus regex helpers; JS/TS uses Node scripts
(`typescript_analyzer.js`) run as a subprocess. Tests are skipped by default.

**Reachability filter (the main cost lever).** Entry points are detected structurally and by
regex (`route_handler`, `cli_handler`, input patterns). A BFS over the reverse call graph
keeps only reachable units (`processing_level="reachable"`, the default). OpenAnt's docs claim
about a 94% reduction; that is the project's claim and was not verified. It is call-graph
reachability, not taint. A call edge the parser missed looks the same as dead code. Failure
handling is deliberate: with no entry points found, all units pass through with a loud
warning; a suspected "library blackout" is flagged; `--library-mode` seeds the public API.

**Cost control that exists.** Reachability filter; priority-sorted `--limit N` (most
suspicious units first); per-phase model tiering; `--workers` (default 8) with a shared rate
limiter; per-unit checkpoints keyed by a backend fingerprint (model, provider, rendered prompt
templates, app-context hash) with stale results archived, not reused; cost tracking with an
"incomplete" flag for unpriced models.

**Cost control that does not exist.** No spend ceiling (`--limit` caps units, not money). No
explicit prompt caching (`cache_control` not found). No cross-scan result cache by content
hash. No temperature setting, so two scans of one commit can disagree. No taint or data-flow
engine. The docs' cost example: 1,417 units of Flowise `packages/components` cost about $300
of agentic spend.

**Diff and incremental scans.** `--diff-base <ref>`, `--pr N`, `--staged`, `--incremental`,
`openant diff`. Scope is `changed_files`, `changed_functions` (unit line range overlaps a
hunk; the default) or `callers` (changed functions plus 1-hop callers). A unit without line
info is included so the filter never causes a false negative. Unchanged units inherit the
prior verdict.

**CI.** Exit-code contract and SARIF export only. No GitHub Action, no PR comment bot, no
inline annotations.

### Contradictions between the reports

1. **Is dynamic testing on by default?** The pipeline report says opt-in. The verification
   report says on by default in `scan` unless `--skip-dynamic-test`, citing the README
   ("default: run"). Unresolved.
2. **Which findings go to Stage 2?** The verification report says only `vulnerable` or
   `bypassable`. The prompts report says additionally `inconclusive` rows carrying a `cwe_id`
   or `attack_vector`, and `safe` rows the enhancer classified `exploitable` or
   `vulnerable_internal`. The prompts report is more specific (it names `stage2_candidates`
   and issue numbers), but neither was confirmed by execution.
3. **Which findings are dynamically tested?** The verification report says "every finding".
   The prompts report says only `confirmed`, `agreed` and `vulnerable` (`DYNAMIC_TESTABLE`).
4. **Stage 1 verdict set.** The prompts report gives four Stage 1 verdicts (`safe`,
   `protected`, `vulnerable`, `inconclusive`) and says `bypassable` comes only from Stage 2.
   The other two reports list five, including `bypassable`, for Stage 1.
5. **CodeQL and "exploitable" processing levels.** The verification report lists four levels
   as features, sourced from a prototype-era doc. The pipeline report found code comments
   saying these are not wired in; only `all` and `reachable` take effect. Treat them as not
   existing.
6. **Is all untrusted text fenced?** The prompts report says every untrusted string is wrapped
   by `E/prompts/_fence.py`. The pipeline report cites OpenAnt's `ARCHITECTURE.md` saying the
   threat-model prose is not injection-fenced.
7. **Override file names.** The app-context override is given as `OPENANT.md` /
   `.openant.json` (prompts report) and `OPENANT.md` / `OPENANT.json` (verification report).
   `OPENANT.THREATMODEL.md` is a separate, schema-validated threat-model file.
8. **Step order.** The reports order app context, LLM reachability, dynamic test and report
   differently. The table above follows the `scan_repository` docstring as relayed.
9. **Context caps.** One report gives `MAX_PROMPT_CHARS = 60_000` characters for the inlined
   code; another gives a 60k-token fallback window (about 160k characters per call). These may
   be two different limits; not clarified.
10. **Language selection.** The pipeline report describes automatic language detection; the
    verification report says the `-l` flag is required.
11. **Model versions.** The README names Opus 4.6 and Sonnet 4 as defaults while its sample
    config uses `claude-opus-4-8` (an inconsistency inside OpenAnt, noted by one report).

## 3. Prompts, roles and finding schema

Short quotations only, with their path. All are data about OpenAnt, not text for our prompts.

**Roles and default models** (`E/utilities/llm/builtins.py`, `E/utilities/llm/config.py`):

| Phase | Default model | Tools | Mode |
|---|---|---|---|
| `app_context` | Sonnet | none (threat-model agent has repo tools) | single-shot |
| `enhance` | Sonnet | yes | up to 20 iterations |
| `llm_reach` | Opus | none | batched |
| `analyze` (Stage 1) | Opus | none | one call per unit |
| `verify` (Stage 2) | Opus | yes | up to 20 iterations |
| `dynamic_test` | Sonnet | none | single-shot |
| `report` | Opus | none | single-shot |

**App context** (`E/context/application_context.py`). Output: `application_type`, `purpose`,
`intended_behaviors[]`, `trust_boundaries`, `security_model`, `not_a_vulnerability[]`,
`requires_remote_trigger`, `confidence`, `evidence[]`. Key instruction: "Be specific in
`not_a_vulnerability` - these will directly prevent false positives."

**Threat-model agent** (`E/context/threat_model_agent.py`, optional). Output includes
`components[]` with exposure, `attacker_profiles[]` with `position`, `capabilities[]`,
`cannot[]`, `entry_via[]`, plus `vulnerability_criteria[]`. Key text: "`cannot` is
load-bearing: state what each attacker genuinely cannot do. It is what makes a later verdict
falsifiable."

**Enhancer** (`E/utilities/agentic_enhancer/prompts.py`). Tools: `search_usages`,
`search_definitions`, `read_function`, `list_functions`, `read_file_section`,
`get_static_dependencies`, `finish`. Key text: "Code that HANDLES dangerous patterns is often
a SECURITY CONTROL", and, when unsure, "never hide a reachable sink (over-seed)". OpenAnt's
`ARCHITECTURE.md` admits its sink examples are Python/JS biased.

**Stage 1 detector** (`E/prompts/vulnerability_analysis.py`). System prompt: "Be skeptical.
Most code is not vulnerable." A finding requires a constructed payload, the path to a
dangerous operation, and the capability gained. Closing line: "Default to SAFE unless you can
construct a concrete attack." The target is marked ">>> ANALYZE THIS FUNCTION ONLY <<<";
inlined dependencies are context only. Output JSON: `function_analyzed`, `finding`,
`reasoning`, `severity`, `attack_vector`, `confidence`, `cwe_id`, `cwe_name`.

Confidence is defined as evidence completeness, "ORTHOGONAL to the finding": 0.9 to 1.0 means
the full source-to-sink chain is traced in the analysed code; 0.7 to 0.89 means one named
external assumption; lower bands mean plausible reach, named suspicion, or a guess. No code
path uses confidence as a filter.

**Stage 2 verifier** (`E/prompts/verification_prompts.py`, `E/utilities/finding_verifier.py`).
System prompt: "You are a penetration tester. You only report vulnerabilities you can actually
exploit." Persona depends on the app context, for example `PERSONA_BROWSER_ONLY`: "You have a
browser and nothing else". Core rule: "Only conclude PROTECTED or SAFE if ALL approaches
fail." and "A vulnerability must harm someone OTHER than the attacker." The `finish` tool
returns `agree`, `correct_finding`, `explanation`, and
`exploit_path{entry_point, data_flow[], sink_reached, attacker_control_at_sink, path_broken_at}`.

**Reporter** (`E/report/prompts/system.txt`, `disclosure.txt`, `summary.txt`). "If information
is missing, write "[NOT PROVIDED]" - never fabricate details". Each disclosure ends with a
derived "Verified via ..." footer (dynamic testing, attacker simulation, or static analysis).
Statistics and methodology sections are rendered by code, not by the LLM. The summary includes
a coverage section listing what did not enter the pipeline.

**Finding schema** (`E/core/reporter.py`, `E/report/schema.py`).
- Required: `id`, `name`, `short_name`, `location{file,function}`, `cwe_id`, `cwe_name`,
  `stage1_verdict`, `stage2_verdict`.
- Optional: `description`, `vulnerable_code`, `impact`, `suggested_fix`,
  `steps_to_reproduce`, `rejection_reason`, `dynamic_testing`, `severity`, `severity_source`,
  and others.
- Identity: `identity_key = sha256("file|function|cwe_int")[:12]`; `id` is `VULN-` plus its
  leading hex. Stable across runs.
- Verdict order (`E/core/verdict_taxonomy.py`): vulnerable, bypassable, inconclusive,
  protected, safe; `error` is a separate sentinel. `stage2_verdict`: `confirmed` (agree plus
  exploit path), `agreed`, `unverified`, `rejected`.
- Severity: four levels (critical, high, medium, low) supplied by the Stage 1 model, derived
  from the final verdict when missing, with `severity_source` recording provenance. No CVSS.
- Dedup: a callee finding is dropped when it has exactly one caller, both are confirmed, and
  they share a non-zero CWE. No similarity or embedding dedup.

## 4. Verification approach

Three layers, each stronger and more expensive than the last.

**Layer 1: static adversarial verification (Stage 2).** An agent plays an attacker restricted
by a persona or by declared attacker profiles, with repo-navigation tools over the index and a
hard cap of 20 iterations. It must try several approaches and produce a structured
`exploit_path`. Fail-safes are the notable part:
- A truncated `finish`, no tool calls, or hitting the iteration cap yields `incomplete=True`
  with the Stage 1 verdict preserved (a `needs_review` bucket).
- An adapter error marks the verification incomplete. It never reads as safe.
- A self-contradictory answer resolves to the more severe verdict.
- A later consistency pass across similar findings cannot downgrade a finding whose exploit
  path is complete (`consistency_downgrade_blocked`), and off-enum verdicts are blocked.
- A conformance test checks that every verdict a producer can emit has a defined exit into
  reporting, so nothing is silently dropped.

**Layer 2: dynamic test in Docker.** A cheaper model generates a self-contained Dockerfile,
test script and optional compose file with an attacker capture sidecar (port 9999). The test
prints one JSON object with a status (`CONFIRMED`, `NOT_REPRODUCED`, `BLOCKED`,
`INCONCLUSIVE`, `ERROR`, `SKIPPED`) and typed evidence. One retry. Important limit, stated in
OpenAnt's own README: the tests **do not run the real target application**; they are
LLM-written reproductions. Base templates exist for Python, Node and Go only. A non-confirmed
run is stored as attempted and never shown as verified.

**Sandbox hardening** (`E/utilities/dynamic_tester/docker_executor.py`):
- Single container: `--rm`, `--network none`, `--memory 512m`, 120 s run and 300 s build
  timeouts, no host mounts, no privileged mode.
- Compose: the LLM-written file is rebuilt from an allowlist of keys, so `privileged`,
  `cap_add`, `volumes`, `network_mode`, `ports`, `devices` and the like disappear by omission.
  Every service is forced to `read_only`, `cap_drop: ALL`, `no-new-privileges`, pid, CPU and
  memory limits; every network is forced `internal: true`. Paths must stay in the work dir. A
  file that cannot be sanitised is refused.
- Known residual, stated in code comments: build-time `RUN` steps still have network access
  (no egress allowlist) and host proxy variables are forwarded.

**Layer 3: none.** There is no testing against a deployed environment. This is where our
brief goes further (stage environment, Judge, test accounts).

**Prompt-injection and robustness.** A fence helper sizes the backtick run to exceed any run
in the untrusted content; single-line fields are collapsed; tool results and prompts are
size-capped; committed override files are treated as attacker-authored. Scanning never
executes target code.

**Evaluation.** No published precision/recall benchmark in the repo. A CHANGELOG entry
(2026-07-22) records that an "efficacy" harness had claimed recall and precision of 1.0 while
the fixture's docstrings labelled each unit as vulnerable or not; the maintainers removed the
number, blinded the fixture and moved the answer key outside the scanned tree.

## 5. Comparison: OpenAnt vs our brief

| Concern | OpenAnt | Our brief | Note |
|---|---|---|---|
| Product form | Local CLI plus loopback UI, single user | Server with roles, projects, audit log, findings lifecycle | Different product class; OpenAnt is an engine, not a platform |
| Stack | Go CLI, Python engine | Rust backend/worker, PostgreSQL | No code reuse without translation |
| Indexed languages | Go, Python, C/C++ stable; JS/TS, Swift, Rust beta; no Kotlin | TS/JS, Rust, Go, Swift, Kotlin, all "full support" | Their experience suggests Swift and Rust are hard (regex helpers needed for Rust macros) |
| Index technology | Mixed: `ast`, `go/ast`, tree-sitter, Node scripts | tree-sitter for all five | Ours is more uniform; theirs uses the language's own tooling where available |
| Unit of work | Function plus callees to depth 3, one LLM call per unit | Planner-defined tasks for Hunters specialised by vulnerability class | Bottom-up per function vs top-down per class |
| App understanding | App-context JSON plus optional threat model with attacker profiles | Mapping group (modules, entry points, auth, data flow) | Brief has no explicit "what is not a vulnerability" or "attacker cannot" artefact |
| Pre-LLM filtering | Entry-point reachability over the call graph | Not specified; Planner "tracks coverage and budget" | Gap in the brief |
| Classic analysers | None in the executed path (CodeQL not wired) | semgrep, gitleaks, trivy feed the agents | Ours is broader |
| Detection | Single skeptical generalist prompt, tool-less | Hunters per class, optional multi-model merge | Their doc claims simple prompts beat complex ones (their claim) |
| Static verification | Stage 2 attacker simulation, opt-in | Critic, always part of the flow | Same idea; theirs has a detailed fail-safe design |
| Dynamic verification | LLM-written repro in Docker, not the real app | Real requests against stage; local run of the real app | Ours is stronger evidence and needs more safeguards |
| Approval of risky actions | Not needed (no real target) | Judge | No counterpart |
| Trust in scanned code | Untrusted; never executed during scan | Trusted; install and build run in the scan container | A real difference in threat model |
| Sandbox | Hardened Docker for generated tests | Disposable non-root container per scan, restricted socket proxy | Their compose allowlist applies directly to our "agent assembles a compose setup" |
| Cost control | No spend cap, no temperature control | Per-scan cost ceiling, per-group tracking | Ours is stricter on paper |
| Model configuration | Seven phases, one model each | Per group, ordered fallback, optional multi-model | Ours is a superset |
| Finding identity | `sha256(file\|function\|cwe)` | Type, location, affected data flow | Theirs ignores data flow and has no line numbers |
| Finding lifecycle | None beyond verdicts per run | new, confirmed, fixed, false positive, accepted risk, regression | No counterpart |
| Severity | Four levels, model-supplied, provenance recorded, no CVSS | Critical to informational | Brief does not say who assigns severity |
| Verification level | static / Stage 2 / dynamic footer | code only / Critic / live test | Near-identical concept |
| Dedup | Caller/callee rule, same CWE | Judge detects duplicates | Theirs is deterministic, ours is LLM-based |
| PR scans | Diff scopes on function units, 1-hop callers, exit codes, SARIF | Diff plus callers, callees, endpoints, shared config; comments and check status | Ours is broader; theirs has no PR feedback |
| Resume | Per-unit checkpoints with prompt fingerprint | Not specified | Gap in the brief |
| Evaluation | Blinded smoke fixture, no benchmark | "Full scan of a real repository producing triaged findings" | Neither has a measured quality bar |

## 6. Recommendations

"Adopt" means take the idea as is. "Adapt" means take it with a stated change. All are ideas
re-implemented in Rust with our own prompt text unless the owner decides otherwise.

### Stage 2: full scan from code

**Adopt**

1. **Fail-safe rule for the Critic: an incomplete or failed check never reads as safe.**
   Iteration cap, truncated output and connector errors produce an explicit "needs review"
   outcome that keeps the Hunter's claim. Reason: with fallback model lists and a cost ceiling
   we will hit these paths often, and the silent failure mode is a missed vulnerability.
2. **Verdict conformance test.** Every outcome a group can emit must map to a defined finding
   state or an explicit drop reason, checked by a test. Reason: seven agent groups multiply
   the ways a result can fall between steps.
3. **Structured exploit path as the Critic's output** (entry point, data-flow steps, sink
   reached, degree of attacker control, where the path breaks). Reason: it gives the Reporter
   evidence, gives live verification in stage 4 a plan, and supplies the "affected data flow"
   the brief wants in the fingerprint.
4. **Fencing of all repository content in prompts**, with a fence longer than any backtick run
   in the content and single-line collapsing of short fields. Reason: the brief already says
   repository content is data; this is the concrete mechanism.
5. **Checkpoints per task keyed by a fingerprint of model, connector and rendered prompt.**
   Reason: scans are long, the worker can restart, and a fallback model or a prompt change
   must not silently reuse results produced under different conditions.
6. **Coverage disclosure in every scan result:** what was skipped, truncated, unsupported or
   cut by budget. Reason: a clean report from a partial scan is misleading, and our cost
   ceiling makes partial scans normal.
7. **Reporter rules:** never invent missing detail, mark it missing; statistics and coverage
   rendered by code, not by the LLM. Reason: cheap, and it protects the audit value of
   reports.
8. **Evaluation hygiene:** a planted-vulnerability fixture with the answer key outside the
   scanned tree and no labels in the code. Reason: OpenAnt's own retracted 1.0/1.0 score shows
   how easily a scanner reads its own oracle.

**Adapt**

9. **App context with an explicit "not a vulnerability" list and attacker profiles including
   what each attacker cannot do.** Change: make it part of the Mapping output and let the
   admin edit it in the UI; feed remembered false-positive and accepted-risk decisions into
   the same structure. Do not accept it from a file in the repository without review. Reason:
   reported as their cheapest false-positive reducer, and it fits a mechanism the brief
   already has. A repo-committed file is attacker-controlled in a PR.
10. **Self-contained code units from the index (function plus callees to a bounded depth plus
    callers).** Change: use them as the context package handed to Hunters, not as the only
    unit of work, because the brief's Hunters are class-specialised and tool-using. Reason:
    fewer tool round-trips per task, which is the main cost driver.
11. **Entry-point reachability as a prioritisation signal for the Planner.** Change: order and
    budget by reachability instead of hard-filtering; keep the pass-through-with-warning
    behaviour when no entry points are found, and a library mode. Reason: the brief's goal is
    to find as many vulnerabilities as possible, and a missed call edge would otherwise hide
    code permanently. Combined with the cost ceiling, priority order decides what is dropped.
12. **Promote-only LLM pass for entry points** that the structural rules missed. Reason: it
    can add coverage but cannot remove it, so its errors are safe.
13. **Two-pass detection.** Change: keep our class-specialised Hunters, but consider a cheap
    tool-less first pass that marks units as suspicious before the expensive agentic Hunters
    run. Reason: their cost figure (about $300 for 1,417 units in agentic mode) shows agentic
    work on every unit does not scale. This changes the brief's flow and needs a decision.
14. **Evidence-completeness confidence scale** separate from severity. Change: map it onto the
    brief's verification level rather than adding a second number users must interpret.
    Reason: it tells the Critic where the gap in the argument is.
15. **Finding identity from file, function and CWE.** Change: add the data-flow element the
    brief requires and plan for renames and moves, which a file-and-function key does not
    survive (our inference; the reports do not discuss it). Reason: no line numbers means the
    key survives unrelated edits.
16. **Deterministic caller/callee dedup rule** before the Judge's LLM dedup. Reason: cheap and
    predictable for the commonest duplicate; the Judge handles the rest.
17. **Compose allowlist reconstruction** for the compose setup our agent assembles from the
    README (stage 4, but the container design is fixed in stage 2). Reason: an LLM-written
    compose file is the easiest way to get a privileged container or a host mount by accident.
18. **Consistency pass across similar findings**, with the guard that it cannot downgrade a
    finding that has a complete exploit path. Reason: reduces contradictory verdicts on
    near-identical code; the guard stops it from erasing real findings.

**Avoid**

19. **Verification off by default.** Reason: in OpenAnt, Stage 2 is opt-in; in our design the
    Critic is what turns Hunter output into something a Resolver can trust.
20. **No spend ceiling and no temperature control.** Reason: both are listed by OpenAnt as
    known weaknesses; we already require a ceiling and should also pin sampling settings where
    the provider allows.
21. **Treating a generated standalone reproduction as proof about the real application.**
    Reason: it proves the pattern is exploitable in isolation, not in the deployed system. If
    we ever add it, it must be its own verification level, below a live test.
22. **Language-biased examples in shared prompts.** Reason: OpenAnt reports under-classifying
    languages outside Python/JS; our five languages need per-language sink and entry-point
    rules in the index, not in prose.
23. **One large orchestration function and documentation that describes unbuilt features.**
    Reason: both are named in OpenAnt's own hazard list; our ADR and keep-documentation rules
    already cover this.
24. **Relying on the call graph as if it were taint analysis.** Reason: stated limit of their
    reachability; semgrep output in our pipeline partly compensates.

### Stage 3: PR scans

**Adopt**

25. **Map diff hunks to index units by line-range overlap**, and include any unit without line
    information. Reason: the fail-open default means the diff filter can never cause a missed
    finding.
26. **Unchanged units inherit their previous verdict.** Reason: this is what makes PR and
    incremental scans cheap, and it matches our "update, do not duplicate" findings model.
27. **Exit-code contract for the GitHub workflow client:** distinct codes for clean, findings
    over threshold, and error. Reason: a scan that failed must not look like a clean scan in a
    check status.
28. **SARIF 2.1.0** shaped for GitHub Code Scanning. Reason: already in the brief; OpenAnt
    confirms it as the interoperable format.

**Adapt**

29. **Named diff scopes.** Change: OpenAnt offers changed files, changed functions, or changed
    functions plus 1-hop callers. The brief also requires callees, touched endpoints and
    shared configuration. Offer scopes as an admin setting with a bounded caller depth.
    Reason: caller expansion is where PR scan cost grows, and it needs an explicit limit.
30. **Incremental base = last successful scan.** Change: store the base commit per project and
    branch in PostgreSQL rather than in a local workspace. Reason: same idea, server-side
    state.
31. **Diff annotation instead of deletion.** Change: keep the full index and mark selected
    units; agents still see unselected code as context. Reason: the Critic needs the
    surrounding code to judge a changed function.

**Avoid**

32. **Expecting anything reusable for PR feedback.** Reason: OpenAnt has no GitHub Action, no
    comment bot and no inline annotations; summary comments, line comments and the check
    status are entirely our design.
33. **Reading scanner configuration or threat-model overrides from the PR branch.** Reason:
    the PR author controls that content; OpenAnt itself treats such files as attacker-authored.
34. **Cross-language impact analysis from the call graph.** Reason: OpenAnt has none either;
    for "touched endpoints" across a TS frontend and a Go or Rust backend we need a different
    signal (routes, shared configuration), as the brief already implies.

## 7. Open questions for the product owner

*Status update 2026-12-19:* answers are marked after each question. "D1"-"D8" are the user's stage-2
decisions of 2026-12-19 (`BRIEF.md`, ADRs 0026-0032); the design is `docs/design/stage2.md`.

1. **Prompt text from permissive sources.** Does "all prompts are written from scratch" apply
   to Apache-2.0 sources too, or may short passages be reused with attribution? This document
   assumes from scratch.
   **Answered (2026-12-19, BRIEF "Licence and publication", ADR 0015):** text may be reused from
   Apache, MIT and BSD sources with attribution in `NOTICE`; ARTEX (AGPL) for ideas only. The
   stage-2 design still writes prompts from scratch by default (ADR 0035).
2. **Hard filter or priority order?** Is it acceptable that code not reachable from a detected
   entry point is scanned last and dropped first when the cost ceiling is hit, or must a full
   scan cover everything regardless of cost?
   **Answered by D1 (ADR 0026):** priority order from entry points, nothing permanently excluded,
   partial scan with an exact list of what was not scanned, carried over to the next scan.
3. **Two-pass detection.** May a cheap first pass decide which code the specialised Hunters
   look at (recommendation 13)? It lowers cost and can lower recall.
   **Answered (BRIEF 2026-12-18, two-pass detection; refined by D1):** yes, but it only reorders
   work, never drops it (design § 10.2).
4. **Who owns the threat model?** Generated by Mapping and edited by an admin in the UI, a
   file committed in the repository, or both with admin approval of changes?
   **Answered by D2 (ADR 0027):** generated by Mapping, stored in the tool, changes approved by an
   admin; repository files are only input to the draft.
5. **Finding outcomes.** Do we add "protected" (attack is real but a control blocks it) and
   "needs review" (verification incomplete) to the model, and how do they map onto the brief's
   states and verification levels?
   **Answered by D3 (ADR 0028):** both added as verification outcomes, not lifecycle states.
6. **Severity.** Who assigns it (Hunter, Critic, Reporter, a fixed rule), and do we want CVSS?
   OpenAnt deliberately has none.
   **Answered by D4 (ADR 0029):** a fixed rule in code from Critic facts; CVSS 4.0 as a supplement.
7. **Generated reproduction as an intermediate verification level.** Do we want an isolated,
   generated exploit test between "confirmed by the Critic" and "confirmed by a live test",
   and if so in which stage?
   **Answered by D5 (ADR 0028):** yes, in stage 2, as "confirmed by a test in isolation", running
   against the project's own code (not a standalone reproduction).
8. **Trust in scanned code for PRs.** The brief treats project code as trusted and runs
   install and build. Does that hold for pull requests from forks or outside contributors?
   OpenAnt never executes target code during a scan.
   **Answered (BRIEF 2026-12-18, code from pull requests):** an instance-level admin setting,
   default off (fork and outside-contributor PRs are scanned statically only). Applies in stage 3.
9. **Determinism.** Do we pin sampling settings, and what happens when two scans of the same
   commit disagree: keep the finding, or require a repeat?
   **Answered by D6 (ADR 0030):** pinned sampling where supported, never close by absence, Critic
   re-examination, verdict cache, one detection plus a passing Critic is enough.
10. **Default PR scope.** Which diff scope and caller depth is the default, and can a project
    admin widen it?
    **Still open** (stage 3).
11. **Quality bar.** Stage 2 is done after "a full scan of a real repository producing triaged
    findings". Do we also want a blinded fixture with a pass threshold before calling it done?
    **Answered by D7 (ADR 0031):** yes, a planted-vulnerability benchmark with decoys, keys outside
    the scanned code, threshold 80 % found and at most 20 % decoys reported.
12. **Paper and blog.** OpenAnt's result numbers and token costs are in the arXiv paper and
    blog post, which were not read. Should they be reviewed before the stage 2 design is
    fixed?
    **Answered (2026-12-19):** reviewed by a research report (figures as extracted, not proofread
    against the PDF); summary in `docs/design/stage2.md` § 26.
13. **Kotlin and Swift.** OpenAnt has no Kotlin support and only beta Swift and Rust. Is "full
    support" for all five languages still a stage 2 exit condition, or can some start coarser?
    **Answered by D8 (ADR 0032):** full support for TypeScript/JavaScript and Go in stage 2; basic
    for Rust, Swift and Kotlin, full in stage 3.
