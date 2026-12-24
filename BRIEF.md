# Brief: self-hosted LLM code security scanner

Status: confirmed by the user on 2026-12-18.
Working name: `code-security-scan` (final product name not decided).

## Goal

A tool a company deploys internally that scans source code on GitHub with LLM agents, on a
schedule or on demand, finds as many potential security vulnerabilities as possible (APIs, web
apps, and so on), and optionally verifies them with real requests against a stage environment.

## Decisions

### Stack and deployment
- **Backend, worker, CLI:** Rust (`axum`, `sqlx`, `tokio`, `bollard`, `octocrab`), PostgreSQL
  (also used as the job queue).
- **Frontend:** ~~Native Shell (nsh.dev) with the UI written in Rust, web target (WASM).
  Starts with a prototype of routing and login. Fallback if the prototype fails: React SPA.~~
  *Replaced 2026-12-19: Vite + React + TypeScript + Tailwind + shadcn/ui (see "Decisions added
  on 2026-12-19").*
- **Separation:** frontend and backend run as separate services ~~and talk over REST and
  WebSocket~~ *(replaced 2026-12-19: primarily over a WebSocket, REST only for the listed
  exceptions)*. Every authorisation and validation decision is enforced on the backend; the
  frontend is an untrusted client.
- **Deployment:** Docker Compose (frontend, API, worker, PostgreSQL).

### Authentication and permissions
- Local accounts with OTP (TOTP) and passkeys, plus external SSO (OIDC), configurable in
  administration.
- The main admin is always a local account with mandatory OTP.
- Global roles: **Admin** (several allowed) and **User**.
- Per-project access, assigned by an admin: **Reader** (read only) or **Resolver** (changes
  finding status, comments, assigns, triggers a rescan or a re-verification with the
  admin-defined configuration).
- Only an admin creates projects, manages users and access, and sets the Git link, the stage
  URL and what is scanned.
- Audit log for every change of finding status, access or configuration.

### GitHub
- GitHub only. Access through fine-grained personal access tokens, stored encrypted, defined
  as named credentials and assigned to projects. Expiry warnings and a permission check on save.
- GitHub App as a later, additional credential type.

### LLM layer
- Own connector layer in Rust: OpenAI-compatible adapter (OpenRouter, OpenAI, Gemini, any
  compatible endpoint, including a LiteLLM proxy), native Anthropic adapter, Ollama.
- LiteLLM is never a required component.
- Admin adds one or more connectors and assigns models per agent group.
- Each group has an ordered fallback list. Hunters and Critic can optionally run the same task
  on several models and merge the results.
- Global settings with a per-project override. Token and cost tracking per scan and per group,
  with an admin-defined cost ceiling per scan.

### Agent groups
| Group | Job |
|---|---|
| Mapping | Describes modules, entry points, authentication, data flow |
| Planner | Splits work into tasks, tracks coverage and budget |
| Hunters | Find vulnerabilities, specialised by class (injection, authorisation, secrets and cryptography, dependencies, configuration, business logic) |
| Critic | Tries to refute each finding by reading the code |
| Live verification | Confirms findings with real requests |
| Judge | Approves risky requests, detects duplicate findings |
| Reporter | Writes description, impact, evidence, fix proposal |

ARTEX (github.com/BaaRai/ARTEX) is the inspiration for the roles, but it is AGPL v3 and is a
black-box pentest platform, not a code scanner. We reuse ideas and structure only. No ARTEX
code or prompt text is copied; all prompts are written from scratch.

### Scan execution
- One disposable, isolated, non-root container per scan, with CPU, memory and time limits.
  *(Refined 2026-12-19 by Claude in the stage-2 design, open to revision: one sandbox per scan,
  i.e. a per-scan volume plus short-lived phase containers started only by a broker service;
  ADR 0033.)*
- The project's code is considered trusted and may be executed inside the container:
  dependency install and build are part of every scan.
- Agents run in the worker, outside the container. LLM keys and the GitHub token never enter
  the container. Repository content is treated as data, never as instructions.
- Classic analysers (for example semgrep, gitleaks, trivy) run in the container; their output
  is input for the LLM agents, which also verify it.
- Local run of the application: an agent reads the README and tries to assemble a docker
  compose setup. If that fails, the admin is asked to provide a sample compose file.

### Live testing
- The primary live target is the configured stage environment. The local run is a complement,
  mainly for pull requests before deployment.
- Off until the admin enters a stage URL and confirms authorisation to test it.
- Scope limited to admin-listed hosts, enforced at the network layer.
- Optional test accounts (several roles), encrypted; credentials are injected by the HTTP
  tool and never appear in a prompt.
- Non-destructive proof only: no load testing, no mass password guessing, no deletion or bulk
  rewriting of data, nothing outside the test accounts.
- The Judge reviews every data-changing request: allow, block, or wait for admin approval.
  Default is "borderline requests wait for approval"; the admin can switch a project to
  automatic blocking.
- Rate limits and a full record of requests and responses as evidence and for audit.

### Scan types
- **Full scan:** whole repository on a chosen branch, manual or scheduled.
- **Incremental scan:** changes since the last scan plus affected parts.
- **PR scan:** the diff plus affected parts (changed functions, their callers and callees,
  touched endpoints, shared configuration), with the project map from the last full scan as
  context. Result: summary comment, line comments, and a check status based on an
  admin-defined severity threshold.
- **Re-verification:** a single finding, requested by a Resolver.

PR scans are triggered two ways, both feeding the same queue: a GitHub workflow calling our
API with a project token, and optional polling of GitHub by the tool (per-project switch).

### Findings
- Stable fingerprint (vulnerability type, code location, affected data flow) so that repeated
  scans update a finding instead of duplicating it.
- States: new, confirmed, fixed, false positive, accepted risk (mandatory justification,
  optional review date).
- A finding that disappears is closed only after the Critic confirms the fix. A fixed finding
  that returns is reopened as a regression.
- False-positive and accepted-risk decisions are remembered and passed to agents as context.
- Each finding carries severity (critical to informational) and a verification level: from
  code only, confirmed by the Critic, confirmed by a live test with evidence. *(Extended
  2026-12-19: severity is computed by a fixed rule from Critic facts with CVSS 4.0 as a
  supplement (D4); new level "confirmed by a test in isolation" between the Critic and a live
  test (D5); verification outcomes "protected" and "needs review" (D3).)*

### Code index
- tree-sitter based index and call graph with ~~full support for TypeScript/JavaScript, Rust,
  Go, Swift and Kotlin~~ *(replaced 2026-12-19 by D8: in stage 2 full support for
  TypeScript/JavaScript and Go, basic support for Rust, Swift and Kotlin; full support for those
  three in stage 3)*.
- Other languages are still scanned; affected parts are determined more coarsely (imports,
  text search, LLM). Adding a language should mean adding rules only.

### Notifications and integrations
- All channels are optional and active only when a connector is configured.
- Direct: e-mail (SMTP) and a signed generic webhook.
- Everything else (Slack, Jira; Teams later) through a generic MCP connector: the admin adds
  an MCP server, picks a tool and fills in a parameter template per event. The backend calls
  the tool deterministically. The LLM only writes the text, never decides where it goes.
- Optional read-only MCP tools as extra context for the Mapping agents.
- Export: scan report as PDF, findings as SARIF.

### Language
- UI in English and Czech, chosen in the user profile, built for more languages.
- Findings, reports and PR comments in one language set per project (default English).
- Code, documentation and commits of the tool in English.

## Build order

1. **Foundation and prototype:** NSH web prototype (routing, login) *(replaced 2026-12-19 by
   the React frontend and WebSocket-first transport; see below)*; backend with local
   accounts, OTP and passkeys; roles, projects, access, audit log; encrypted secret storage;
   Docker Compose deployment.
2. **Full scan from code:** LLM connectors and agent groups; GitHub tokens; scan container;
   code index for five languages; Mapping, Planner, Hunters, Critic, Reporter; classic
   analysers; findings lifecycle; manual and scheduled scans; cost tracking. *(2026-12-19: "code
   index for five languages" replaced by D8, full for TypeScript/JavaScript and Go, basic for
   Rust, Swift and Kotlin; stage 2 also gains the isolated test of D5 and the benchmark of D7.)*
3. **PR scans and notifications:** incremental and PR scans with affected-part detection;
   GitHub action and polling; PR comments and check status; e-mail, webhook, MCP connectors;
   PDF and SARIF export.
4. **Live verification and SSO:** stage testing with Judge, scope and test accounts; local run
   from README or admin compose file; finding re-verification; external SSO.

## Out of scope for now

- Git hosts other than GitHub.
- GitHub App authentication.
- Microsoft Teams.
- Full index support for PHP, Python, C#, Java.
- Native desktop or mobile builds of the UI.
- Multi-tenant SaaS operation (one deployment serves one company).

## Assumptions not yet confirmed

*Updated 2026-12-19 with the stage-2 design (`docs/design/stage2.md`); the original wording is kept
and struck through where the design changed it.*

- Secrets (tokens, LLM keys, test credentials) are encrypted in the database with a master key
  supplied at deployment through an environment variable or a file. *(Implemented in stage 1,
  ADR 0011; in stage 2 the worker also receives the master key and reads only GitHub-token and
  LLM-key secrets, ADR 0036.)*
- The cloned repository and the scan container are deleted after the scan. Findings keep only
  the code excerpts they need. *(Adopted by the stage-2 design: the worker's clone and the scan
  sandbox are deleted after every scan; findings keep excerpts of at most 200 lines each.)*
- ~~The worker controls Docker through a restricted socket proxy, not the raw socket.~~ *(Replaced
  by the stage-2 design, Claude, open to revision: only a broker service with fixed container
  templates talks to Docker, through the socket proxy; the worker has no Docker access. ADR 0033.)*
- ~~Requests and responses to LLMs are logged for debugging with a configurable retention
  period.~~ *(Stage-2 design: per-call metadata (tokens, cost, model, prompt version) is always
  recorded; full request/response logging is off by default and can be enabled by an admin with a
  retention period.)*
- New (stage-2 design, awaiting the user): resolvers may start and cancel full scans with the
  admin's configuration; global default cost ceiling USD 20 per scan; protected findings shown two
  severity levels lower (never below low); private package registry credentials are not supported in
  stage 2 unless the user decides otherwise; resolver-started scans and re-verifications capped per
  project and day (defaults 4 and 20, admin-configurable); git submodules not fetched (see
  `docs/design/stage2.md` § 27).

## Done when

Each stage ends with a deployable build that passes its tests and has been tried end to end:
stage 1 on a fresh `docker compose up` with a working admin login; stage 2 by a full scan of a
real repository producing triaged findings *(extended 2026-12-19 by D7: plus the
planted-vulnerability benchmark threshold)*; stage 3 by a PR scan that comments on and gates a
real pull request; stage 4 by a live-verified finding against a stage environment with
recorded evidence.

## Decisions added after confirmation (2026-12-18)

- **Frontend version:** NSH 0.10.1, as an explicit exception to the release-age rule.
  *(Replaced 2026-12-19: NSH is no longer used; the exception is gone.)*
- **Two-pass detection:** a cheap first pass may decide which code the specialised Hunters
  examine. A learned decision model for this step is under consideration (details open).
- **Code from pull requests:** whether code from forks or outside contributors may be executed
  (install, build, local run) is an instance-level admin setting. Default: off, such pull
  requests are scanned statically only.
- **Prompt reuse:** prompt text may be taken from other projects when their licence allows
  free use and modification. Handling of copyleft sources (AGPL, GPL) is still open.
- Research on OpenAnt, with recommendations for stages 2 and 3: `docs/research/openant.md`.
- **Decision layer for the first pass (decided 2026-12-18):** a separate, optional "Decision"
  agent group that answers typed questions (yes/no, score, choice) with a probability, in the
  style of TypeSafe's System One / Jev. The hosted Jev API is NOT used. The layer runs on
  open models through the existing connectors (Ollama, OpenRouter, any OpenAI-compatible
  endpoint), chosen by the admin per instance and per project. When no decision model is
  configured, the first pass uses deterministic signals only (reachability, analyser hits,
  risky operations). Safeguards: code is only moved to the end of the queue, never dropped,
  and recall is measured on a planted-vulnerability fixture before the layer is allowed to
  reorder work. The Judge group may use the same layer.
- **Decision layer engines (refined 2026-12-18):** primary engine is the System One style
  endpoint that Ollama exposes from version 0.35 (`POST /v1/systemone`, questions of type
  choice / noul / score with probabilities) with open decision models such as `nimble`
  (Bespoke Labs, 9B, Apache 2.0) or `tev1` (Together AI, experimental). Second engine: an
  ordinary LLM answering the same typed questions through structured output. Known limits to
  design around: small context (about 8k tokens for nimble, about 2k for tev1), text only,
  no explanations, tev1 not tested against prompt injection.
- **Decision layer connector (refined 2026-12-19):** the engine is not tied to Ollama. It is a
  generic "System One compatible endpoint" connector type (base URL, key, model name) that the
  admin can point at Ollama, a self-hosted server, or OpenRouter. Candidate models named by
  the user (not yet verified): pplx-decider, Kev, Karpo Decision, Mammoth-1 / Elephant-1,
  Laya & Von, plus nimble and tev1. The exact request shape per provider and the default
  model are to be verified and measured at the start of stage 2.
- **Licence and publication (decided 2026-12-19):** the project is licensed under Apache 2.0
  and published as a public repository under the SPECTADO GitHub organisation. Text may be
  taken from Apache, MIT and BSD sources with attribution; from AGPL or GPL sources (ARTEX)
  only ideas are used.

## Decisions added on 2026-12-19 (frontend and transport)

Decided by the user (Ladislav Soukup) on 2026-12-19; ADR 0023, 0024, 0025; protocol in
`docs/api/ws-protocol.md`, UI structure in `docs/frontend.md`.

1. **Web UI technology:** no longer Rust/NSH. A classic Vite + React + TypeScript + Tailwind app
   with shadcn/ui components copied into the repository. The NSH frontend (`frontend/`) is removed;
   the new app lives in `web/`.
2. **Security unchanged:** every permission check stays on the backend, exactly as strict as
   before (session validity, role, project membership with 404 for non-members, step-up
   re-authentication, admin TOTP, Origin check, audit log). The frontend is never trusted.
3. **WebSocket first:** the primary FE<->BE transport is a WebSocket with request/response RPC
   (correlation ids) and streamed server events. REST remains only for login and session flows
   (anything that sets, rotates or clears the session cookie), health, file downloads and
   machine-to-machine calls; all other REST endpoints are removed. Each operation and its
   permission checks have one implementation used by both transports.
4. **Per-message authorisation:** every WebSocket message is authorised when it arrives (session
   valid, role, membership, re-auth window). When a session expires or is revoked, the backend
   closes the socket.
5. **TLS only:** transport encryption is TLS (wss), no extra message-level encryption, enforced
   everywhere including local runs (Caddy internal CA for localhost). Exception:
   `ALLOW_UNSECURE_WEB=true` permits plain http/ws, and the UI then shows a clear, permanent
   warning bar in the page header. The backend tells the UI which mode is active.
6. **Look:** modern, minimalist dashboard in the spirit of Linear/GitHub: calm colours, colour
   reserved for severities and states, left sidebar navigation (drawer on phones), top bar with
   project switcher, language and user menu, light and dark theme (system default, toggle),
   English and Czech. Fully responsive and usable from a phone. Charts and small status widgets
   may use canvas and generated SVG.
7. **Delivery order:** first three sample screens (sign-in including the flows needed to get in,
   project list, project detail) for the user's approval of the look; the remaining screens
   follow after approval.

Decided by Claude, open to revision: TypeScript strict; pnpm with a 7-day minimum release age;
location `web/`; TypeScript types generated from `crates/api-types` with a drift check; the
remaining REST set also keeps `GET /me` (session bootstrap), `POST /me/password` and
`POST /me/totp/enrol|verify` (they advance pending sessions or rotate the cookie) and adds a
public `GET /config` (transport mode for the warning bar).

## Decisions added on 2026-12-19 (stage 2: full scan from code)

Decided by the user (Ladislav Soukup) on 2026-12-19; recorded in ADRs 0026-0032; design in
`docs/design/stage2.md` (technical choices there are Claude's, open to revision, ADRs 0033-0037).
Statements above that these decisions replace or extend are marked in place.

- **D1 Cost ceiling.** Scan in priority order starting from code reachable from entry points;
  nothing is permanently excluded; when the budget runs out the scan ends as "partial" and its
  detail lists exactly what was not scanned; a later scan can take those parts first. (ADR 0026)
- **D2 Threat model.** Generated by the Mapping group, stored in the tool, regenerated on each full
  scan as a proposal with a diff; changes take effect only after admin approval (scans use the last
  approved version; the first scan runs on an unapproved draft and is marked so). A resolver may
  propose a change from a finding; the admin approves. (ADR 0027)
- **D3 Verification outcomes.** Two new outcomes, not lifecycle states: "protected" (the flaw is
  real but another control blocks exploitation: shown apart from open findings, lowered severity,
  names the protecting control, does not count toward the PR threshold, every scan re-checks the
  control and reopens the finding at its original severity when the control is gone) and "needs
  review" (the Critic could not decide: open finding marked undecided with the reason; a resolver
  can confirm, mark false positive, or request re-verification). Lifecycle states stay as above.
  (ADR 0028)
- **D4 Severity.** Hunters only propose candidates. The Critic fills in discrete facts with reasons
  (authentication/role needed, network reachability, victim interaction, impact on
  confidentiality/integrity/availability, sensitive data per the threat model); a fixed rule in code
  computes the five-level severity; the facts map to a CVSS 4.0 vector and score shown as a
  supplement and exported (SARIF, PDF). A resolver may propose a different severity with a mandatory
  reason, the admin approves; a manual override is remembered until the finding changes materially.
  Live verification changes the verification level, not severity. (ADR 0029)
- **D5 Test in isolation.** New verification level "confirmed by a test in isolation" already in
  stage 2: an agent writes a small test that triggers the flaw in the project's code and runs it in
  the scan container; per-project opt-in; only for high and critical findings; only when the project
  builds in the container; a test that does not demonstrate the flaw proves nothing (the finding stays
  at the Critic level, never rejected for that reason); the test is attached to the finding and
  reused to confirm a fix. Extension to other severities and linkage with live verification come in
  stage 4. (ADR 0028)
- **D6 Non-determinism.** Temperature 0 and fixed seed where the provider supports it; exact model
  and prompt versions recorded per scan; a finding is never closed just because a later scan did not
  find it: the Critic re-examines it (still there: stays; fixed: closed; undecided: needs review);
  verdicts are cached per finding and fingerprint of the affected code and reused while that code and
  its surroundings are unchanged; a new finding needs to be found once and pass the Critic (no
  mandatory second run; ensembles stay optional). (ADR 0030)
- **D7 Done criterion.** A benchmark of small applications with deliberately planted
  vulnerabilities and decoys (code that looks vulnerable but is safe), answer key stored outside the
  scanned code, no giveaway comments; measured: share of planted flaws found, share of decoys wrongly
  reported, cost. Threshold for finishing stage 2 with the recommended model setup: at least 80 %
  found and at most 20 % of decoys reported (Claude's estimate, may be adjusted after first
  measurements). The benchmark is re-run on prompt/model changes and is also used to measure the
  optional decision layer before enabling it. Plus one full scan of a real repository of the user's.
  (ADR 0031)
- **D8 Languages in stage 2.** Full support (tree-sitter index, call graph, entry-point detection for
  common frameworks, benchmark threshold applies) for TypeScript/JavaScript and Go only. Basic support
  for Rust, Swift and Kotlin (file/function/import index, entry points where cheap, coarser relations
  via imports, text search and the LLM; scanned fully; benchmark apps exist and results are reported
  but the threshold is not an exit condition). Full support for Rust, Swift and Kotlin moves to
  stage 3. (ADR 0032)

Research of 2026-12-19 that informed these decisions and the design: decision models (corrects the
decision-layer notes above: `noul` is yes/no with a probability, there is no "unknown" answer;
weight licences differ between releases of the same model; Kev, Karpo Decision, Mammoth-1,
Elephant-1 and Laya could not be found), the OpenAnt paper and comparable evidence, and a
building-block survey. Summary in `docs/design/stage2.md` § 26 and the update note in ADR 0016.

## Decisions added on 2026-12-19 (stage 2 product choices, ADR 0038)

- **D9** Private package registries are supported in stage 2: per-project admin setting (address
  and token), token only in the install step of the sandbox.
- **D10** Admins start and cancel any scan. Resolvers may start and cancel a full scan with the
  admin's configuration and ceiling, capped by default at 4 manual scans and 20 re-verifications
  per project and day (admin-adjustable). Default cost ceiling USD 20 per scan.
- **D11** "Protected" lowers the displayed severity by two levels, never below low; the original
  severity is kept and restored when the control is gone.
- **D12** Git submodules: per-project admin setting, default "do not fetch, but list among the
  parts not scanned"; when fetched, GitHub only and only with the project's credential.
- **D13** Stage 2 is finished on the public benchmark; a smaller private set in a private
  repository under SPECTADO follows right after and becomes the reference for model comparison.

## Decision added on 2026-12-20 (quick scan, ADR 0040)

- **D14** A third scan type, "quick scan", is added at the end of stage 2: classic analysers
  (semgrep, gitleaks, trivy, plus gosec and osv-scanner) find candidates without any model call and
  the Critic verifies each one. The searching agents are not called. Findings share the lifecycle
  of the full scan; a quick scan never closes findings it cannot detect. Schedules may choose the
  scan type.

## Decision added on 2026-12-20 (tools-only scan, ADR 0042)

- **D15** A fourth scan type, "tools-only scan": only the analysers and basic rules, no model call.
  Hits are stored as findings marked "unverified", with the tool's severity, kept out of the main
  counts (leaked secrets and vulnerable dependencies are shown among regular findings with a
  label). A later quick or full scan verifies them. Scan types that need a model are disabled
  until a provider and models are configured.

## Decisions added on 2026-12-20 (LLM setup wizard and project profile, ADR 0044 and 0045)

- **D16** Model recommendations per agent group come from fixed group role descriptions, a
  versioned catalogue of model families in the repository (incl. open families such as Gemma, Qwen,
  DeepSeek) and an estimate for unknown models from provider data.
- **D17** The proposed assignment is based on a short aptitude probe of each model and, when a
  decision model is configured, on that model as a judge; otherwise a fixed rule. The admin
  confirms everything. Wizard: provider, optional decision model, model import with prices and
  context, probe, assignment.
- **D18** Project profile created automatically after a project is added: a layer without a model
  (technologies, own architecture map from the index) and a layer with a cheap model (descriptions,
  focus areas; ceiling USD 2 per project). A tools-only scan starts automatically when the project
  is ready. Sample screens of the wizard and the profile are shown for approval before the rest.

## Decisions added on 2026-12-21 (continuing an unfinished scan, ADR 0046)

- **D19** An unfinished scan is continued by a new linked scan of the same kind on the same
  commit, which takes over the finished work and does only the rest. Nothing is reopened in place.
- **D20** A continuation counts toward the daily cap, gets its own cost ceiling and follows the
  same permissions as an ordinary scan; the detail shows the cost of the whole chain.
- **D21** Full and quick scans only; partial always, failed only with usable work; only the last
  link of a chain, once; at most 14 days old; changed threat model or models mean old verdicts are
  not taken over.

## Decisions added on 2026-12-21 (targeted scan, ADR 0048)

- **D22** A targeted scan sits between the quick and the full scan. It is driven by fixed check
  packs kept in the repository and chosen from the project profile; the model answers only the
  questions a pack asks and does not choose its own targets. A detected technology without a pack
  is listed in the scan detail as not covered.
- **D23** A targeted scan contains everything the quick scan does (classic analysers, the Critic
  verifies) and adds the packs, so the kinds form a ladder: tools-only, quick, targeted, full.
- **D24** First packs: general web API, Express, Next.js, Prisma and SQL in Node, sign-in and
  sessions, Go `net/http` with chi and gin. Further packs are added later as separate files.
- **D25** The rules of the quick scan apply: admin and resolver may start it within daily caps, own
  cost ceiling, disabled without a model provider, continuable (ADR 0046), no threat model, pack
  findings are verified by the Critic and otherwise stay unverified.

## Decisions added on 2026-12-21 (model failover and reworked LLM settings, ADR 0049)

- **D26** Model health is tracked for the whole instance. A hard refusal (no credit, invalid key,
  model not found) takes a model out of rotation at once; three soft failures in a row (timeout,
  server error, overload) do the same. A model is out for 10 minutes, then one trial call decides;
  the time doubles up to one hour. Calls meanwhile go to the group's first and then second backup
  model. With none available the scan ends partial with the reason and can be continued. The scan
  detail and the LLM settings show what was switched and why.
- **D27** Adding a model loads its price and starts its evaluation automatically, with a ceiling
  of USD 0.50 per model and a switch to turn the automation off. A model without a price waits.
  A model the provider refused is "not evaluated", never zero. Re-evaluation only on request.
- **D28** One screen assigns a primary and two backup models to every agent group, proposed from
  the evaluation, price, context and speed; backups prefer a different provider than the primary.
  Nothing is applied without the admin's confirmation; a new model never rewrites an assignment.
- **D29** The decision model is set in its own section, outside agent groups. Only real decision
  models are offered (by catalogue or marked by hand). It is optional, has no backups (the fixed
  rule decides when it is missing or out), and gets its own short evaluation.

## Decision added on 2026-12-22 (preliminary threat model from the profile, ADR 0050)

- **D30** A project gets a preliminary threat model right after its first scan, built from the
  project profile: a skeleton made by fixed rules without a model (entry points, technologies,
  data stores, sign-in, outside services, trust boundaries, typical threats of the stack), filled
  in by the cheap model from the skeleton and the profile summary only, never from source code,
  within the profile's existing cost ceiling. It is a draft marked "preliminary, from the
  profile"; the admin approves it as today. A full scan's Mapping starts from it and produces a
  new version for approval; an approved version is never overwritten silently.

## Decisions added on 2026-12-22 (archived projects and the architecture map, ADR 0051)

- **D31** An admin can restore an archived project or delete it for good. Restoring brings back
  everything, with schedules left off until the admin turns them on. Deleting for good works only
  on an archived project, needs fresh re-authentication and the project's name typed in, removes
  the project with its scans, findings, profile, threat models, memberships and schedules, and
  frees its name and repository link. Audit log entries stay, with the project's name; model
  spend stays in the instance totals without a link to the project.
- The architecture map is made readable for larger repositories: grouped by applications and
  packages and collapsed by default, one line per pair of modules, widely used modules shown
  without lines, layers from clients down to data stores, and focus on one module's neighbours.

## Decision added on 2026-12-22 (checking repository access with the token, ADR 0052)

- **D32** The worker checks with the project's assigned GitHub token whether the repository can
  really be read, and the result is shown: on the project overview (readiness, with the time of
  the last check), in the project list, and on the GitHub credentials page. It tells apart:
  working; token invalid or expired; token valid but the repository not visible (missing
  permission or waiting for the organisation's approval); rate limited; GitHub unreachable. A
  token close to expiry gives a warning. The check runs when a token is saved, when a project's
  repository or token changes, once a day and before a scan starts. Admin and resolver may start
  it by hand, at most once a minute and ten times an hour per project; readers only see the
  state. Members see the state and a general reason; the token's name and details are for admins.
- In the assignment of models to agent groups, models can be swapped within a row by drag and
  drop, with move buttons for phone and keyboard; a swap follows the rules of a hand edit.

## Decision added on 2026-12-22 (LLM settings in three tabs and removals from the assignment, ADR 0057)

- **D33** The LLM settings page has three tabs: "Providers and decision model" (the decision
  model block sits under the providers), "Models" and "Assignment to agent groups".
  - Providers are small boxes. An error is only a label with a Details view. Once the admin has
    dealt with it, "Reset error" clears the label, and a provider that is out may be tried again.
    The tab badge counts only providers that are out right now; a recovered provider's "Had an
    error" label does not count.
  - Disabling or deleting a provider: the app warns first (it lists the affected groups and places,
    and the decision model if it sits there) and then does it. The provider's models leave the
    "Models" list and are taken out of the assignment to agent groups; a new proposal is needed.
    Enabling the provider again returns its models to the list but never to their old places: a
    person confirms a new proposal.
  - The "Models" list has filters with counts: All, Working and ready, Out of rotation, Not
    evaluated. Rows of models that are out are short: a label and a link to the provider's details.
  - Only models that are out **for good** are removed from the assignment: provider disabled or
    deleted, model deleted, insufficient credit, key refused, model not found. The emptied place
    keeps a note of what was removed, why and when, and a banner offers a new proposal. Models
    that are out **for a time** (soft failures, rate limit; they come back by themselves) stay in
    their place, greyed, with "Out of rotation until HH:MM".

## Decision added on 2026-12-23: LLM activity, limits and scheduling (approved by Ladislav Soukup on 2026-12-23)

Goal: a local provider (Ollama) serves scans and evaluations without overload and without needless
model switches, and people can see what it is doing.

This is decision **D35** (ADR 0059).

Decided by the owner:
- A scan goes before an evaluation on the same limited provider. An evaluation that already runs
  is not interrupted; the scan waits for its end.
- Scans that need the same limited provider run one after another. The waiting scan stays queued,
  says what it waits for, and its time limit starts with the real start.

Confirmed with the mockup:
- Provider setting "Models at the same time": 1 by default for Ollama, no limit for the others.
- This limit and `max_concurrency` count across all scans, evaluations and worker replicas.
- Within a scan, work for the loaded model goes first; a bound on the wait keeps the other work
  from starving.
- Header indicator with the model, the job, its progress and the queue. Everyone signed in sees that
  a model works; project names only for projects they can access.
- "Evaluate again" and "Remove" directly in the model row, with the reason when unavailable.
- The repair turn of an Ollama call enforces the schema and sends no tools (extends ADR 0058).

Out of scope: moving a running scan to another provider, pausing a scan, loading models ahead.

Done when: tests cover the shared limits with two workers, both waiting rules and the order of work
by model; a quick scan on Ollama runs with one loaded model per phase; docs and ADR are updated.

## Decision added on 2026-12-23: thorough evaluation with a score per agent (approved by Ladislav Soukup on 2026-12-23)

This is decision **D36** (ADR 0060).

Goal: a score from 0 to 10 says how well a model does the job of one agent type, for local models too.

Decided by the owner:
- Two levels. The quick evaluation runs by itself after a model is added, as today. The thorough one
  gives the 0 to 10 score per agent and starts only with a button at the model.

Confirmed with the proposal:
- Each agent type has its own cases, with the real prompt and answer format of a scan. The Critic
  tells real findings from false ones; a Hunter searches through several files.
- A missed vulnerability costs more than a false alarm.
- A model below the minimum of a role (context, output limit) is measured too, with a warning.
- Speed is shown apart from the score. A missing score says why it is missing.
- The assignment proposal uses the new score.

Out of scope: choosing cases in the UI, cases from users' repositories, several runs per case.

Done when: tests cover the scoring of every agent type, resuming, and giving way to a scan; the score
is in the UI, the API and the proposal; docs, ADR and `docs/models.md` are updated with measured
scores of the local models.

## Decision added on 2026-12-24: no output limit in the settings (Ladislav Soukup)

This is decision **D37** (ADR 0061). The limit on output tokens is removed from the model and agent group
settings. It stays in the code only, set for each agent by the kind of its task.

## Decision added on 2026-12-24: checks of compose files and more JS/TS rules (Ladislav Soukup)

This is decision **D38** (ADR 0062). Docker Compose files are checked with own semgrep rules, without a new
tool. A missing HEALTHCHECK is not reported. The JS/TS rules are extended. Biome is not part of a scan.
