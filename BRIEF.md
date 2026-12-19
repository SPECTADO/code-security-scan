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
  code only, confirmed by the Critic, confirmed by a live test with evidence.

### Code index
- tree-sitter based index and call graph with full support for TypeScript/JavaScript, Rust,
  Go, Swift and Kotlin.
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
   analysers; findings lifecycle; manual and scheduled scans; cost tracking.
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

- Secrets (tokens, LLM keys, test credentials) are encrypted in the database with a master key
  supplied at deployment through an environment variable or a file.
- The cloned repository and the scan container are deleted after the scan. Findings keep only
  the code excerpts they need.
- The worker controls Docker through a restricted socket proxy, not the raw socket.
- Requests and responses to LLMs are logged for debugging with a configurable retention period.

## Done when

Each stage ends with a deployable build that passes its tests and has been tried end to end:
stage 1 on a fresh `docker compose up` with a working admin login; stage 2 by a full scan of a
real repository producing triaged findings; stage 3 by a PR scan that comments on and gates a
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
