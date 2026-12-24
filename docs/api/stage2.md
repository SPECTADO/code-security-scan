# Stage-2 API operations

The stage-2 methods of the WebSocket API (`docs/api/ws-protocol.md` § 8.1; design:
`docs/design/stage2.md` § 21). This page records the behaviour behind each method that the
method table cannot show: refusals, caps, what members do not see, and which audit entry and event
every write produces. Code: `crates/api/src/ops/{llm,agent_configs,scan_settings,registries,
schedules,scans,findings,threat_models}.rs`.

## Common rules

- **Guard order:** session (full) -> role -> project access -> step-up -> validation -> write. A
  non-member gets `not_found` for every project and every entity of it (ADR 0005); an id of
  another project named in a call (schedule, threat model version) is `not_found` too.
- **Roles:** readers read; resolvers act on findings, start and cancel scans and propose changes,
  but never change what is scanned or how (configuration, models, ceilings, commands, threat
  model); only global admins ("project-admin") change configuration and decide.
- **Writes:** every write records an audit entry in the same transaction (`docs/design/stage2.md`
  § 23; summaries never contain keys, tokens, commands, code or prompt text) and an event
  (`docs/api/ws-protocol.md` § 7).
- **Errors:** `validation_failed` (400) names `field` and `reason`; `conflict` (409) for state that
  does not allow the action; `too_many_requests` (429) with `retry_after_seconds` for the daily
  caps.

## LLM connectors and models (admin)

- Keys are write-only: sealed in `secrets` (purpose `llm_api_key`); only `key_hint` (last four
  characters) is returned. A key is 8-4096 printable ASCII characters.
- `base_url` follows the SSRF policy of § 4.8 (`app_core::net_policy::validate_base_url`): `https`
  (plain `http` only with `allow_private_network`), no credentials, query or fragment.
- `llm_connectors.update` needs a recent step-up whenever `key` (also `null`), `base_url` or
  `kind` is sent, `allow_private_network` is sent as `true`, or `enabled` is sent as `false`
  (§ 34.29), even with the stored value. A
  changed `base_url` or `kind` clears the stored key unless a new `key` is sent in the same call.
  Kind-specific fields (`systemone_path`, `anthropic_version`) are cleared when the kind no longer
  uses them.
- `llm_connectors.test` and `llm_models.import_prices` (OpenRouter connectors only, field
  `connector_id` reason `not_openrouter`) enqueue a worker job and return its `job_id`; a job
  already queued or running for the connector is returned instead of a second one.
- Deleting a connector or model is a `conflict` with the field error
  `{field: "id", reason: "used_by_project_override"}` while a project override uses the model (or
  one of the connector's models) as primary, backup or ensemble member. Global places do not block
  a delete any more: the models leave them first (§ 34.29, below).

## Agent groups

- `agent_configs.get` (admin) returns the global rows, the project overrides and, per group, what
  a scan would use (`source` `project` / `global` / `none`) with problems (`not_configured`,
  `no_usable_model`, `missing_model`).
- `agent_configs.put` checks every model: it exists (`unknown_model`), it and its connector are
  enabled (`model_disabled`), it supports tools for `mapping`, `hunters`, `critic`, `test_writer`
  (`needs_tools`); decision models (by connector, catalogue, provider listing or mark, on any
  connector kind) serve only `decision` with the `systemone` engine, i.e. their provider's
  decision endpoint, and a chat model never does (`wrong_model_kind`); `structured_llm` needs
  JSON Schema support (`needs_json_schema`).
  Ensembles only for `hunters` and `critic`; `decision_engine` only (and required) for `decision`.
- A model is *usable* when it and its connector are enabled and it has input and output prices.

## Scan settings and project scan configuration

- `projects.scan_config.get` (member): readers and resolvers get no `admin` part (install and
  build commands, extra egress hosts). Scan detail (`scans.get`) removes the same parts from
  `config_snapshot` for non-admins.
- `projects.scan_config.put` needs a recent step-up whenever an install or build command is sent
  (also `null`) or a mode is set to `custom`. A `custom` mode needs its command; any other mode
  clears it.
- `decision_mode` (and the global `decision_mode_default`) `active` needs the benchmark gate of
  § 18: a complete `bench_runs` row whose `models.decision` names the configured decision model
  (`model_name`) and its `weights_digest`, with a first-pass retention (summed over the run's
  apps) of at least 95 %; otherwise `validation_failed` reason `benchmark_gate`.
- `targeted_cost_ceiling_micros` (global `scan_settings.put`, project `projects.scan_config.put`; both
  admin): the cost ceiling of a targeted scan (design § 36.9). `null` means half of the effective
  full-scan ceiling (project value, else global, else half of the full ceiling; `effective` in
  `projects.scan_config.get` shows the value in force). A negative value is `validation_failed`
  reason `out_of_range`. The value is copied into the scan's budget when it is created, so a later
  change does not touch a running scan.
- Egress hosts are lower-case DNS names (no IP literals, ports or wildcards); deprioritised paths
  are relative globs without `..`.

## Private registries (project admin, ADR 0038 D9)

- `projects.registries.put` needs a recent step-up. The URL must be `https` to a public host
  (no private or loopback IP literal, no single-label host, port 443 only), canonicalised without
  a trailing slash. `go_proxy` needs `scope` (the module pattern). At most 10 per project.
- The token is write-only (purpose `registry_token`): absent = keep, `null` = remove; a changed
  `kind`, `url` or `scope` clears it unless a new one is sent. Audit summaries name kind, host,
  scope and whether the token was set, replaced, removed or cleared, never the token.
- Changes emit `project.scan_config.updated`.

## Schedules

- Five-field cron (no seconds, years or `@` macros), IANA time zone (default `UTC`), at most one
  run per 15 minutes (field `cron` reason `too_frequent`), at most 20 per project
  (`schedules` / `too_many`). Updates are scoped to the project named in the call. Responses list
  the next five runs.
- `kind`: `full`, `quick` (design § 6.8), `targeted` (§ 36) or `tools_only` (§ 6.9); omitted means `full` for a new
  schedule and keeps the stored type on an update; `reverify` is `validation_failed` field `kind`
  reason `not_allowed`. The type is in the audit summary and in `ScanSchedule.kind`.
- A due schedule whose type needs models that are not configured is skipped and audited as
  `scan.schedule_skipped` with `reason` `no_connector` or `no_usable_models` and the `kind` (as
  `scans.start` would refuse); other skip reasons: `scan_active`, `repository_not_ready`,
  `project_archived`.

## Scans

- `scans.start {project_id, kind?}` (resolver): `kind` is `full` (default), `quick`
  (design § 6.8), `targeted` (§ 36: a quick scan plus the checks of the packs that fit the
  project; cost ceiling `targeted_cost_ceiling_micros`) or `tools_only` (§ 6.9: no model call, no
  connector or model needed, cost ceiling 0); everything else comes from the admin's
  configuration. In order:
  0. **type**: `reverify` is refused with `validation_failed` field `kind` reason `not_allowed`
     (an unknown value is `bad_request`);
  1. **repository access** (ADR 0039, ADR 0052): a GitHub credential whose access check does
     not fail, or no credential and a repository verified public (`bench_local` needs neither).
     A failing access check (`token_invalid`, `repo_not_visible`) is refused with
     `validation_failed` field `repository` reason `repository_not_accessible`; when that result
     is older than 600 s a fresh `github.repo_access` check is queued first. Without a
     credential: `validation_failed` field `repository` reason `credential_required`; when the
     visibility is `unknown`, a fresh check is queued first. Queued checks are committed even
     though the call is refused;
  2. **daily cap** (D10): at most `manual_scans_per_day` user-started manual scans per project
     per UTC calendar day, full, quick and targeted together; tools-only scans have their own
     `tools_only_scans_per_day` (default 24) and do not count toward the first (admins' scans
     count, but admins are never refused); beyond it `too_many_requests` with
     `retry_after_seconds` until the next UTC midnight;
  3. **models**: no enabled LLM connector at all -> `validation_failed` field `models` reason
     `no_connector` (message `no LLM provider is configured`); else every group the type needs has
     a usable model, else reason `no_usable_models`, message `no usable model is configured for
     the <group> group`. Full: `mapping`, `planner`, `first_pass`, `hunters`, `critic`,
     `reporter` (and `test_writer` when isolated tests are on); quick: `critic` and `reporter`;
     targeted: `critic`, `reporter` and `hunters`; tools-only: none;
  4. **targeted only, packs**: when the project has a profile and no pack applies to it,
     `validation_failed` field `kind` reason `no_pack_applies`. A project without a profile is
     not refused: the worker computes the model-free profile layer when the scan plans;
  5. one active full, quick, targeted or tools-only scan per project and branch (`conflict`).
  The scan, its phases and the first phase job are written in one transaction; audit
  `scan.start`, event `scan.created`.
- `scans.availability {project_id}` (member; non-members `not_found`): for each startable type
  (`full`, `quick`, `tools_only`) `{kind, available, reason, group, retry_after_seconds,
  used_today, daily_cap, needs_model}`. `reason` is the first that applies, in this order:
  `not_allowed` (reader), `repository_not_accessible` (the access check with the credential
  fails, § 35.1), `project_not_ready` (the rest of the repository-access rule of step 1; nothing
  is queued), `cap_reached` (with `retry_after_seconds`), `no_connector`, `no_usable_models` (with
  `group`, the first group without a usable model), `scan_active`; `null` when available.
  `daily_cap` is `null` for administrators (never capped); `used_today` counts the project's
  user-started manual scans under the type's cap since UTC midnight (full and quick share one
  count). The same rules as `scans.start`
  (`app_core::availability`); the UI disables a type and shows the reason (en/cs message keys are
  the UI's).
- `scans.targeted_preview {project_id}` (resolver, so admins and resolver members; readers get
  `forbidden`, non-members `not_found`): what a targeted scan would run now and whether the
  caller can start it (design § 36.4). It only reads. Fields:
  - `available`, `reason`, `group`, `retry_after_seconds`: as an entry of `scans.availability`
    for the targeted kind. `reason` is the first that applies, in the order `scans.start`
    refuses: `repository_not_accessible`, `project_not_ready`, `cap_reached`, `no_connector`,
    `no_usable_models` / `models_out_of_rotation` (with `group`, the first of `critic`,
    `reporter`, `hunters` without a usable model), `scan_active`, and last `no_pack_applies`.
    Admins are never capped.
  - `profile`: `state` `ready` (with `version_id` and `computed_at` of the newest profile
    version) or `missing`. With `missing`, `packs` is empty, `estimate` is `null` and the start is
    not blocked: the packs are chosen when the scan plans.
  - `packs`: the packs whose `applies_when` matches the profile, in run order, each with
    `because` (the matched signals, with the technology name and the first evidence path, which
    is untrusted text), `checks`, `question_checks` (checks that ask the AI and are not already
    not applicable), `not_applicable` (known before the run: condition, superseded, no file of
    the rule language) and `units_selected`. `units_selected` is an upper bound: the check's
    `max_units`, never more than the profile holds (entry points of the kinds it selects, else
    all units). The exact selection needs the code index and is made when the scan plans.
  - `not_covered`: detected technologies of the covered categories that no applying pack names;
    with `no_pack_applies` it is the "Detected: ..." list of the reason.
  - `checks_total` (all checks of the applying packs), `rule_checks` and `question_checks`
    (runnable checks; a `both` check counts in each), `question_tasks` (Hunter tasks: per
    question check, its unit bound in batches of 8).
  - `estimate` `{low_micros, high_micros}`: a planning figure for the question tasks only, from
    the first usable priced model of the `hunters` chain: 9,000 input and 1,000 output tokens per
    task, between 40 % and 125 % of that. It is `null` when the profile is missing or no
    hunters model is priced. The scan itself is bounded by `ceiling_micros`, not by this figure.
  - `ceiling_micros`: the effective targeted ceiling. `threat_model`: `approved` (the approved
    version has a threat list), `preliminary` (the newest preliminary list from the profile that
    was not rejected; it only orders the questions) or `none`. The worker's plan uses the same
    lookup, so the preview and the scan name the same model.
  The UI invalidates it on the events that invalidate `scans.availability` and on the profile
  and threat model events.
- `scans.checks {scan_id}` (member; the project is found through the scan, non-members and
  unknown ids get `not_found`): the packs and check states of a scan as the worker stored them
  (`scan_packs`, `scan_checks`, `scan_check_findings`; never the live pack files, so an old scan
  stays readable after a pack changes). Packs are in run order, checks in manifest order, each
  check with `state` (`pending`, `running`, `passed`, `finding`, `not_applicable`, `not_run`),
  `reason`, `superseded_by`, `incomplete`, unit and hit counts, `refuted`, linked `findings`
  (`finding_id`, `number`, `title`, `severity`, `outcome`, `file`, `line`), `threat_ids` and
  `cost_micros`. `totals` counts the states (`pending` includes `running`);
  `threat_model` says which model ordered the questions; `statement` is an English sentence the UI
  may show as is. It never claims that a passed check proves anything. A scan of any other kind,
  and a targeted scan that has not planned yet, answers empty `packs` and totals with a
  `statement` that says so. Invalidated by `scan.updated`, `scan.progress` and `scan.finished`.
- **Continuing an unfinished scan** (design § 32, ADR 0046). `scans.get` and `scans.list`
  items carry `continues_scan_id`, `continued_by_scan_id` and `continuation` (`null` for
  `reverify` and `tools_only` scans; otherwise `{scan_id, kind, available, reason, group,
  retry_after_seconds, used_today, daily_cap, continuable_until}`); `scans.get` also carries
  `chain` (`null` for a scan that neither continues nor was continued; otherwise the links
  oldest first and the totals: cost, tokens, LLM calls, duration, findings first seen in the
  chain). `scans.availability` carries `continuable`: the project's newest scan that is
  continuable apart from the momentary start reasons, with the caller's full answer, or `null`.
  `reason` is the first of: `not_allowed` (reader), `kind_not_continuable`, `not_unfinished`
  (only `partial` and `failed`), `no_usable_work` (failed before its plan), `already_continued`,
  `superseded` (a scan of the project and branch outside the chain, created after the chain's
  first scan, ended `completed` or `partial`), `too_old` (14 days after it ended), `data_pruned`, then the start reasons
  `project_not_ready`, `cap_reached`, `no_connector`, `no_usable_models`, `scan_active`.
- `scans.continue {scan_id}` (resolver; no step-up, like `scans.start`; non-members
  `not_found`): creates a new scan of the same kind, branch and pinned commit, linked to the
  earlier one, with the current models, settings and a fresh cost ceiling; it counts toward the
  daily cap of its kind. Refusals: the continuation reasons as `validation_failed` field
  `scan_id` with the reason (also `already_continued` when a concurrent call won the race), the
  start reasons exactly as `scans.start` refuses them. Audit `scan.continue`, event
  `scan.created {scan_id, continues_scan_id}`. A scan whose pinned commit can no longer be
  fetched, or fetches a different tree than the earlier link scanned, fails with
  `error_code = commit_unavailable`. A reader gets `403 forbidden` from `scans.continue` (its
  `continuation.reason` is `not_allowed`); an administrator is never capped (`daily_cap` `null`).
  `scans.availability.continuable` is computed for the newest of the project's last 20 partial or
  failed full and quick scans that ended within 14 days, are not continued and have no scan or
  chain reason.
- `scans.cancel` (resolver) records the cancel request (the worker stops at its next check);
  `conflict` once the scan ended. Audit `scan.cancel`, event `scan.updated`.
- `scans.llm_payload.get` (admin, step-up) is audited as `llm_payload.view` (call id only);
  an expired payload is `not_found`.

## Findings

- `findings.set_state`: the § 15 lifecycle; `fixed` is refused (field `state` reason
  `not_allowed`); false positive, accepted risk and reopening need a reason; `review_date`
  (`YYYY-MM-DD`) only for accepted risk.
- `findings.assign`: the assignee must be an active admin or a member of the project
  (`assignee_id` / `not_a_member`); `null` unassigns; writes the `assigned` history event with the
  acting user.
- `findings.resolve_review` on an open `needs_review` finding only (`conflict` otherwise):
  `confirm` (outcome exploitable, state confirmed), `false_positive` (`note` is the required
  reason) or `reverify` (as `findings.reverify`).
- `findings.list` returns the counted findings by default; `scope` `unverified` returns only
  findings with outcome `unverified`, `all` everything. Items carry `severity_source` (`rule` or
  `tool`: the tool's estimate of an unverified finding) and `counted`; `findings.get` adds
  `severity_estimate` (`{tool, rule_id, label, cvss_score}`). An unverified leaked secret or
  vulnerable dependency is counted (show it as "not verified by a model"); other unverified
  findings are not.
- `findings.counts {project_id}` (member): open (`new`, `confirmed`) findings: `open` (counted,
  not protected, by severity with `total`), `protected`, `needs_review`, `not_model_verified`
  (counted unverified findings, included in `open`), `unverified` (all open unverified findings by
  severity). The project overview reads this instead of counting by outcome.
- `findings.severity.propose` on an unverified finding: `conflict` (it has a tool estimate, not a
  rule severity; verify it first).
- A refuted unverified finding is closed by the scanner as `false_positive` (reason = the Critic's
  note, `state_changed_by` empty, audit `finding.dismissed`); a resolver may reopen it.
- `findings.reverify`: an open finding; the repository-access rule of `scans.start`; at most
  `reverify_per_day` per project per UTC day (admins not refused); one active per finding
  (`conflict`); ceiling `reverify_ceiling_micros`; history event `reverify_requested`, audit
  `finding.reverify`.
- `findings.severity.withdraw`: only the author of the request (`forbidden` for anyone else,
  admins included); only while pending.
- Comments and reasons are stored as data and reach prompts only fenced.

## Threat model

- Every version id in a call must belong to the project named in it (`not_found`).
- `threat_models.get` returns the approved version, else the pending proposal, else the
  preliminary draft from the profile (below).
- **Preliminary threat model** (`docs/design/stage2.md` § 36.5, ADR 0050). A version with
  `origin = profile` is built by the worker from the project profile, without reading source
  code: fixed rules give the content and `threats` (`TmThreat`, ranked, with CWE ids,
  `origin = rule`); when the profile's model layer runs, one cheap call may add and re-rank
  threats (`origin = model`, shown as text only). `preliminary_fill` says which (`rules` or
  `rules_and_model`), `profile_version_id` names the profile version. Its status is always
  `draft` until a project admin decides: `threat_models.approve` makes it the approved model
  (it then keeps its `threats`), `threat_models.reject` needs the usual note. It is made only
  while the project has no approved and no proposed version, at most one draft exists per
  project, a rejected draft is not made again for the same profile version, and a newer one
  supersedes the older. When any other version is proposed or approved the draft becomes
  `superseded`. It is never `approved` by itself, never makes a scan count as threat-modelled
  (`threat_model_unapproved` is decided by the approved version only), is not passed to any
  prompt, and the full scan's Mapping does not treat it as an existing model. A targeted scan
  uses its `threats` only to order its questions.
- Content written by `approve` (edited) and `edit` is validated against `threat_model.v1`: the
  typed schema, unique item ids per section (`[A-Za-z0-9._-]{1,64}`), at most 200 items per
  section, texts up to 2000 characters.
- `threat_models.edit` with `base_version_id`: `conflict` unless it is still the approved version.
- Change requests touch only `not_a_vulnerability`, `security_controls`, `assets`,
  `attacker_profiles`, `assumptions` (at most 50 operations); they must apply cleanly to the
  approved version when created. Approving applies them to that version and stores the result as a
  new approved version (`origin = change_request`); a `stale` request (its base is no longer
  approved) can only be rejected, the admin edits the model directly instead.
- The diff is per section and item id, white space ignored.
- `verdict_cache.invalidate` (project admin, step-up) deletes the project's cached verdicts.

## Provider model lists, import and evaluation runs (admin; `docs/design/stage2.md` § 30, § 34)

Built (package B1, § 30.16); the wizard methods (`llm_setup.get|update`,
`llm_probe.start|cancel|latest`, `llm_setup.propose|proposal|apply`) were removed with § 34.15.

- `llm_connectors.list_models` enqueues the provider listing (`systemone`: `validation_failed`,
  `kind`, `not_supported`); `llm_connectors.provider_models` returns the stored list with the
  catalogue match, the imported model id and the groups a model is suggested for.
- `llm_models.import` imports at most 100 models of the stored list; each value records its source
  (`provider`, `catalogue` with `price_as_of`, `estimate`, `default`); a model without any known
  price stays unusable; `self_hosted_zero_price` only for Ollama connectors, and absent means
  `true` there (ADR 0049). The result has `evaluation_queued`: imported models queued for
  evaluation (automation on, enabled and priced; an enabled unpriced one waits for its price).
- `llm_probe.get` returns an evaluation run with `origin` (`auto` for runs of the evaluation
  queue, `manual` for the wizard's earlier runs) and `decision_version` (runs that measured a
  decision model).
- No method accepts a key or base URL, so none needs step-up.

## Provider refusals (`docs/design/stage2.md` § 33, ADR 0047)

Built 2026-12-21 (builder L, § 33.15). No new method.

- **Error classes.** Every failed LLM call is stored with `error_class` (`insufficient_credit`,
  `auth`, `model_not_found`, `content_policy`, `rate_limited`, `server_error`, `timeout`,
  `connection`, `malformed_response`, `context_overflow`, `bad_request`,
  `blocked_by_network_policy`, `other`), the provider's HTTP status when there was one, and the
  provider's message after sanitising: the connector's key and anything key-like replaced by
  `[redacted]`, URLs cut to scheme and host, control characters removed, at most 300 characters.
  Provider text is untrusted: clients show it as plain text, and only to global administrators.
  Task errors and phase details that members read name a provider failure by class and status
  only (`provider call failed: content_policy (HTTP 403)`), never with the provider's words.
- `scans.usage` (member) has `failures`: failed calls (outcomes `error`, `retryable_error`,
  `context_overflow`) by agent group, model, `error_class` and `http_status` with `calls` and
  `last_at`, most calls first, at most 50 rows. `message` (the newest sanitised provider text of
  the row) is filled for global administrators only and `null` for everyone else. Non-members
  get `not_found` as before.
- `scans.llm_calls` (admin) carries `error_class`, `http_status` and `error_message` per call
  (calls recorded before carry `null`).
- `scans.get` has `llm_refusals`: the connectors (`model_id = null`) or single models
  (`model_not_found`, with `model_name`) the scan stopped calling, each with its class. After 3
  consecutive `insufficient_credit`/`auth` answers of a connector (3 `model_not_found` of a model)
  the scan sends no further request to it, fails the queued Hunter tasks of a group with no model
  left (task error `llm refused`; Critic, re-examination and control re-check tasks still run
  their fail-safe path, so waiting candidates become `needs_review` findings), ends `partial` with
  the reason `llm_refused` and stays continuable;
  the continuation calls the provider again. `rate_limited` never stops a scan this way. A
  missing credit answer falls back to the next model instead of stopping the task.
- `llm_connectors.list`/`get` have `last_failure`: the connector's most recent classified failed
  call from any purpose (class, status, model name, sanitised message, time), or `null`. A later
  successful call does not clear it.
- `llm_probe.get`: result outcome `not_run` with `error_class` (score 0, left
  out of the aptitude; a model and group with no task that ran has no aptitude). After a model's
  first `insufficient_credit`, `auth` or `model_not_found` answer its remaining tasks are recorded
  `not_run` without a call, and after a credit or key refusal so are those of the connector's
  other models. `models` has one summary per model of the run in `model_ids` order: `state`
  (`waiting`, `in_progress`, `measured`, `refused`, `not_run`, `skipped_budget`, `cancelled`; only
  `measured` has an aptitude), `planned_tasks`, `ran_tasks`, `not_run_tasks`, `skipped_tasks`,
  and the class, status and sanitised message of the first hard refusal, else the latest failed
  call. Such a run ends `partial` with `llm_refused`. Proposals name a model whose latest probe
  ran nothing `probe_not_run` (instead of `not_probed`).
- `llm_connectors.provider_models` has `effective_prices`, `price_source` (`openrouter` or
  `catalogue`) and `price_as_of` (catalogue date): what `llm_models.import` sets without the
  self-hosted zero-price confirmation, `null` when neither source has prices.

## Model failover and LLM settings (`docs/design/stage2.md` § 34, ADR 0049)

Designed and built 2026-12-21 (records: § 34.24 health and failover, § 34.25 settings,
evaluation, assignment and the decision model). All methods
are admin-only except the scan methods; no new method needs step-up; no REST endpoint is added.

- **Health.** `llm_connectors.list|get` gain `health` (`healthy`, `out_hard`, `trial`; class,
  status, sanitised message, since, until, out count); `llm_models.list` gains the model's
  effective `health` (`healthy`, `out_soft`, `out_hard`, `trial`, with `cause` `model` or
  `connector`). `insufficient_credit` and `auth` take the connector out at once,
  `model_not_found` the model; three `server_error`, `timeout`, `connection` or
  `malformed_response` failures in a row take the model out. Out for 10, 20, 40, then 60 minutes;
  then one trial call decides. `rate_limited` never counts.
- `llm_models.put_back {id}` and `llm_connectors.put_back {id}` return a model or connector to
  rotation and return the new health (`conflict` when it is already in rotation; `conflict` with
  field error `{field: "id", reason: "connector_out"}` when a model is out only because of its
  connector). Admin only, no step-up; one audit entry (`llm_model.put_back` /
  `llm_connector.put_back`) and one `llm_health.changed` event. A connector back in rotation (put
  back or a successful trial) restarts the evaluation queue when one of its models is `queued`.
- **Assignment.** `agent_configs.get|put` use `primary` / `primary_model_id` and `backups` /
  `backup_model_ids` (0-2, distinct) instead of `fallback_models`; `agent_configs.put` refuses
  `decision` (`agent_group`, `decision_model_section`).
  - `llm_assignment.propose {use_referee, groups?}` stores a `queued` proposal and ranks it in the
    worker by `rank.v3` (§ 38.4): per group a primary and up to two backups; for each backup another
    provider's model wins when it scores at most 20 below the best remaining one
    (`other_provider`); `out_hard` models (or of an `out_hard` connector) are excluded
    (`out_of_rotation`), `out_soft` ones stay eligible (`out_soft_now`). Warnings
    `no_candidate`, `one_backup`, `no_backup`, `backups_same_provider`, `same_family_as_hunters`,
    `unpriced_ignored`, `nothing_probed`, `referee_failed_rule_used`. `groups` empty = every group
    but `decision`; `decision` in `groups` is refused (`groups`, `decision_model_section`).
    `use_referee` asks the configured decision model (ledger USD 0.20, opaque labels and facts
    only, fails closed per group); without a decision model, or when it is disabled, unpriced or
    out of rotation: `validation_failed` (`use_referee`, `no_decision_model`). One proposal at a
    time (`conflict`).
  - `llm_assignment.get {proposal_id?}` returns `{proposal}`: the named one (`not_found` for an
    unknown id) or the newest, `null` when there is none. A wizard proposal reads `legacy: true`,
    `superseded`, without groups. Each group has `primary`, `backups` (each with `role`,
    `headline` `best_score` / `other_provider` / `next_best`, reasons and score), `candidates`,
    `warnings` and `better`.
  - `llm_assignment.apply {proposal_id, groups: [{agent_group, primary_model_id,
    backup_model_ids}]}` writes the global rows of exactly the listed groups in one transaction
    after the `agent_configs.put` checks (ensembles and the iteration limit of an existing
    row are kept); the proposal must be `ready` and of the current format (`conflict`); project
    overrides are never touched; a place that differs from the proposal is recorded
    `hand_picked` in the audit row. Returns `agent_configs.get` (global).
  - `llm_assignment.discard {proposal_id}` (admin) throws a `ready` proposal away for good: its
    status becomes `cancelled` (no migration, the status already existed), nothing is applied,
    one audit row `llm_assignment.discard` is written and `llm_assignment.updated` is sent. A
    second call on the same proposal returns it unchanged; any other status is `conflict`, an
    unknown id `not_found`. A `cancelled` proposal is never `better_proposal_id`, the page does not
    offer it, and the worker does not write an automatic proposal with exactly the same content
    again (and nothing applied since); when a model, a score or the current assignment changes,
    the content changes and a new proposal can come. Returns the proposal.
  - When the evaluation queue drains after at least one model was `evaluated`, the worker stores a
    rule-only proposal (`origin: auto`, `ready`, no cost) unless an admin's proposal is queued or
    running; `better_groups` lists the groups that differ from the global assignment and where
    the proposed primary scores at least 5 above the current one, an empty place is filled, or
    a current model is `out_hard`, disabled, unpriced or gone. Nothing is applied by itself.
- **Decision model** (a property of the model, not of its connector; corrected 2026-12-21). A
  model is a decision model by its `systemone` connector, its catalogue tier `decision` (also
  matched by name at read time, so `typesafe/jev-*`, `liquid/d1.2*`, `nimble`, `tev1`, ... are
  recognised on `openai_compat` and `ollama` connectors without a new import), the provider's
  model listing (OpenRouter's `decisions` output modality) or `marked_decision`
  (`llm_models.update`; not for an `anthropic` connector, which has no decision endpoint:
  `marked_decision`, `no_decision_endpoint`; unmarking the configured decision model while it
  has no other source: `conflict` with field error `{field: "marked_decision", reason:
  "in_use_as_decision_model"}`). A change of a model's decision status resets its evaluation and
  queues it again under the usual rules. `llm_models.list` has `marked_decision` and
  `decision_source` (`connector`, `catalogue`, `provider`, `manual`, or `null`).
  `llm_decision_model.set {model_id|null}` writes the global `decision` row (primary only,
  engine `systemone`: the provider's decision endpoint; `model_id`, `unknown_model` /
  `not_a_decision_model`) or deletes it with `null`, and returns the decision section. A
  decision model is called only on its provider's decision endpoint (OpenRouter
  `{base}/decisions`, Ollama `/v1/systemone`, a `systemone` connector's `systemone_path`) and is
  evaluated with the decision task set only (`decision.classify`, `decision.reach`,
  `decision.suspicion`, `decision_probe_version` 1); it is never offered or accepted in a chat
  group.
- **Evaluation.** `llm_settings.get` returns `auto_evaluate` (default on),
  `evaluation_ceiling_micros` (default 500000) with its bounds (50000-5000000), the roles,
  `catalogue_version`, `probe_version`, `decision_probe_version`, `rank_rule_version`, `counts`
  per evaluation status plus `missing` (enabled, priced, `none`), `evaluation_spent_30d_micros`,
  `better_proposal_id` (newest `ready` proposal with `better_groups`, newer than the last apply),
  the decision section (model, source, health, evaluation; `warning` `not_a_decision_model` for a
  row whose model is no decision model), `configured_groups`, `updated_by`, `updated_at`.
  `llm_settings.update {auto_evaluate?, evaluation_ceiling_micros?}` (`out_of_range`); turning the
  automation on queues nothing, turning it off cancels nothing.
  - Adding a model (`llm_models.create`, `llm_models.import`) with the automation on queues an
    enabled, priced model with the settings' ceiling; an enabled unpriced one is
    `waiting_for_price` and is queued by the `llm_models.update` that gives it its first input
    and output price (back to `none` when the automation is off by then). `llm_models.create`
    without prices takes them from the provider's stored list, then the catalogue, then zero for
    an Ollama connector (`self_hosted`).
  - `llm_models.evaluate {model_ids (1-50, distinct), ceiling_micros?, depth?}` queues models in `none`,
    `not_evaluated`, `evaluated` or `outdated`; refusals per model: `disabled` (model or
    connector), `unpriced`, `already_queued`, `running`, `decision_model` (`deep` only); `model_ids`, `unknown_model`.
    `llm_models.evaluate_missing {}` returns `{queued, ceiling_total_micros}`. More than 200
    queued at once: `validation_failed` (`model_ids`, `too_many`).
  - `llm_models.evaluation_cancel {model_id}`: a `queued` model goes back to `evaluated` (when it
    was evaluated before) or `none`; a `running` one asks its run to stop and ends
    `not_evaluated` / `cancelled` unless a group was already measured; otherwise `conflict`.
    Returns the model's `evaluation`.
  - `llm_models.list` has `evaluation`: `status` (`none`, `waiting_for_price`, `queued`,
    `running`, `evaluated`, `not_evaluated`, `outdated`), `reason` and `error_class` with
    `not_evaluated` (`provider_refused` / `provider_failed` with a class, `budget_exhausted`,
    `cancelled`, `no_applicable_group`, `internal_error`, `decision_model`: the provider
    answered that the model is a decision model, so the page asks the admin to mark it), `waiting_for_provider` (queued while
    its connector is out), `score` (rounded mean of the measured groups' aptitudes, never for
    `not_evaluated`) and `groups`, `run_id`, versions, `evaluated_at`, `requested_at`,
    `ceiling_micros`.
  - **Thorough evaluation** (§ 38, ADR 0060). `depth` is `quick` (default) or `deep`. The default ceiling
    of `deep` is `deep_evaluation_ceiling_micros` (2000000) of `llm_settings.get`, which also has
    `deep_evaluation_cases`. `evaluation.depth` says what is queued or running.
    `evaluation.suitability` (`null` = never measured) has `run_id`, `measured_at`, `outdated` and per
    agent group `score` (0-100, shown as 0-10), `gap` (why there is no score: `no_tools`,
    `budget_exhausted`, `cancelled`, `provider_failed`, `not_measured`), `warnings`
    (`context_too_small`, `output_too_small`), `cases`, `answered`, `missed`, `false_alarms` and
    `median_latency_ms` (one case). `llm_probe.get` has `depth`. Proposal candidates have
    `facts.suitability` and the reasons `thorough_score` and `quick_score_only`.
  - The worker's `llm.evaluate` job evaluates one model at a time instance-wide (oldest request
    first, models of a connector that is out wait); a model no group can use ends
    `no_applicable_group` without a run.
  - `llm_connectors.create` (all kinds but `systemone`) and an update of the key, `base_url` or
    `kind` enqueue the provider listing.
- **Scans.** `scans.get` gains `model_switches` (at most 200: `switched`, `restored`,
  `group_exhausted`, `decision_fixed_rule`, with model names, roles, class, HTTP status and times;
  never provider text); `scans.usage` rows gain `role` and `tasks`; `scans.llm_calls` gains
  `chain_position` and `trial`. `scans.start`, `scans.continue` and `scans.availability` refuse
  with `models_out_of_rotation` (field `models`) when every model of a needed group is `out_hard`.
  A scan whose group has no model left ends `partial` (`llm_refused` and/or `llm_unreachable`)
  and stays continuable.
- **Events:** new `llm_health.changed {connector_id, model_id?}` and `llm_settings.updated`;
  `llm_setup.updated` becomes `llm_assignment.updated`.

## Project profile (`docs/design/stage2.md` § 31)

Built (package B2, § 31.15):

- `projects.profile.get` and `projects.profile.versions` (member; a non-member gets `not_found`):
  the latest or a given version (a `version_id` that is not a version of this project:
  `validation_failed` on `version_id`), or `waiting_for` (`project_not_ready`, `first_scan`, `no_scan`). Members see the model layer's
  cost.
- `projects.profile.refresh` (project admin) enqueues a build; the model layer still runs at most
  once a day per project and within the ceiling. `projects.profile.cancel` (project admin) cancels
  the active model-layer run (`conflict` when none).
- The automatic tools-only scan is a first scan: it starts once when a project becomes ready and
  has never been scanned; a later readiness (repository turned private and public again, a
  credential removed and re-assigned) records `skipped_scanned` and starts nothing.
- `scan_settings.put` gains `profile_ceiling_micros` (0..100 000 000 micro-USD, 0 = no model
  layer) and `auto_first_scan`; `projects.scan_config.put` gains the override
  `profile_ceiling_micros` (`null` inherits). Both are validated and audited like the other
  fields (built).
- Step 2 (§ 33.16, no new method or field): a full scan's hunt tasks carry hints from the profile
  version the scan recorded (technologies and focus areas, at most 4 KiB, fenced as untrusted in
  the Hunter prompt; they never suppress or downgrade a candidate). `projects.profile.versions`
  lists at most the newest 20 versions plus the ones still in use: `maintenance.prune` deletes
  older versions daily, except one with a queued or running model-layer run, the one holding the
  project's latest run, one whose model layer a remaining version carries, and the one a queued
  or running scan recorded. A scan's `config_snapshot.profile_id` may name a pruned version.
- Catalogue prices: the model catalogue (`2026-12-21`) carries dated list prices for Claude, GPT
  and Gemini models from the vendors' own price pages; `llm_models.import` uses them only when the
  provider's list has no price (`price_source = catalogue`, `price_as_of`).

## Repository access check (`docs/design/stage2.md` § 35.1, ADR 0052)

Built (builder A, § 35.8). Code: `crates/core/src/repo_access.rs`,
`crates/api/src/ops/repo_access.rs`, `crates/worker/src/repo_access.rs`.

- `Project.repo_access` is `null` without a credential (and for benchmark projects). Every
  member sees `state` (`unchecked`, `ok`, `token_invalid`, `repo_not_visible`, `rate_limited`,
  `unreachable`), `reason` (`missing_permission_or_approval`, `sso_required`, `token_expired`),
  `checked_at`, `may_check` (admin or resolver) and `next_manual_check_at`. Only instance admins
  get `admin`: the credential, GitHub's HTTP status, the token's expiry (as GitHub reported it,
  else as entered) and `expiry_warning` (14 days). `scan_ready` is false while the state is
  `token_invalid` or `repo_not_visible`; the other states do not block (the worker checks again
  before the clone).
- `projects.repo_access.check {project_id}` (resolver; readers `forbidden`, non-members
  `not_found`): queues `github.repo_access`. A project without a credential gives
  `validation_failed` field `github_credential` reason `required`. At most 1 accepted request a
  minute and 10 an hour per project, counted in `repo_access_manual_checks` under the project's
  row lock; beyond that `too_many_requests` with `retry_after_seconds`. A refused request does
  not count. Answer `RepoAccessCheckAccepted` (`job_id` is `null` when a check was already
  queued); audit `project.repo_access_check`. The result arrives with the event
  `project.repo_access.updated`.
- `GithubCredential` (admins) carries `reported_expires_at` (from the
  `github-authentication-token-expiration` header), `expiry_warning` on the effective expiry and
  `failing_projects` (active projects whose state is `token_invalid` or `repo_not_visible`).
- Resets: a new repository link or credential on a project, and a new token on a credential,
  put the affected projects back to `unchecked` and queue new checks (`github.repo_access`,
  `github.credential_check`). Creating a credential queues `github.credential_check`.
- The worker stores each result only while the project still has the checked repository,
  credential and token. A changed state or reason writes the system audit entry
  `project.repo_access_change` and publishes `github_credential.access_updated`. A change of the
  token's status (`GET /user`) writes `github_credential.check`. No entry, event, log line or
  answer carries the token.

## Archived projects (`docs/design/stage2.md` § 35.2, ADR 0051)

Built (builder B, § 35.9). Code: `crates/api/src/ops/projects.rs`,
`crates/core/src/repo/project_archive.rs`, `crates/worker/src/project_cleanup.rs`.

- `projects.archived.list` (instance admin; members and other users get `forbidden`): archived
  projects, newest `archived_at` first, 50 per page by default (at most 200). `q` is a
  case-insensitive substring of the name, slug or repository link (`%` and `_` match
  literally). Each item carries the counts a decision needs: `scans`, `findings`,
  `active_scans` (queued or running) and `active_profile_runs`.
- `projects.restore` (instance admin): `not_found` for a missing or live project. Members,
  scans, findings, threat models and the profile come back unchanged. Every schedule of the
  project is turned off (`enabled = false`, no next run) until an admin turns it on. The
  repository visibility and the access check run again (`github.repo_visibility`,
  `github.repo_access`). A restore starts no scan and is no readiness transition (no automatic
  first scan). Audit `project.restored` (slug, name, `schedules_disabled`); event
  `project.restored` `{project_id}` to the project's members and admins.
- `projects.delete` (instance admin, re-authentication within 10 minutes): checks in this
  order, with the project row locked:
  - missing or live project: `not_found`;
  - a queued or running scan: `validation_failed`, field `project`, reason `scan_active`;
  - a queued or running profile run: reason `profile_run_active`;
  - `confirm_name` (trimmed) not exactly the stored name: field `confirm_name`, reason
    `mismatch`.
  Then, in one transaction:
  - the audit entry `project.deleted` (slug, name, repository link, counts of scans and
    findings) is written; the audit log keeps it and every older entry of the project;
  - the debug payloads of the project's LLM calls are deleted, and so are the jobs that are not
    running and name the project, one of its scans or one of its profile runs;
  - the project row is deleted, and the foreign keys remove every row that belongs to it (scans
    with their phases, tasks and index data, findings with events, comments, evidence and
    override requests, threat models and change requests, profile versions and runs, members,
    schedules, scan configuration, model assignments, private registries with their tokens, and
    manual access checks);
  - the LLM calls stay without their link to the scan or the project, so instance spend totals do
    not change.
  After the commit the event `project.deleted` `{project_id}` goes to admins. The answer is
  `ProjectDeleted` (`project_id`, `scans`, `findings`). The slug, name and repository link can be
  used again at once.
- Sandboxes and source copies: the scans that ended in the last 48 hours (at most 200) go to one
  `project.cleanup_sandboxes` job. The worker destroys each sandbox through the broker (a sandbox
  that is already gone counts as done), removes its own source copy and audits
  `sandbox.destroy` with `reason` `project_deleted`. Copies on other worker replicas go with their
  periodic sweep, and the broker removes any sandbox older than 24 hours.

## Removals from the global assignment and reset error (`docs/design/stage2.md` § 34.29, ADR 0057)

Built 2026-12-22 (record: § 34.29.14). Admin only, WebSocket only, no REST endpoint.

- **Out for good leaves the global assignment.** A model leaves every place of the global agent
  group configurations (primary, backups, ensemble) and the global decision model when:
  - its provider is disabled (`llm_connectors.update` with `enabled: false`, step-up) or deleted
    (`llm_connectors.delete`), reasons `provider_disabled` / `provider_deleted`;
  - it is deleted (`llm_models.delete`), reason `model_deleted`;
  - the worker takes its provider out for credit or a refused key (`insufficient_credit`,
    `auth`) or the model itself (`model_not_found`), in the same transaction as the health change.
  The remaining models of a group keep their order and move up; a group left without a model has
  no global row (the decision model then falls back to the fixed rule). Project overrides are
  never changed. Models out for a time (`out_soft`, a rate limit) stay in their places.
- Each removed place is an open removal until a person writes that group again:
  `agent_configs.put` for the global row, `llm_assignment.apply` of a proposal that lists the
  group, or `llm_decision_model.set` (a model or `null`) for the decision model. Putting a model
  or provider back, a successful trial and enabling a provider again resolve nothing and never
  return a model to its old place. A `ready` proposal that names a removed model becomes
  `superseded`.
- `llm_assignment.removals` (`{}`) returns `{removals: [...]}`: the open removals, newest first, at
  most 200. Each has `agent_group`, `place` (`primary`, `backup_1`, `backup_2`, `ensemble`),
  `model_id` and `connector_id` (`null` once deleted), `model_name` and `connector_name` (kept as
  they were), `reason`, `removed_at` and `removed_by` (`null`: the system).
- `agent_configs.put` for a global row, `llm_assignment.apply` and `llm_decision_model.set` refuse a
  model that is out for good (its own or its connector's health is `out_hard`, or a trial after a
  hard refusal): `validation_failed`, reason `out_of_rotation`, field `primary_model_id`,
  `backup_model_ids`, `ensemble_models` or `model_id`. A project override is not refused. A model
  or provider disabled while the write waited is refused with `model_disabled`, as before.
- `llm_models.list` returns `[]` for a disabled connector (an unknown one stays `not_found`).
- **Reset error.** `llm_connectors.clear_failure {id}` hides the connector's last failure and a
  failed connection test from before now (`failure_cleared_at` on the connector; `last_failure`
  is returned only when newer). `conflict` with the field error `{field: "id", reason:
  "connector_out"}` while the connector is out of rotation (use `llm_connectors.put_back`, which
  resets the error too); a refusal being recorded at that moment is waited for and then gives
  `connector_out`. The reset never changes the connector's health. With nothing to clear the
  connector comes back unchanged, without an audit entry or event.
- **Audit.** `llm_assignment.remove` (admin or system: reason, connector, models, places, deleted
  groups, superseded proposals); `llm_connector.clear_failure` (class, HTTP status, time, whether a
  failed test was hidden; never the provider text). `llm_connector.update`,
  `llm_connector.delete` and `llm_model.delete` add `removed_places`; `llm_connector.put_back`
  adds `failure_cleared: true`.
- **Events** (admins): `llm_assignment.updated {}` after a removal or a resolution,
  `agent_config.updated {}` when global rows changed, `llm_settings.updated {}` when the decision
  model went, `llm_connector.updated {connector_id}` after a reset or a put back.
- **Running scans** keep the configuration they started with. A model out for good is skipped by
  failover as before (the next model of the chain answers). A replica that already built a scan's
  model client keeps calling a disabled or deleted provider's model until the scan ends.

## LLM activity and shared limits (§ 37, ADR 0059)

- `llm_connectors.create|update|get|list` have `max_models` (1 to 64, or `null` = no limit): how many
  different models may work at the same time. When `create` leaves it out, `ollama` gets 1 and the
  other kinds no limit. An explicit `null` lifts the limit.
- `llm_activity.get` (every signed-in user) returns `models` (model, provider, kind of work, agent
  group, active and waiting calls, `done` of `total`) and `queue` (scans and evaluations that wait).
  `scan_id`, `scan_kind`, `project_id` and `project_name` are `null` for projects the caller cannot
  read. There is no event: the UI polls it every 5 s.
- `scans.get` has `llm_wait` (`waits_for`: `scan` or `evaluation`, `project_id`, `since`) while a queued
  scan waits for its provider.
- `ModelEvaluation.waiting_for_scan` names the project whose scan a queued or paused evaluation waits
  for (a `running` one with a name is paused, § 38.3).
