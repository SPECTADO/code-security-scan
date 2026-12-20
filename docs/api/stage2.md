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
  `kind` is sent, or `allow_private_network` is sent as `true`, even with the stored value. A
  changed `base_url` or `kind` clears the stored key unless a new `key` is sent in the same call.
  Kind-specific fields (`systemone_path`, `anthropic_version`) are cleared when the kind no longer
  uses them.
- `llm_connectors.test` and `llm_models.import_prices` (OpenRouter connectors only, field
  `connector_id` reason `not_openrouter`) enqueue a worker job and return its `job_id`; a job
  already queued or running for the connector is returned instead of a second one.
- Deleting a connector or model referenced by an agent group configuration is a `conflict`.

## Agent groups

- `agent_configs.get` (admin) returns the global rows, the project overrides and, per group, what
  a scan would use (`source` `project` / `global` / `none`) with problems (`not_configured`,
  `no_usable_model`, `missing_model`).
- `agent_configs.put` checks every model: it exists (`unknown_model`), it and its connector are
  enabled (`model_disabled`), it supports tools for `mapping`, `hunters`, `critic`, `test_writer`
  (`needs_tools`); System One models serve only `decision` with the `systemone` engine
  (`wrong_model_kind`); `structured_llm` needs JSON Schema support (`needs_json_schema`).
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
- `kind`: `full`, `quick` (design § 6.8) or `tools_only` (§ 6.9); omitted means `full` for a new
  schedule and keeps the stored type on an update; `reverify` is `validation_failed` field `kind`
  reason `not_allowed`. The type is in the audit summary and in `ScanSchedule.kind`.
- A due schedule whose type needs models that are not configured is skipped and audited as
  `scan.schedule_skipped` with `reason` `no_connector` or `no_usable_models` and the `kind` (as
  `scans.start` would refuse); other skip reasons: `scan_active`, `repository_not_ready`,
  `project_archived`.

## Scans

- `scans.start {project_id, kind?}` (resolver): `kind` is `full` (default), `quick`
  (design § 6.8) or `tools_only` (§ 6.9: no model call, no connector or model needed, cost
  ceiling 0); everything else comes from the admin's configuration. In order:
  0. **type**: `reverify` is refused with `validation_failed` field `kind` reason `not_allowed`
     (an unknown value is `bad_request`);
  1. **repository access** (ADR 0039): a GitHub credential or a repository verified public
     (`bench_local` needs neither), else `validation_failed` field `repository` reason
     `credential_required`; when the visibility is `unknown`, a fresh check is queued first and
     committed even though the call is refused;
  2. **daily cap** (D10): at most `manual_scans_per_day` user-started manual scans per project
     per UTC calendar day, full and quick together; tools-only scans have their own
     `tools_only_scans_per_day` (default 24) and do not count toward the first (admins' scans
     count, but admins are never refused); beyond it `too_many_requests` with
     `retry_after_seconds` until the next UTC midnight;
  3. **models**: no enabled LLM connector at all -> `validation_failed` field `models` reason
     `no_connector` (message `no LLM provider is configured`); else every group the type needs has
     a usable model, else reason `no_usable_models`, message `no usable model is configured for
     the <group> group`. Full: `mapping`, `planner`, `first_pass`, `hunters`, `critic`,
     `reporter` (and `test_writer` when isolated tests are on); quick: `critic` and `reporter`;
     tools-only: none;
  4. one active full, quick or tools-only scan per project and branch (`conflict`).
  The scan, its phases and the first phase job are written in one transaction; audit
  `scan.start`, event `scan.created`.
- `scans.availability {project_id}` (member; non-members `not_found`): for each startable type
  (`full`, `quick`, `tools_only`) `{kind, available, reason, group, retry_after_seconds,
  used_today, daily_cap, needs_model}`. `reason` is the first that applies, in this order:
  `not_allowed` (reader), `project_not_ready` (the repository-access rule of step 1; nothing is
  queued), `cap_reached` (with `retry_after_seconds`), `no_connector`, `no_usable_models` (with
  `group`, the first group without a usable model), `scan_active`; `null` when available.
  `daily_cap` is `null` for administrators (never capped); `used_today` counts the project's
  user-started manual scans under the type's cap since UTC midnight (full and quick share one
  count). The same rules as `scans.start`
  (`app_core::availability`); the UI disables a type and shows the reason (en/cs message keys are
  the UI's).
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
- `threat_models.get` returns the approved version, or the newest proposal while none was ever
  approved.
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
