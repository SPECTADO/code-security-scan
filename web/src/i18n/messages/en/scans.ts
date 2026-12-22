// English texts, namespace `scans` (aggregated in `../../en.ts`). Owner: WP10.
// Also holds the project overview texts (`overview.*`), which belong to the same package.

export const scans = {
  // list
  "scans.title": "Scans",
  "scans.hint":
    "Every scan of this project, newest first. A scan that ran out of budget or time is partial: open it to see exactly what was not scanned.",
  "scans.start": "Start scan",
  "scans.started": "The scan was queued.",
  "scans.filter_status": "Filter by status",
  "scans.all_statuses": "All statuses",
  "scans.col_status": "Status",
  "scans.col_started": "Started",
  "scans.col_commit": "Commit",
  "scans.col_duration": "Duration",
  "scans.col_cost": "Cost against ceiling",
  "scans.col_findings": "Findings",
  "scans.cost_of": "{spent} of {ceiling}",
  "scans.empty_title": "No scans yet",
  "scans.empty_text":
    "Start the first scan to find out what is exploitable in this repository. It uses the models, ceiling and branch an administrator configured.",
  "scans.no_results_title": "No matching scans",
  "scans.no_results": "No scan has this status.",
  "scans.load_error": "The scans could not be loaded",
  "scans.load_more": "Show older scans",
  "scans.threat_model_draft": "Unapproved threat model",
  "scans.kind.full": "Full scan",
  "scans.kind.reverify": "Re-verification",
  "scans.kind.quick": "Quick scan",
  "scans.kind.tools_only": "Tools-only scan",
  "scans.kind.legend": "Scan type",
  "scans.kind.full_text":
    "Searches the whole project with every agent. Slower and costlier; finds logic and access-control flaws too.",
  "scans.kind.quick_text":
    "Verifies only what the static analysers report. Fast and cheap, but it does not look for logic or access-control flaws.",
  "scans.quick_title": "Quick scan",
  "scans.err.no_models_quick":
    "No usable model is configured for a quick scan (it needs the critic and reporter groups). An administrator must set up the models first.",
  "scans.err.kind": "This scan type cannot be used here.",
  "scans.partial.llm_unreachable_detail":
    "Model connectors that could not be reached: {n}. They were not called again, and tasks that needed them were not retried; the affected candidates need review.",
  "scans.quick.title": "Quick scan: not everything was looked for",
  "scans.quick.text":
    "Only what the static analysers reported was verified. This scan did not look for logic flaws or access-control flaws, so the absence of such findings proves nothing. Run a full scan for those.",
  "scans.quick.over_cap":
    "{n} analyser hits were left unverified because the candidate limit was reached.",
  "scans.quick.result_title": "Analyser hits",
  "scans.quick.result_text":
    "How the hits of the classic analysers became candidates for verification.",
  "scans.quick.hits": "Hits",
  "scans.quick.candidates": "Candidates",
  "scans.quick.merged": "Merged duplicates",
  "scans.quick.no_class": "Without a class",
  "scans.quick.tools": "Analyser runs",
  "scans.quick.ns_intro":
    "A quick scan plans no files or units, so there is no coverage tree. This is what it did not look for.",
  "scans.quick.ns_title": "Not looked for",
  "scans.quick.ns_text": "Gaps of a quick scan, with the reason of each.",
  "scans.quick.class_not_looked": "not looked for in a quick scan",
  "scans.quick.tool_missing": "did not complete ({status})",
  "scans.run_status.running": "Running",
  "scans.run_status.done": "Done",
  "scans.run_status.failed": "Failed",
  "scans.run_status.timeout": "Timed out",
  "scans.run_status.skipped": "Skipped",
  "scans.run_status.unknown": "Unknown",
  "scans.trigger.manual": "Started by hand",
  "scans.trigger.schedule": "Schedule",
  "scans.trigger.bench": "Benchmark",
  "scans.trigger.reverify": "Re-verification",
  "scans.trigger.auto": "Automatic first scan",
  "scans.status.queued": "Queued",
  "scans.status.running": "Running",
  "scans.status.completed": "Completed",
  "scans.status.partial": "Partial",
  "scans.status.failed": "Failed",
  "scans.status.cancelled": "Cancelled",

  // start dialog
  "scans.start_title": "Start a scan",
  "scans.start_text":
    "The scan reads the default branch at its current commit. It never changes the repository.",
  "scans.start_branch": "Branch",
  "scans.start_ceiling": "Cost ceiling",
  "scans.start_estimate": "Previous scan cost",
  "scans.start_no_estimate": "No estimate yet",
  "scans.start_cap": "Scans of this type",
  "scans.start_cap_admin": "Administrators are not limited",
  "scans.start_cap_used": "{used} of {cap} today",
  "scans.start_config_note":
    "Branch, models and ceilings are set by an administrator. When the ceiling is reached the scan stops and is shown as partial, with the list of what was not scanned.",
  "scans.err.conflict": "A scan of this project is already queued or running.",
  "scans.err.conflict_reverify": "A re-verification of this finding is already queued or running.",
  "scans.err.cap":
    "The daily limit of manual scans for this project is reached. Try again later or ask an administrator.",
  "scans.err.cap_reverify":
    "The daily limit of re-verifications for this project is reached. Try again later or ask an administrator.",
  "scans.err.repository_not_accessible":
    "The project's GitHub token cannot read the repository, so no scan was started. Check the repository access, or ask an administrator.",
  "scans.err.no_access":
    "The repository is not verified as public and the project has no GitHub credential. An administrator must assign a credential first.",
  "scans.err.no_models":
    "No usable model is configured for the scan. An administrator must set up the models first.",

  // detail
  "scans.detail_title": "Scan",
  "scans.reverify_title": "Re-verification",
  "scans.back": "All scans",
  "scans.not_found_title": "Scan not found",
  "scans.not_found_text": "This scan does not exist, or you do not have access to it.",
  "scans.cancel": "Cancel scan",
  "scans.cancel_title": "Cancel this scan?",
  "scans.cancel_text":
    "The scan stops after the step it is working on. What it found so far is kept; the rest is listed as not scanned.",
  "scans.cancel_requested": "Cancellation requested.",
  "scans.cancel_pending": "Cancellation was requested. The scan stops after its current step.",
  "scans.progress_title": "Progress",
  "scans.stepper": "Scan phases",
  "scans.stepper_skipped": "Not run in this scan: {phases}",
  "scans.progress": "{done} of {total}",
  "scans.phase.queued": "Queued",
  "scans.phase.source": "Fetch source",
  "scans.phase.sandbox": "Prepare sandbox",
  "scans.phase.prepare": "Install and build",
  "scans.phase.index": "Index code",
  "scans.phase.analysers": "Classic analysers",
  "scans.phase.mapping": "Threat model",
  "scans.phase.plan": "Plan",
  "scans.phase.hunt": "Hunt and verify",
  "scans.phase.isotest": "Isolated tests",
  "scans.phase.report": "Report",
  "scans.phase.finalise": "Finalise",
  "scans.phase.cleanup": "Clean up",
  "scans.phase.done": "Done",
  "scans.phase_status.pending": "Waiting",
  "scans.phase_status.running": "Running",
  "scans.phase_status.done": "Done",
  "scans.phase_status.failed": "Failed",
  "scans.phase_status.skipped": "Skipped",
  "scans.failed.title": "The scan failed",
  "scans.failed.unknown": "The scan stopped with an error.",
  "scans.error_code.repository_not_public":
    "The repository is not public and the project has no GitHub credential.",
  "scans.error_code.repository_visibility_unknown":
    "The visibility of the repository could not be checked. Try again later.",
  "scans.error_code.repository_not_accessible":
    "The repository could not be accessed with the assigned credential.",
  "scans.error_code.repository_too_large": "The repository is larger than the allowed size.",
  "scans.error_code.clone_failed": "The repository could not be cloned.",
  "scans.error_code.index_failed": "The code could not be indexed.",
  "scans.error_code.no_usable_models": "No usable model was available for the scan.",
  "scans.error_code.internal": "An internal error stopped the scan.",
  "scans.error_code.commit_unavailable":
    "The commit of the scan being continued is no longer in the repository (for example after a force-push). Start a new scan instead.",
  "scans.partial.title": "This scan is partial",
  "scans.partial.text":
    "Part of the planned work was not done. Findings below are real, but the absence of a finding in the parts that were not scanned means nothing.",
  "scans.partial.show": "Show what was not scanned",
  "scans.partial.budget_exhausted": "The cost ceiling was reached.",
  "scans.partial.token_limit": "The token limit was reached.",
  "scans.partial.time_limit": "The time limit was reached.",
  "scans.partial.tasks_failed": "Some tasks failed after retries.",
  "scans.partial.llm_unreachable": "A language-model connector could not be reached.",
  "scans.partial.llm_refused": "The model provider refused calls.",
  "scans.partial.llm_refused_item": "The provider refused the calls: {reason}.",
  "scans.partial.llm_refused_model": "The model {model} was refused: {reason}.",
  "scans.partial.llm_refused_detail":
    "The scan stopped calling what was refused, so the Hunter tasks that needed it did not run; candidates that were waiting for verification are kept as findings that need review.",
  "scans.partial.llm_refused_continue":
    "Once the cause is fixed, you can continue this scan: the work already done is kept.",
  "scans.partial.show_failures": "Show failed calls",
  "scans.list.refused":
    "The provider refused calls. You can continue this scan once the cause is fixed.",
  "scans.failures.title": "Failed calls by reason",
  "scans.failures.text":
    "Calls that ended in an error, grouped by job, model and the reason the provider gave. Retries count as calls.",
  "scans.failures.unclassified": "Reason not recorded",
  "scans.failures.calls": "{n} calls",
  "scans.failures.last": "last seen {when}",
  "scans.failures.message": "Provider message",
  "scans.tab.summary": "Summary",
  "scans.tab.not_scanned": "Not scanned",
  "scans.tab.candidates": "Rejected candidates",
  "scans.tab.analysers": "Analysers",
  "scans.tab.usage": "Usage",
  "scans.tab.config": "Configuration",

  // budget
  "scans.budget.title": "Budget",
  "scans.budget.aria": "Spent {spent}, reserved {reserved} of the ceiling {ceiling}",
  "scans.budget.spent": "Spent",
  "scans.budget.reserved": "Reserved",
  "scans.budget.ceiling": "Ceiling",
  "scans.budget.tokens": "{input} tokens in, {output} out",
  "scans.budget.token_ceiling": "token limit {n}",
  "scans.budget.incomplete": "Some calls could not be priced, so the cost shown is a lower bound.",

  // delta
  "scans.delta.new": "new findings",
  "scans.delta.fixed": "fixed findings",
  "scans.delta.regressions": "regressions",

  // summary tab
  "scans.summary.title": "What this scan found",
  "scans.summary.new": "New",
  "scans.summary.fixed": "Fixed",
  "scans.summary.regressions": "Regressions",
  "scans.summary.protected": "Protected",
  "scans.summary.needs_review": "Needs review",
  "scans.summary.pending": "The summary appears when the scan has finished.",
  "scans.summary.none": "This scan recorded no summary.",
  "scans.summary.severity_title": "Open findings by severity",
  "scans.summary.severity_text": "Effective severity after this scan.",
  "scans.summary.draft_note":
    "This scan used a threat model that was not approved yet. Its findings may change once an administrator approves or edits the model.",
  "scans.summary.draft_link": "Open the threat model",
  "scans.estimate.title": "Estimate",
  "scans.estimate.text":
    "Planned work and expected cost from the planning step, based on the project's earlier scans.",
  "scans.estimate.cost": "Expected cost",
  "scans.estimate.units": "Code units",
  "scans.estimate.tasks": "Tasks",
  "scans.estimate.fit": "Tiers expected to fit",

  // not scanned
  "scans.ns.intro":
    "Nothing in the plan was skipped because of limits. Files that are vendored, generated or tests are ranked last but are still planned.",
  "scans.ns.partial_note":
    "These parts of the repository were planned but not scanned, each with the reason. The next scan raises their priority.",
  "scans.ns.library_mode":
    "Library mode: no application entry point was found, so every exported function was treated as reachable by a caller.",
  "scans.ns.coverage_title": "Code that was not scanned",
  "scans.ns.coverage_text":
    "Directories and files with planned work that was not done. Open one to go down to its units.",
  "scans.ns.breadcrumb": "Location",
  "scans.ns.root": "Repository",
  "scans.ns.col_path": "Path",
  "scans.ns.col_reason": "Reason",
  "scans.ns.col_done": "Units done",
  "scans.ns.col_gaps": "Gaps",
  "scans.ns.no_gaps_title": "No gaps here",
  "scans.ns.no_gaps_text": "Everything planned below this location was scanned.",
  "scans.coverage_units": "{done} of {total} units",
  "scans.coverage_tier": "tier {tier}",
  "scans.coverage_gaps": "{n}",
  "scans.gap.budget": "Cost ceiling reached",
  "scans.gap.time_limit": "Time limit reached",
  "scans.gap.task_failed": "Task failed",
  "scans.gap.cancelled": "Scan cancelled",
  "scans.gap.too_large": "Too large for the model",
  "scans.ns.unverified_title": "Unverified candidates",
  "scans.ns.unverified_text":
    "Suspected problems the scan found but could not verify in time. They are not findings; the next scan looks at them first.",
  "scans.candidate.unverified_budget": "Out of budget",
  "scans.candidate.unverified_time": "Out of time",
  "scans.candidate.pending": "Pending",
  "scans.candidate.merged": "Merged",
  "scans.candidate.verified": "Verified",
  "scans.candidate.rejected": "Rejected",
  "scans.ns.hits_title": "Analyser hits nobody reviewed",
  "scans.ns.hits_text":
    "Results of the classic analysers that no agent looked at because the scan ran out of limits.",
  "scans.ns.submodules_title": "Submodules not scanned",
  "scans.ns.submodules_text":
    "Git submodules whose code was not fetched. Their content is not part of this scan.",
  "scans.submodule.fetched": "Fetched",
  "scans.submodule.not_fetched": "Not fetched (setting)",
  "scans.submodule.other_host": "Hosted outside GitHub",
  "scans.submodule.not_accessible": "Not accessible",
  "scans.submodule.fetch_failed": "Fetch failed",
  "scans.submodule.nested": "Nested submodule",
  "scans.submodule.too_large": "Too large",
  "scans.ns.parse_title": "Files that could not be parsed",
  "scans.ns.parse_text":
    "The indexer could not read these files, so they were only searched as text.",

  // candidates, analysers
  "scans.candidates.title": "Rejected candidates",
  "scans.candidates.text":
    "Suspected problems the Critic examined and rejected. They are kept for audit and for measuring the scanner; they are not findings.",
  "scans.candidates.empty": "No candidate was rejected in this scan.",
  "scans.analysers.title": "Classic analysers",
  "scans.analysers.text":
    "Hits of Semgrep, Gitleaks and Trivy and what happened to each. Secrets are redacted.",
  "scans.analysers.filter_tool": "Filter by tool",
  "scans.analysers.all_tools": "All tools",
  "scans.analysers.filter_disposition": "Filter by disposition",
  "scans.analysers.all_dispositions": "All dispositions",
  "scans.analysers.count": "{n} hits",
  "scans.analysers.empty": "No analyser hits match.",
  "scans.tool.semgrep": "Semgrep",
  "scans.tool.gitleaks": "Gitleaks",
  "scans.tool.trivy": "Trivy",
  "scans.tool.gosec": "gosec",
  "scans.tool.osv_scanner": "OSV-Scanner",
  "scans.disposition.pending": "Pending",
  "scans.disposition.used_in_candidate": "Used in a candidate",
  "scans.disposition.dismissed_by_hunter": "Dismissed by a hunter",
  "scans.disposition.not_reviewed": "Not reviewed",

  // usage
  "scans.usage.title": "Usage",
  "scans.usage.text": "Calls, tokens and cost per agent group and model.",
  "scans.usage.empty": "No model call was made yet.",
  "scans.usage.col_group": "Agent group",
  "scans.usage.col_model": "Model",
  "scans.usage.col_calls": "Calls",
  "scans.usage.col_in": "Tokens in",
  "scans.usage.col_out": "Tokens out",
  "scans.usage.col_cost": "Cost",
  "scans.usage.failed": "{n} failed",
  "scans.usage.calls_title": "Model calls",
  "scans.usage.calls_text":
    "Metadata of the latest calls, for administrators. The prompt and answer texts are not shown here.",
  "scans.usage.calls_empty": "No call is recorded.",
  "scans.group.mapping": "Mapping",
  "scans.group.planner": "Planner",
  "scans.group.first_pass": "First pass",
  "scans.group.hunters": "Hunters",
  "scans.group.critic": "Critic",
  "scans.group.reporter": "Reporter",
  "scans.group.test_writer": "Test writer",
  "scans.group.decision": "Decision layer",
  "scans.call.ok": "OK",
  "scans.call.retryable_error": "Retried",
  "scans.call.error": "Error",
  "scans.call.schema_invalid": "Invalid output",
  "scans.call.refused": "Refused",
  "scans.call.context_overflow": "Too long",
  "scans.call.budget_denied": "Over budget",
  "scans.call.cancelled": "Cancelled",

  // configuration
  "scans.config.run_title": "Run",
  "scans.config.kind": "Kind",
  "scans.config.trigger": "Started by",
  "scans.config.branch": "Branch",
  "scans.config.commit": "Commit",
  "scans.config.threat_model": "Threat model version",
  "scans.config.created": "Created",
  "scans.config.duration": "Duration",
  "scans.config.snapshot_title": "Configuration used",
  "scans.config.snapshot_text":
    "Models, prompt versions, settings and image digests recorded when the scan started.",
  "scans.config.snapshot_empty": "No configuration was recorded.",

  // project overview (OverviewTab)
  "overview.open_title": "Open findings",
  "overview.open_text":
    "Open findings that count: verified ones, plus leaked secrets and vulnerable dependencies, by severity.",
  "overview.empty_title": "No open findings",
  "overview.empty_text":
    "Nothing exploitable is open in this project. Start a scan to check the current code.",
  "overview.never_scanned_text":
    "This project has not been scanned yet. Start the first scan to see findings here.",
  "overview.view_findings": "View findings",
  "overview.protected_count": "{n} protected, shown apart",
  "overview.trend": "Open findings after each of the last scans",
  "overview.trend_title": "Trend",
  "overview.last_scan_title": "Last scan",
  "overview.last_scan_none": "No scan yet.",
  "overview.last_scan_open": "Open scan",
  "overview.last_scan_start": "Start scan",
  "overview.approvals_title": "Waiting for approval",
  "overview.approvals_threat_model": "A proposed threat model is waiting for approval.",
  "overview.approvals_open": "Review",
  "overview.approvals_none": "Nothing is waiting for approval.",

  // tools-only scan, availability (ADR 0042, ADR 0043)
  "scans.kind.tools_only_text":
    "Stores what the static analysers report, without any model. Free and fast, but nothing is verified: expect noise, and no logic or access-control flaws are looked for.",
  "scans.kind.unavailable": "Not available now",
  "scans.kind.needs_model": "Needs a language model",
  "scans.kind.no_model_needed": "No model needed",
  "scans.kind.checking": "Checking what can be started…",
  "scans.kind.check_failed":
    "Could not check which scan types can be started. The server still checks every start.",
  "scans.unavail.not_allowed": "Only resolvers and administrators can start scans of this project.",
  "scans.unavail.repository_not_accessible_short":
    "The project's GitHub token cannot read the repository.",
  "scans.unavail.repository_not_accessible":
    "The project's GitHub token cannot read the repository. It may still be waiting for approval.",
  "scans.unavail.project_not_ready":
    "The repository is not verified as public and the project has no GitHub credential.",
  "scans.unavail.cap_reached":
    "The daily limit of this scan type is reached ({used} of {cap} today). It resets in {time}.",
  "scans.unavail.cap_reached_unknown":
    "The daily limit of this scan type is reached ({used} today).",
  "scans.unavail.no_connector": "No LLM provider is configured, so this scan type cannot run.",
  "scans.unavail.no_connector_member":
    "No LLM provider is configured, so this scan type cannot run. Ask an administrator to set one up.",
  "scans.unavail.no_usable_models":
    "No usable model is configured for the {group} agent group, so this scan type cannot run.",
  "scans.unavail.no_usable_models_member":
    "No usable model is configured for the {group} agent group, so this scan type cannot run. Ask an administrator to set the models up.",
  "scans.unavail.models_out_of_rotation":
    "Every model of the {group} agent group is out of rotation after provider errors, so this scan type cannot run now.",
  "scans.unavail.models_out_of_rotation_member":
    "Every model of the {group} agent group is temporarily unavailable, so this scan type cannot run now. Try again later or ask an administrator.",
  "scans.unavail.scan_active": "A scan of this project is already queued or running.",
  "scans.unavail.fix_connectors": "Set up LLM connectors",
  "scans.unavail.fix_groups": "Set up agent groups",
  "scans.unavail.fix_rotation": "Open the LLM settings and put a model back",
  "scans.unavail.fix_project": "Open project settings",
  "scans.tools_only_title": "Tools-only scan",
  "scans.err.no_connector":
    "No LLM provider is configured. An administrator must add a connector first.",
  "scans.start_cap_today": "{used} of {cap} today",
  "scans.start_cost": "Cost",
  "scans.start_cost_none": "None: no model is called",
  "scans.tools_only.title": "Tools-only scan: nothing was verified by a model",
  "scans.tools_only.text":
    "The findings of this scan are what the static analysers reported, stored as unverified with the tool's own severity estimate. They are noisy and kept out of the main counts, except leaked secrets and vulnerable dependencies. This scan did not look for logic or access-control flaws. Run a quick or full scan to verify them.",
  "scans.tools_only.show": "Show unverified findings",
  "scans.tools_only.no_cost": "No model was called, so this scan cost nothing.",
  "scans.tools_only.result_title": "What the analysers reported",
  "scans.tools_only.result_text":
    "How the hits of the classic analysers became unverified findings.",
  "scans.tools_only.hits": "Hits",
  "scans.tools_only.created": "New unverified",
  "scans.tools_only.counted": "New, counted anyway",
  "scans.tools_only.seen": "Existing, seen again",
  "scans.tools_only.fixed_kept": "Fixed, left closed",
  "scans.tools_only.reused": "Verdicts reused",
  "scans.tools_only.rejected": "Known as rejected",
  "scans.tools_only.no_class": "Without a class",
  "scans.tools_only.ns_intro":
    "A tools-only scan plans no files or units, so there is no coverage tree. This is what it did not look for.",
  "scans.tools_only.ns_title": "Not looked for, not verified",
  "scans.tools_only.ns_text": "Gaps of a tools-only scan, with the reason of each.",
  "scans.tools_only.class_not_looked": "not looked for in a tools-only scan",
  "scans.tools_only.no_verification": "Verification by a model",
  "scans.tools_only.no_verification_text": "none: every finding it created stays unverified",
  "scans.summary.unverified_title": "Not verified by a model",
  "scans.summary.unverified_new": "New unverified",
  "scans.summary.unverified_open": "Unverified, open",
  "scans.summary.unverified_dismissed": "Dismissed by the Critic",
  "scans.summary.unverified_text":
    "Findings reported by the analysers that no model has confirmed. A quick or full scan verifies them.",
  "overview.unverified_title": "Not verified",
  "overview.unverified_count": "{n} unverified, shown apart",
  "overview.unverified_text": "{n} reported by tools only, not verified by a model",
  "overview.not_model_verified":
    "{n} of the open findings above are leaked secrets or vulnerable dependencies that no model has verified.",
  // Continuing an unfinished scan (§ 32, ADR 0046)
  "scans.continue.action": "Continue scan",
  "scans.continue.title": "Continue this scan?",
  "scans.continue.text":
    "A new scan picks up where this one stopped. It scans only the part that is still missing, on the same commit.",
  "scans.continue.started": "The continuation was queued.",
  "scans.continue.what_full":
    "Runs on the same commit {sha}. Finished work is taken over (units done: {done} of {total}; candidates waiting for the Critic: {waiting}).",
  "scans.continue.what_full_plain":
    "Runs on the same commit {sha}. Finished work is taken over; only the remaining units and the candidates waiting for the Critic are processed.",
  "scans.continue.what_quick":
    "Runs on the same commit {sha}. The analysers run again; locations already judged are not paid for again.",
  "scans.continue.cap": "Counts as 1 of {cap} scans of this type allowed today ({used} used).",
  "scans.continue.cap_admin": "Counts as one scan today; administrators are not limited.",
  "scans.continue.ceiling": "It gets its own, fresh cost ceiling of {ceiling}.",
  "scans.continue.caveat":
    "If the approved threat model changed, earlier verdicts are judged again.",
  "scans.continue.until": "This scan can be continued until {date}.",
  "scans.continue.start_hint":
    "Your last scan ended unfinished. You can continue it instead of starting over.",
  "scans.continue.start_hint_link": "Open that scan",
  "scans.continue.marker_continues": "Continuation",
  "scans.continue.marker_continued": "Continued",
  "scans.continue.reason.kind_not_continuable":
    "Only full and quick scans can be continued. Run a tools-only scan again instead.",
  "scans.continue.reason.not_unfinished": "Only a partial or failed scan can be continued.",
  "scans.continue.reason.no_usable_work":
    "This scan failed before it made a plan; there is nothing to continue.",
  "scans.continue.reason.already_continued": "This scan was already continued.",
  "scans.continue.reason.superseded":
    "A newer scan finished since; continuing this older commit could undo its results.",
  "scans.continue.reason.too_old": "Scans can be continued for 14 days after they end.",
  "scans.continue.reason.data_pruned":
    "The stored work of this scan was removed by data retention.",
  "scans.continue.reason.unknown": "This scan cannot be continued now.",
  "scans.chain.title": "Continuation chain",
  "scans.chain.continues": "Continues the scan of {date}",
  "scans.chain.continues_plain": "Continues an earlier scan",
  "scans.chain.continued_by": "Continued by the scan of {date}",
  "scans.chain.continued_by_plain": "Continued by a later scan",
  "scans.chain.links": "Scans of the chain",
  "scans.chain.this": "This scan",
  "scans.chain.cost": "Cost",
  "scans.chain.incomplete": "(incomplete)",
  "scans.chain.tokens": "Tokens in / out",
  "scans.chain.tokens_value": "{in} / {out}",
  "scans.chain.calls": "Model calls",
  "scans.chain.duration": "Time",
  "scans.chain.findings": "New findings",
  "scans.chain.totals_note": "Totals over every scan of the chain; each finding is counted once.",
  "scans.ns.continued_title": "Continued by a later scan",
  "scans.ns.continued_text":
    "Continued by the scan of {date}: what was not done here was taken over there. See it for what remains.",
  "scans.ns.continued_text_plain":
    "What was not done here was taken over by the continuation. See it for what remains.",
  "scans.ns.continued_open": "Open the continuation",
  "scans.ns.continues_text":
    "This scan continues the scan of {date}. The list shows what the whole chain still lacks.",
  "scans.ns.continues_text_plain":
    "This scan continues an earlier one. The list shows what the whole chain still lacks.",
} as const;
