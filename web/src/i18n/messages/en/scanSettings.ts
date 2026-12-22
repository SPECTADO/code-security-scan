// English texts, namespace `scanSettings` (aggregated in `../../en.ts`). Owner: WP9. Covers the
// global scan settings, Project › Scanning (incl. registries and model overrides) and
// Project › Schedules.

export const scanSettings = {
  // Global scan settings
  "scan_settings.title": "Scan settings",
  "scan_settings.subtitle":
    "Defaults for every project: what a scan may spend, how long it may run and what it may reach. Projects can override most of them.",
  "scan_settings.load_error": "The settings could not be loaded.",
  "scan_settings.saved": "Settings saved.",
  "scan_settings.updated_by": "Last changed by {name}, {when}.",
  "scan_settings.sec_budget": "Budget",
  "scan_settings.sec_budget_hint": "What one scan may spend and how long it may take.",
  "scan_settings.cost_ceiling": "Cost ceiling per scan (USD)",
  "scan_settings.cost_ceiling_help":
    "A scan stops and keeps its partial result when this is reached.",
  "scan_settings.targeted_cost_ceiling": "Cost ceiling of a targeted scan (USD)",
  "scan_settings.targeted_cost_ceiling_help":
    "Leave empty for half of the ceiling above. A targeted scan stops and keeps its partial result when this is reached.",
  "scan_settings.targeted_cost_ceiling_project_help":
    "Empty uses the value from the global scan settings. A targeted scan stops and keeps its partial result when this is reached. Only an administrator can change it.",
  "scan_settings.token_ceiling": "Token ceiling per scan",
  "scan_settings.token_ceiling_help": "Optional. Input and output tokens together.",
  "scan_settings.wall_clock": "Time limit (minutes)",
  "scan_settings.wall_clock_help": "Wall-clock time of one scan.",
  "scan_settings.critic_reserve": "Critic reserve (%)",
  "scan_settings.critic_reserve_help": "Share of the budget kept for verification of candidates.",
  "scan_settings.reverify_ceiling": "Re-verification ceiling (USD)",
  "scan_settings.reverify_ceiling_help": "Ceiling of the scan that re-examines one finding.",
  "scan_settings.carry_over": "Start with what the last scan skipped",
  "scan_settings.carry_over_help":
    "A partial scan leaves work undone; the next scan does that first so coverage grows.",
  "scan_settings.sec_daily": "Daily limits",
  "scan_settings.sec_daily_hint": "Protects against runaway cost. Administrators are not limited.",
  "scan_settings.manual_per_day": "Manual scans per project and day",
  "scan_settings.manual_per_day_help": "0 turns manual scans off for non-administrators.",
  "scan_settings.tools_only_per_day": "Tools-only scans per project and day",
  "scan_settings.tools_only_per_day_help":
    "Counted apart from manual scans, because they call no model and cost nothing.",
  "scan_settings.reverify_per_day": "Re-verifications per project and day",
  "scan_settings.reverify_per_day_help": "Requests to re-examine a finding.",
  "scan_settings.sec_sandbox": "Sandbox",
  "scan_settings.sec_sandbox_hint": "Isolated tests and the network the install step may reach.",
  "scan_settings.isolated_tests": "Isolated tests",
  "scan_settings.isolated_tests_help":
    "Write and run a test that demonstrates a finding in a container without network.",
  "scan_settings.egress_hosts": "Allowed hosts for installing dependencies",
  "scan_settings.egress_hosts_help":
    "One host name per line, for example registry.npmjs.org. Nothing else is reachable from the install step.",
  "scan_settings.egress_hosts_odd": "These entries do not look like plain host names: {hosts}",
  "scan_settings.egress_note":
    "Only the install step uses these hosts. The build, the tests and the analysers have no network.",
  "scan_settings.sec_decision": "Decision layer",
  "scan_settings.sec_decision_hint":
    "An optional model that only reorders the first pass. Its mode can be set per project.",
  "scan_settings.decision_mode": "Default mode",
  "scan_settings.decision_off": "Off",
  "scan_settings.decision_shadow": "Shadow",
  "scan_settings.decision_active": "Active",
  "scan_settings.decision_off_help": "No decision questions are asked.",
  "scan_settings.decision_shadow_help":
    "Questions are asked and recorded, but they do not change the order. Use this to measure.",
  "scan_settings.decision_active_help":
    "Answers reorder the first pass. Allowed only when the benchmark gate passed for the model.",
  "scan_settings.sec_privacy": "Debug log",
  "scan_settings.sec_privacy_hint": "Optional storage of LLM requests and answers for debugging.",
  "scan_settings.debug_days": "Keep LLM payloads for (days)",
  "scan_settings.debug_days_help": "0 turns the debug log off. Maximum 90.",
  "scan_settings.debug_warning":
    "The debug log stores source code and model output in the database until it expires. Keep it off unless you are debugging.",

  // Reasons added by the stage-2 methods
  "reasons2.https_required": "Use an https address.",
  "reasons2.private_address": "This address is in a private network. Allow private networks first.",
  "reasons2.invalid_cron": "This is not a valid five-field cron expression.",
  "reasons2.too_frequent": "A schedule may run at most once every 15 minutes.",
  "reasons2.invalid_time_zone": "Unknown time zone. Use an IANA name such as Europe/Prague.",
  "reasons2.out_of_range": "The value is outside the allowed range.",
  "reasons2.conflict": "This conflicts with the current state.",
  "reasons2.too_many": "There are too many of these already.",
  "reasons2.not_supported": "This is not supported here.",
  "reasons2.gate_not_passed": "The benchmark gate has not passed for this model.",
  "reasons2.invalid_scope": "The scope is not valid for this kind of registry.",
  "reasons2.unusable_model": "A selected model is disabled or does not exist.",
  "reasons2.missing_capability": "A selected model lacks a capability this group needs.",
  "reasons2.benchmark_gate": "The benchmark gate has not passed for this model.",
  "reasons2.needs_tools": "A selected model does not support tool calls, which this group needs.",
  "reasons2.needs_json_schema":
    "A selected model does not support structured (JSON schema) output, which this group needs.",
  "reasons2.model_disabled": "A selected model is disabled.",
  "reasons2.unknown_model": "A selected model does not exist.",
  "reasons2.wrong_model_kind":
    "A selected model is a decision model, which serves only the decision model section, or a chat model where a decision model is needed.",
  "reasons2.no_decision_endpoint":
    "This provider has no decision endpoint, so its models cannot be decision models.",
  "reasons2.not_openrouter": "Prices can only be imported from an OpenRouter connector.",
  "reasons2.section_not_allowed": "Change requests may not touch this section.",
  "reasons2.duplicate_id": "Two items have the same id.",
  "reasons2.invalid_id": "An item id is not valid.",
  "reasons2.not_allowed_for_group": "This setting is not available for this agent group.",
  "reasons2.missing_model": "Choose at least one model.",
  "reasons2.no_usable_models": "No usable model is configured for the required groups.",
  "reasons2.connector_out":
    "The model is out because of its provider. Put the provider back into rotation instead.",
  "reasons2.in_use_as_decision_model":
    "This model is the decision model. Choose another decision model or clear it first.",
  "reasons2.no_decision_model":
    "No decision model is set or it is out of rotation, so it cannot act as referee.",
  "reasons2.not_a_decision_model": "Only a decision model can be chosen here.",
  "reasons2.decision_model_section": "The decision model is set in its own section.",
  "reasons2.unpriced": "The model has no price yet. Enter one first.",

  // Project settings navigation
  "scan_settings.nav_label": "Project settings",
  "scan_settings.nav_general": "General",
  "scan_settings.project_scanning_title": "Scanning",
  "scan_settings.project_schedules_title": "Schedules",
  "scan_settings.discard": "Discard changes",
  "scan_settings.edit": "Edit",
  "scan_settings.reauth_note": "Saving asks you to confirm your identity again.",

  // Project › Scanning
  "scan_settings.summary_title": "Scan configuration",
  "scan_settings.summary_text":
    "What the next scan of this project will use. Only administrators can change it.",
  "scan_settings.sec_source": "Source",
  "scan_settings.sec_source_text": "Which branch is scanned and how git submodules are handled.",
  "scan_settings.branch": "Branch",
  "scan_settings.branch_help": "Empty scans the project's default branch ({branch}).",
  "scan_settings.submodules": "Submodules",
  "scan_settings.submodules_list": "Do not fetch, list as not scanned",
  "scan_settings.submodules_fetch": "Fetch submodules hosted on GitHub",
  "scan_settings.submodules_list_help":
    "Submodules are listed in the scan as not scanned. Nothing is fetched from them.",
  "scan_settings.submodules_fetch_help":
    "Submodules on github.com are fetched and scanned, using the project's GitHub access. Other hosts are never contacted.",
  "scan_settings.sec_limits": "Limits",
  "scan_settings.sec_limits_text": "Empty fields use the global settings, shown below each field.",
  "scan_settings.inherited": "Inherited: {value}",
  "scan_settings.inherit": "Inherit",
  "scan_settings.on": "On",
  "scan_settings.off": "Off",
  "scan_settings.no_limit": "no limit",
  "scan_settings.minutes": "{count} min",
  "scan_settings.sec_verification": "Verification",
  "scan_settings.sec_verification_text": "How findings are verified.",
  "scan_settings.gate_passed": "Benchmark gate passed",
  "scan_settings.gate_not_passed": "Benchmark gate not passed",
  "scan_settings.decision_gate_help":
    "Active mode needs a benchmark run that shows the decision model does not demote real flaws.",
  "scan_settings.decision_gate_warning":
    "Active mode is refused until the benchmark gate has passed. Use Shadow to measure.",
  "scan_settings.sec_install": "Install and build",
  "scan_settings.sec_install_text":
    "How dependencies are installed and the project is built inside the sandbox.",
  "scan_settings.install_mode": "Install step",
  "scan_settings.build_mode": "Build step",
  "scan_settings.mode_auto": "Automatic",
  "scan_settings.mode_skip": "Skip",
  "scan_settings.mode_custom": "Custom command",
  "scan_settings.install_mode_auto_help":
    "The scanner detects the package manager and installs the dependencies.",
  "scan_settings.install_mode_skip_help":
    "No install step. Dependencies are not available to the scan.",
  "scan_settings.install_mode_custom_help": "Runs your command in the sandbox. It executes code.",
  "scan_settings.build_mode_auto_help": "The scanner detects the build command, if there is one.",
  "scan_settings.build_mode_skip_help": "No build step.",
  "scan_settings.build_mode_custom_help": "Runs your command in the sandbox. It executes code.",
  "scan_settings.install_command": "Install command",
  "scan_settings.build_command": "Build command",
  "scan_settings.command_credential_warning":
    "This looks like it contains a credential. Commands are stored in clear text and visible to project administrators: never paste a token or password here. Use a private registry token below instead.",
  "scan_settings.no_credentials_in_commands":
    "Do not put credentials in commands. Use the private registries below for authenticated package sources.",
  "scan_settings.ignore_scripts": "Ignore install scripts",
  "scan_settings.ignore_scripts_help":
    "Install with scripts disabled (for example npm --ignore-scripts). Safer, but some packages need their scripts.",
  "scan_settings.extra_egress": "Extra allowed hosts",
  "scan_settings.extra_egress_help":
    "One host name per line, added to the global list for this project's install step.",
  "scan_settings.custom_confirm_title": "Save a custom command?",
  "scan_settings.custom_confirm_text":
    "Custom install and build commands run code from this project's configuration in the sandbox. Saving asks you to confirm your identity.",
  "scan_settings.custom_confirm_action": "Save and confirm",
  "scan_settings.sec_priority": "Priorities",
  "scan_settings.sec_priority_text": "Where the scan looks last when its budget is limited.",
  "scan_settings.deprioritised": "Deprioritised paths",
  "scan_settings.deprioritised_help":
    "One glob per line, for example docs/** or examples/**. These paths are examined last and are not skipped.",

  // Model overrides
  "scan_settings.models_title": "Models",
  "scan_settings.models_text":
    "Each group uses the global models unless this project overrides it. Overrides apply to every scan of this project.",
  "scan_settings.models_load_error": "The model configuration could not be loaded.",
  "scan_settings.source_project": "Project override",
  "scan_settings.source_global": "Global",
  "scan_settings.source_none": "Not configured",
  "scan_settings.no_models_configured": "No model configured.",
  "scan_settings.override_create": "Override",
  "scan_settings.override_edit": "Edit override",
  "scan_settings.override_reset": "Back to global",
  "scan_settings.override_reset_title": "Use the global models for {group}?",
  "scan_settings.override_reset_text": "The project's own list for this group is removed.",
  "scan_settings.override_removed": "The override was removed.",
  "scan_settings.override_title": "Override {group} for this project",
  "scan_settings.override_text": "The list starts from the global configuration.",
  "scan_settings.group_problem": "Problem: {problem}",
  "scan_settings.problem_not_configured":
    "This group has no configuration, so scans cannot use it.",
  "scan_settings.problem_no_usable_model":
    "None of its models is usable (disabled or on a disabled connector).",
  "scan_settings.problem_missing_model": "A configured model no longer exists.",

  // Registries
  "scan_settings.registries_title": "Private registries",
  "scan_settings.registries_text":
    "Package sources that need a token. The token reaches only the install step of a scan.",
  "scan_settings.registries_empty": "No private registry. Public packages need none.",
  "scan_settings.registries_load_error": "The registries could not be loaded.",
  "scan_settings.registries_full": "At most {max} registries per project.",
  "scan_settings.registry_add": "Add registry",
  "scan_settings.registry_new_title": "Add a private registry",
  "scan_settings.registry_edit_title": "Edit private registry",
  "scan_settings.registry_form_text":
    "The address joins the allowed hosts of the install step; the token is sent only there.",
  "scan_settings.registry_kind": "Kind",
  "scan_settings.registry_npm": "npm registry",
  "scan_settings.registry_go_proxy": "Go module proxy",
  "scan_settings.registry_url": "Address",
  "scan_settings.registry_url_help": "https only, without credentials, query or fragment.",
  "scan_settings.registry_scope_npm": "Scope",
  "scan_settings.registry_scope_go": "Module path pattern",
  "scan_settings.registry_scope_npm_help":
    "For example @acme. Empty uses this registry for every package.",
  "scan_settings.registry_scope_go_help": "Required, for example git.acme.example/*.",
  "scan_settings.registry_all_packages": "All packages",
  "scan_settings.registry_token": "Token",
  "scan_settings.registry_token_help": "Stored encrypted and never shown again.",
  "scan_settings.registry_token_stored":
    "A token ending in {hint} is stored. Leave empty to keep it.",
  "scan_settings.registry_token_hint": "Token ending in {hint}",
  "scan_settings.registry_no_token": "No token (public source)",
  "scan_settings.registry_remove_token": "Remove the stored token",
  "scan_settings.registry_token_cleared":
    "You changed the address, kind or scope without entering a new token: the stored token will be removed so it never follows a changed address.",
  "scan_settings.registry_token_warning":
    "Use a read-only token dedicated to the scanner. Install scripts of dependencies can read it while the install step runs.",
  "scan_settings.show_token": "Show token",
  "scan_settings.hide_token": "Hide token",
  "scan_settings.registry_saved": "Registry saved.",
  "scan_settings.registry_deleted": "Registry deleted.",
  "scan_settings.registry_actions": "Actions for registry {url}",
  "scan_settings.registry_delete_title": "Delete this registry?",
  "scan_settings.registry_delete_text": "{url} and its stored token are removed.",

  // Verdict cache
  "scan_settings.cache_title": "Verdict cache",
  "scan_settings.cache_text":
    "Verdicts of earlier scans are reused when the code and the threat model are unchanged. Clear them to force a fresh judgement.",
  "scan_settings.cache_action": "Clear verdict cache",
  "scan_settings.cache_confirm_title": "Clear the verdict cache?",
  "scan_settings.cache_confirm_text":
    "The next scan re-examines every candidate, which costs more. Saving asks you to confirm your identity.",
  "scan_settings.cache_cleared": "Cache cleared. Entries removed: {count}.",

  // Schedules
  "scan_settings.schedules_text":
    "Scheduled scans use the project's scan configuration. A schedule never runs while another scan of the same branch is active.",
  "scan_settings.schedules_load_error": "The schedules could not be loaded.",
  "scan_settings.schedules_empty_title": "No schedule",
  "scan_settings.schedules_empty_text": "Add a schedule to scan this project regularly.",
  "scan_settings.schedule_add": "Add schedule",
  "scan_settings.schedule_new_title": "New schedule",
  "scan_settings.schedule_edit_title": "Edit schedule",
  "scan_settings.schedule_form_text":
    "A standard cron expression with five fields and a time zone.",
  "scan_settings.schedule_saved": "Schedule saved.",
  "scan_settings.schedule_deleted": "Schedule deleted.",
  "scan_settings.schedule_actions": "Actions for schedule {cron}",
  "scan_settings.schedule_delete_title": "Delete this schedule?",
  "scan_settings.schedule_delete_text": "No further scans start from it. Past scans stay.",
  "scan_settings.schedule_paused": "Paused",
  "scan_settings.schedule_enabled": "Enabled",
  "scan_settings.schedule_enabled_help": "A paused schedule keeps its settings but does not run.",
  "scan_settings.schedule_branch": "Branch",
  "scan_settings.schedule_branch_help": "Empty uses the project's scan branch ({branch}).",
  "scan_settings.cron": "Cron expression",
  "scan_settings.cron_help": "minute hour day-of-month month day-of-week, for example 0 2 * * *.",
  "scan_settings.cron_presets": "Examples",
  "scan_settings.preset_daily": "Daily 02:00",
  "scan_settings.preset_weekdays": "Weekdays 06:00",
  "scan_settings.preset_weekly": "Mondays 03:00",
  "scan_settings.preset_monthly": "1st of the month 04:00",
  "scan_settings.cron_invalid": "Not a valid cron expression.",
  "scan_settings.cron_every_minute": "Every minute",
  "scan_settings.cron_every_n_minutes": "Every {n} minutes",
  "scan_settings.cron_hourly": "Every hour at minute {minute}",
  "scan_settings.cron_every_n_hours": "Every {n} hours at minute {minute}",
  "scan_settings.cron_daily": "Every day at {time}",
  "scan_settings.cron_weekdays": "Monday to Friday at {time}",
  "scan_settings.cron_weekly": "Every {weekday} at {time}",
  "scan_settings.cron_monthly": "On day {day} of every month at {time}",
  "scan_settings.cron_custom": "Custom schedule ({fields})",
  "scan_settings.next_runs": "Next runs",
  "scan_settings.next_runs_preview":
    "Next runs (time zone {tz}). The server decides the exact times.",
  "scan_settings.no_next_runs": "None while paused",
  "scan_settings.last_run": "Last run",
  "scan_settings.never_run": "Never",
  "scan_settings.time_zone": "Time zone",
  "scan_settings.time_zone_help": "An IANA name such as Europe/Prague or UTC.",
  "scan_settings.use_browser_tz": "Use {tz}",
  "reasons2.out_of_rotation":
    "This model is out of rotation for good (the provider refuses it). Put it back first or choose another model.",
  "reasons2.used_by_project_override": "A project's own model configuration still uses it.",
} as const;
