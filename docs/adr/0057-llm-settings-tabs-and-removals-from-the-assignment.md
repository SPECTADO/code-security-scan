# 0057 — LLM settings in three tabs; models out for good leave the assignment

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** Ladislav Soukup with Claude (decision D33)
- **Amends:** ADR 0049 (model failover and reworked LLM settings)

## Context
ADR 0049 made one LLM settings page with four sections and kept every model in its place in the
assignment to agent groups until a person changed it. Running it on a real instance showed three
problems. The page was long and the provider errors took a lot of room. A disabled provider, a
used-up credit or a refused key left its models in the assignment, so every scan started with a
chain whose first places could not work, and nothing told the admin that a new proposal was
needed. And deleting a provider or a model was refused while the global assignment used it, so the
admin had to edit every group first.

## Decision
- **Three tabs**: "Providers and decision model" (the decision model block under the providers),
  "Models", "Assignment to agent groups". Providers are small boxes; an error is a label with a
  Details view. "Reset error" clears the label once the admin has dealt with it
  (`llm_connectors.clear_failure` for a provider back in rotation; `llm_connectors.put_back`, which
  now also clears the label, for a provider that is out). The tab badge counts only providers out
  right now.
- **Models list**: filters with counts (All, Working and ready, Out of rotation, Not evaluated).
  The server no longer lists the models of a disabled provider.
- **Out for good leaves the assignment.** These triggers remove a model from every place of the
  **global** assignment (primary, backups, ensemble) and from the global decision model setting:
  provider disabled, provider deleted, model deleted, and a hard refusal that takes a model or
  provider out (`insufficient_credit`, `auth`, `model_not_found`). The remaining models of a group
  move up in order; a group with no model left has no global row. Each removed place is recorded
  (`llm_assignment_removals`: group, place, model and provider names, reason, time, who) and shown
  in the emptied place until a person writes that group again (a hand edit, an applied proposal or
  a new decision model). A `ready` proposal that names a removed model is superseded, so the
  banner asks for a new proposal. Disabling and deleting warn first and then go ahead.
- **Out for a time stays.** Soft failures and rate limits (`out_soft`, and a trial after them) leave
  the model in its place, greyed, with "Out of rotation until HH:MM"; failover skips it meanwhile
  (ADR 0049, unchanged).
- **Enabling a provider again** returns its models to the list, never to their old places.
- **Project-level overrides** are not changed by a removal. Deleting a provider or a model that a
  project override still uses stays refused (`conflict`), as before.
- **Running scans** keep the model configuration they started with (§ 4.9). A model taken out by a
  hard refusal is skipped by the failover rules as before; the removal only changes what the next
  scan or continuation reads.
- **Security**: everything is admin-only on the backend; disabling a provider now needs a recent
  re-authentication like deleting it; audit entries for disable, delete, reset error and every
  automatic removal; no new REST endpoint.

## Consequences
- New table `llm_assignment_removals` and a column pair on `llm_connectors`
  (`failure_cleared_at`, `failure_cleared_by`); the worker may now take models out of global
  `agent_group_configs` rows (column grant and a guard trigger: global rows only, never a new
  model).
- New methods `llm_assignment.removals` and `llm_connectors.clear_failure`; changed behaviour of
  `llm_connectors.update` (disable), `llm_connectors.delete`, `llm_models.delete`,
  `llm_models.list`, `llm_connectors.put_back`, `agent_configs.put` (global rows) and
  `llm_assignment.apply` (they refuse a model that is out for good).
- After a hard refusal the admin sees the emptied place at once instead of a chain that silently
  skips it. The price: after topping up the credit, the places must be filled again by a proposal
  or by hand; a successful trial or put back does not restore them.
- Details: `docs/design/stage2.md` § 34.29.

## Alternatives considered
- **Keep the models in place and only grey them** (ADR 0049 as it was): the owner rejected it for
  models out for good; it stays for models out for a time.
- **Restore the places when a provider comes back**: rejected by the owner; a person confirms a
  proposal, because the instance may have changed meanwhile.
- **Remove from project overrides too**: rejected; overrides belong to project admins, and a
  silent change of a project's configuration is worse than the existing refusal.
