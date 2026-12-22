// English texts, namespace `access`: repository access check (ADR 0052) and archived projects
// (ADR 0051). Aggregated in `../../en.ts`.

export const access = {
  "access.title": "Repository access",
  "access.hint": "Whether the project's GitHub token can read the repository.",
  "access.state_unchecked": "Not checked yet",
  "access.state_ok": "Repository readable",
  "access.state_token_invalid": "Token rejected",
  "access.state_repo_not_visible": "Repository not visible",
  "access.state_rate_limited": "GitHub is limiting requests",
  "access.state_unreachable": "GitHub not reachable",
  "access.text_unchecked": "The access has not been checked yet. The check runs in the background.",
  "access.text_ok": "The token can see the repository.",
  "access.text_token_invalid": "GitHub rejected the token. Ask an administrator to replace it.",
  "access.text_token_expired": "The token has expired. Ask an administrator to replace it.",
  "access.text_missing_permission_or_approval":
    "The token has no permission for this repository, or it is still waiting for approval by the organisation.",
  "access.text_sso_required":
    "The organisation requires single sign-on, and the token has not been authorised for it.",
  "access.text_repo_not_visible":
    "The token cannot see the repository. The permission is missing or still waiting for approval.",
  "access.text_rate_limited":
    "GitHub limits the requests for now. The check is repeated automatically and scans are not blocked.",
  "access.text_unreachable":
    "GitHub could not be reached. The check is repeated automatically and scans are not blocked.",
  "access.checked": "Checked {when}",
  "access.never_checked": "Never checked",
  "access.check": "Check again",
  "access.check_busy": "Checking",
  "access.check_wait": "Check again in {seconds} s",
  "access.check_queued": "The check was queued. The result appears here shortly.",
  "access.check_already": "A check of this project is already queued.",
  "access.check_limit": "Too many checks. You can check again in {seconds} s.",
  "access.check_no_credential": "The project has no GitHub token to check.",
  "access.check_reader_note": "Only resolvers and administrators can check again.",
  "access.admin_token": "Token: {name}",
  "access.admin_http": "GitHub answered {status}",
  "access.expiry_warning": "The token expires {when}. Replace it before then.",
  "access.badge_failing": "Repository not accessible",
  "access.badge_expiring": "Token expires soon",
  "access.start_blocked": "A scan cannot start until the token can read the repository.",

  "access.cred_failing": "{count} projects cannot read their repository",
  "access.cred_failing_one": "1 project cannot read its repository",
  "access.cred_failing_title": "Projects where the token fails",
  "access.cred_reported_expiry": "GitHub reports expiry {date}",
  "access.cred_ok": "No project fails with this token",

  "archived.tab_active": "Active",
  "archived.tab_archived": "Archived",
  "archived.title": "Archived projects",
  "archived.hint": "Hidden from everyone. Restore a project, or delete it for good.",
  "archived.search": "Search by name, slug or repository",
  "archived.empty_title": "No archived projects",
  "archived.empty_text": "Projects you archive appear here.",
  "archived.no_results": "Nothing matches “{q}”.",
  "archived.load_error": "Archived projects could not be loaded.",
  "archived.archived_at": "Archived {when}",
  "archived.counts": "{scans} scans · {findings} findings",
  "archived.active_work": "A scan or profile run is still active",
  "archived.restore": "Restore",
  "archived.delete": "Delete for good",
  "archived.restore_title": "Restore “{name}”?",
  "archived.restore_text":
    "The project returns to the list. Its schedules stay off until you turn them on, and the repository access is checked again. No scan starts by itself.",
  "archived.restored": "“{name}” was restored. Its schedules are off.",
  "archived.delete_title": "Delete “{name}” for good?",
  "archived.delete_text": "This cannot be undone.",
  "archived.delete_removed_title": "What will be removed",
  "archived.delete_removed":
    "The project with its {scans} scans and {findings} findings, profile versions, threat models, members, schedules and scan settings.",
  "archived.delete_kept_title": "What stays",
  "archived.delete_kept":
    "The entries of the audit log, and the totals of LLM spend (without a link to the project).",
  "archived.delete_active":
    "A scan or profile run of this project is still active. Stop it or wait until it ends, then try again.",
  "archived.delete_confirm_label": "Type the project name to confirm",
  "archived.delete_confirm_hint": "Type “{name}” exactly.",
  "archived.delete_reauth": "You will be asked to confirm it is you.",
  "archived.delete_mismatch": "The name does not match.",
  "archived.deleted": "“{name}” was deleted.",
  "archived.page_of": "Page {page} of {pages}",
} as const;
