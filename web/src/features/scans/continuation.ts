// Continuing an unfinished scan (docs/design/stage2.md § 32, ADR 0046): what the screens show of
// the server's `continuation` answer. The server decides eligibility (`scans.get`, `scans.list`,
// `scans.availability`) and refuses `scans.continue` again; nothing here decides it. This only maps
// the answer to what is displayed: a button that works, a disabled button with the reason in words,
// or nothing where the action does not apply to the scan at all.

import type {
  Project,
  ScanChain,
  ScanChainLink,
  ScanContinuation,
  ScanContinueReason,
  ScanKindAvailability,
  ScanStatus,
} from "@/api/types";
import type { MessageKey, Vars } from "@/i18n";
import { reasonView } from "./availability";

type T = (k: MessageKey, v?: Vars) => string;

/** Only these scans can ever be continued, so only they get an action (§ 32.4 rows 2 and 3). */
export function isUnfinished(status: ScanStatus): boolean {
  return status === "partial" || status === "failed";
}

/**
 * Reasons that mean the action does not apply to this scan: a reader sees no button (like Start),
 * and a finished, tools-only or already continued scan is not offered a Continue it cannot use
 * (an already continued scan links to its continuation instead).
 */
const NOT_OFFERED: readonly ScanContinueReason[] = [
  "not_allowed",
  "kind_not_continuable",
  "not_unfinished",
  "already_continued",
];

/** The reasons that are specific to continuing; the others are the reasons for starting a scan. */
const OWN_REASONS: readonly ScanContinueReason[] = [
  "no_usable_work",
  "superseded",
  "too_old",
  "data_pruned",
];

export type ContinueAction =
  | { mode: "none" }
  | { mode: "enabled" }
  | { mode: "disabled"; text: string; fix: { to: string; label: string } | null };

export function continueAction(
  scan: { status: ScanStatus; continuation: ScanContinuation | null },
  project: Pick<Project, "id">,
  isAdmin: boolean,
  t: T,
): ContinueAction {
  const c = scan.continuation;
  if (!c || !isUnfinished(scan.status)) return { mode: "none" };
  if (c.available) return { mode: "enabled" };
  if (c.reason === null || NOT_OFFERED.includes(c.reason)) return { mode: "none" };
  if (OWN_REASONS.includes(c.reason)) {
    return {
      mode: "disabled",
      text: t(`scans.continue.reason.${c.reason}` as MessageKey),
      fix: null,
    };
  }
  // project_not_ready, cap_reached, no_connector, no_usable_models, scan_active: as for starting.
  const as: ScanKindAvailability = {
    kind: c.kind,
    available: false,
    reason: c.reason as ScanKindAvailability["reason"],
    group: c.group,
    retry_after_seconds: c.retry_after_seconds,
    used_today: c.used_today,
    daily_cap: c.daily_cap,
    needs_model: true,
  };
  const view = reasonView(as, project, isAdmin, t);
  return view
    ? { mode: "disabled", text: view.text, fix: view.fix }
    : { mode: "disabled", text: t("scans.continue.reason.unknown"), fix: null };
}

/** The earlier or later link of a chain, if the chain lists it. */
export function chainLink(chain: ScanChain | null, id: string | null): ScanChainLink | null {
  if (!chain || !id) return null;
  return chain.links.find((l) => l.id === id) ?? null;
}

/** Whether a scan is part of a chain at all (continues or was continued). */
export function inChain(s: {
  continues_scan_id: string | null;
  continued_by_scan_id: string | null;
}): boolean {
  return s.continues_scan_id !== null || s.continued_by_scan_id !== null;
}

/** Units done and total, summed over the top-level coverage rows; `null` if not all were read. */
export function unitTotals(
  items: readonly { units: number; units_complete: number }[],
  total: number,
): { done: number; total: number } | null {
  if (items.length === 0 || items.length < total) return null;
  return {
    done: items.reduce((n, i) => n + i.units_complete, 0),
    total: items.reduce((n, i) => n + i.units, 0),
  };
}
