// Pure helpers of the repository access state (ADR 0052, docs/design/stage2.md § 35.1). The server
// decides the state; these only turn it into plain words and a countdown.

import type { RepoAccess, RepoAccessState } from "@/api/types";
import type { MessageKey } from "@/i18n";

/** States that block a scan (the same two the backend treats as not ready). */
export function accessFails(a: Pick<RepoAccess, "state"> | null | undefined): boolean {
  return a?.state === "token_invalid" || a?.state === "repo_not_visible";
}

export type AccessTone = "ok" | "warn" | "error" | "neutral";

export function accessTone(state: RepoAccessState): AccessTone {
  switch (state) {
    case "ok":
      return "ok";
    case "token_invalid":
    case "repo_not_visible":
      return "error";
    case "rate_limited":
    case "unreachable":
      return "warn";
    default:
      return "neutral";
  }
}

export function stateLabelKey(state: RepoAccessState): MessageKey {
  return `access.state_${state}` as MessageKey;
}

/** The plain explanation: the reason when the server gave one, else the state's own sentence. */
export function accessTextKey(a: Pick<RepoAccess, "state" | "reason">): MessageKey {
  if (a.reason === "token_expired") return "access.text_token_expired";
  if (a.reason === "sso_required") return "access.text_sso_required";
  if (a.reason === "missing_permission_or_approval") {
    return "access.text_missing_permission_or_approval";
  }
  return `access.text_${a.state}` as MessageKey;
}

/** Whole seconds until `iso` (0 when passed or absent). */
export function secondsUntil(iso: string | number | null | undefined, now: number): number {
  if (iso === null || iso === undefined) return 0;
  const at = typeof iso === "number" ? iso : Date.parse(iso);
  if (Number.isNaN(at)) return 0;
  return Math.max(0, Math.ceil((at - now) / 1000));
}

/** The later of the server's next allowed time and a limit learnt from a refusal. */
export function lockedUntil(
  serverNext: string | null | undefined,
  localUntil: number | null,
): number | null {
  const s = serverNext ? Date.parse(serverNext) : Number.NaN;
  const list = [Number.isNaN(s) ? null : s, localUntil].filter((x): x is number => x !== null);
  return list.length ? Math.max(...list) : null;
}
