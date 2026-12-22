// Calls of the targeted scan (docs/design/stage2.md section 36). All go through the typed method
// table over the WebSocket; there is no REST path.

import { useRpc, useRpcMutation } from "@/api/queries";
import type { Scan } from "@/api/types";

/**
 * `scans.targeted_preview` (resolvers). One try only: a reader is refused and then simply gets
 * the three plain scan types.
 */
export function useTargetedPreview(projectId: string, enabled: boolean) {
  return useRpc("scans.targeted_preview", { project_id: projectId }, { enabled, retry: false });
}

/** `scans.checks` of one scan. */
export function useScanChecks(scanId: string, enabled: boolean) {
  return useRpc("scans.checks", { scan_id: scanId }, { enabled, retry: false });
}

/** `scans.start` with `kind: "targeted"`. */
export function useStartTargeted(onSuccess: (scan: Scan) => void) {
  const m = useRpcMutation("scans.start", { onSuccess });
  return {
    ...m,
    mutate: (p: { project_id: string }) => m.mutate({ ...p, kind: "targeted" }),
  };
}
