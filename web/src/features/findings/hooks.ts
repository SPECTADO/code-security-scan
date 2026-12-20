import { useQueryClient } from "@tanstack/react-query";

/** Refreshes everything a finding action can change; events do the same for other viewers. */
export function useRefreshFindings() {
  const qc = useQueryClient();
  return () =>
    void qc.invalidateQueries({
      predicate: (q) => String(q.queryKey[0]).startsWith("findings."),
    });
}
