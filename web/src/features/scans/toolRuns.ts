// Labels and tones of the analyser runs shown by the quick and tools-only scan cards.

import type { MessageKey } from "@/i18n";
import type { Tone } from "./logic";

export const RUN_TONE: Record<string, Tone> = {
  done: "ok",
  running: "info",
  failed: "error",
  timeout: "warn",
  skipped: "neutral",
};

export function runStatusKey(status: string): MessageKey {
  return (
    status in RUN_TONE ? `scans.run_status.${status}` : "scans.run_status.unknown"
  ) as MessageKey;
}

export function toolKey(tool: string): MessageKey {
  return `scans.tool.${tool}` as MessageKey;
}
