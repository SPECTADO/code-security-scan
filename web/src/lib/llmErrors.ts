// Failed model calls as the UI words them (docs/design/stage2.md § 33.2, ADR 0047): the class the
// server decided, never the provider's own text (that is shown to administrators only, as plain
// text, by the screens that have it).

import type { LlmErrorClass } from "@/api/types";
import type { MessageKey } from "@/i18n";

/** Hard refusals: retrying does not heal them (credit and key per connector, model per model). */
const HARD: readonly LlmErrorClass[] = ["insufficient_credit", "auth", "model_not_found"];

export function isHardRefusal(c: LlmErrorClass): boolean {
  return HARD.includes(c);
}

/** The short phrase of a class ("no credit left"), which reads after a colon. */
export function errorClassKey(c: LlmErrorClass): MessageKey {
  return `llm.err_class.${c}` as MessageKey;
}
