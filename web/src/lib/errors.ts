import { type AnyErrorCode, isApiError } from "@/api/errors";
import type { MessageKey, Vars } from "@/i18n";

type T = (key: MessageKey, vars?: Vars) => string;

/** Translated, user-facing text for any error (never the server's English `message`). */
export function errorText(t: T, e: unknown): string {
  const code: AnyErrorCode = isApiError(e) ? e.code : "unexpected_response";
  let text = t(`errors.${code}` as MessageKey);
  if (isApiError(e) && e.retryAfterSeconds)
    text += ` ${t("common.retry_after", { seconds: e.retryAfterSeconds })}`;
  return text;
}

/** Translated text for a `fields[].reason`. */
export function reasonText(t: T, reason: string): string {
  const key = `reasons.${reason}` as MessageKey;
  const text = t(key);
  return text === key ? t("reasons.unknown", { reason }) : text;
}

/** Map of field name -> translated reason, from a `validation_failed` / `password_policy` error. */
export function fieldErrors(t: T, e: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!isApiError(e)) return out;
  for (const f of e.fields) out[f.field] = reasonText(t, f.reason);
  return out;
}
