import type { LlmConnector } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { useI18n } from "@/i18n";
import { errorClassKey } from "@/lib/llmErrors";
import { parseTestDetails } from "../logic";

/** A test is "running" from the click until `last_tested_at` changes (event or refetch). */
export function TestResult({ c, testing }: { c: LlmConnector; testing: boolean }) {
  const { t, formatRelative, formatDateTime, formatNumber } = useI18n();
  const d = parseTestDetails(c.last_test_details);
  if (testing)
    return (
      <p className="flex items-center gap-2 text-[0.8125rem] text-muted-foreground" role="status">
        <Spinner /> {t("llm.testing")}
      </p>
    );
  if (c.last_test_status === "untested" || !c.last_tested_at)
    return <p className="text-[0.8125rem] text-subtle-foreground">{t("llm.never_tested")}</p>;
  return (
    <div className="text-[0.8125rem] text-muted-foreground" role="status">
      <p>
        <time dateTime={c.last_tested_at} title={formatDateTime(c.last_tested_at)}>
          {t("llm.tested_ago", { when: formatRelative(c.last_tested_at) })}
        </time>
        {d.latency_ms !== undefined
          ? ` · ${t("llm.latency", { ms: formatNumber(d.latency_ms) })}`
          : ""}
        {d.http_status !== undefined ? ` · HTTP ${d.http_status}` : ""}
        {d.error_class ? ` · ${t("llm.error_class", { name: d.error_class })}` : ""}
      </p>
      {c.last_test_status === "ok" && d.models.length > 0 ? (
        <details className="mt-1">
          <summary className="cursor-pointer text-link">
            {t("llm.test_models", { count: d.models.length })}
          </summary>
          <ul className="mt-1 flex flex-wrap gap-1">
            {d.models.map((m) => (
              <li key={m} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                {m}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

/** The connector's most recent classified failed call (§ 33.8): class in words, the provider's text
 * as plain text (the server sends it to administrators only, sanitised). */
export function LastFailure({ c }: { c: Pick<LlmConnector, "last_failure"> }) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const f = c.last_failure;
  if (!f) return null;
  return (
    <div
      className="rounded-md border border-state-warn/25 bg-state-warn/8 px-3 py-2 text-[0.8125rem]"
      data-testid="last-failure"
    >
      <p className="font-medium text-state-warn">
        {t("llm.last_failure", { reason: t(errorClassKey(f.error_class)) })}
        {f.http_status !== null ? (
          <span className="ml-2 font-normal text-muted-foreground">
            {t("llm.http_status", { status: f.http_status })}
          </span>
        ) : null}
      </p>
      <p className="mt-0.5 text-xs text-muted-foreground">
        <span className="font-mono">{f.model_name}</span>
        {" · "}
        <time dateTime={f.at} title={formatDateTime(f.at)}>
          {formatRelative(f.at)}
        </time>
      </p>
      {f.message ? (
        <p className="mt-1 font-mono text-xs break-words whitespace-pre-wrap text-muted-foreground">
          {f.message}
        </p>
      ) : null}
      <p className="mt-1 text-xs text-subtle-foreground">{t("llm.last_failure_help")}</p>
    </div>
  );
}
