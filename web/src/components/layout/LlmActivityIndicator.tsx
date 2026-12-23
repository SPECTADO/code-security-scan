import { Popover } from "radix-ui";
import { Link } from "react-router";
import { useRpc } from "@/api/queries";
import type { LlmActivityModel, LlmActivityQueued } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

const POLL_MS = 5000;

/** The message key part of what a model does: a scan's agent group, else the kind of work. */
const workOf = (m: LlmActivityModel): string => (m.work === "scan" ? m.agent_group : m.work);

/** One entry per model, its kinds of work together; the busiest comes first (server order). */
function byModel(models: LlmActivityModel[]): LlmActivityModel[][] {
  const groups = new Map<string, LlmActivityModel[]>();
  for (const m of models) groups.set(m.model_id, [...(groups.get(m.model_id) ?? []), m]);
  return [...groups.values()];
}

function Work({ m }: { m: LlmActivityModel }) {
  const { t } = useI18n();
  const pct =
    m.done !== null && m.total ? Math.min(100, Math.round((m.done / m.total) * 100)) : null;
  const progress =
    m.done !== null && m.total !== null
      ? t("llma.progress", { done: m.done, total: m.total })
      : null;
  const label = t(`llma.work.${workOf(m)}` as MessageKey);
  return (
    <div className="mt-1">
      <p>{label}</p>
      {m.work === "scan" ? (
        <p className="truncate text-xs text-muted-foreground">
          {m.scan_id && m.project_id && m.scan_kind ? (
            <Link
              to={`/projects/${m.project_id}/scans/${m.scan_id}`}
              className="text-link hover:underline"
            >
              {t(`scans.kind.${m.scan_kind}` as MessageKey)}, {m.project_name}
            </Link>
          ) : (
            t("llma.other_project")
          )}
        </p>
      ) : null}
      {pct !== null ? (
        <div
          role="progressbar"
          aria-label={label}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
          className="mt-1.5 h-1 overflow-hidden rounded-full bg-muted"
        >
          <div className="h-full bg-state-info" style={{ width: `${pct}%` }} />
        </div>
      ) : null}
      <p className="mt-1 text-xs text-muted-foreground tabular-nums">
        {[progress, t("llma.calls", { n: m.active_calls })].filter(Boolean).join(", ")}
      </p>
    </div>
  );
}

function Queued({ q }: { q: LlmActivityQueued }) {
  const { t } = useI18n();
  const what =
    q.work === "evaluation"
      ? t("llma.queue_evaluation", { name: q.model_name ?? "" })
      : q.scan_kind && q.project_name
        ? `${t(`scans.kind.${q.scan_kind}` as MessageKey)}, ${q.project_name}`
        : t("llma.other_project");
  return (
    <li className="flex items-center justify-between gap-3">
      <span className="min-w-0 truncate">{what}</span>
      <Badge tone="warn">
        {t(q.waits_for === "scan" ? "llma.waits_scan" : "llma.waits_evaluation")}
      </Badge>
    </li>
  );
}

/**
 * Header: whether a model works now, which one and on what; details on click
 * (`llm_activity.get`, docs/design/stage2.md § 37). Everybody sees it; the server leaves out the
 * scans of projects the user cannot read.
 */
export function LlmActivityIndicator() {
  const { t, formatRelative } = useI18n();
  const q = useRpc("llm_activity.get", undefined, { refetchInterval: POLL_MS });
  const models = byModel(q.data?.models ?? []);
  const queue = q.data?.queue ?? [];
  const first = models[0]?.[0];
  const title =
    models.length === 0
      ? t(queue.length > 0 ? "llma.queue_only" : "llma.idle")
      : models.length === 1
        ? t("llma.title_one")
        : t("llma.title_many", { n: models.length });
  const short = first
    ? models.length === 1
      ? t(`llma.short.${workOf(first)}` as MessageKey)
      : `+${models.length - 1}`
    : null;
  // Before the first answer, or with an API that does not know the method, show nothing.
  if (!q.data) return null;
  const limits = new Map<string, { used: number; max: number }>();
  for (const [m] of models) {
    if (!m || m.provider_max_models === null) continue;
    const l = limits.get(m.provider_name) ?? { used: 0, max: m.provider_max_models };
    limits.set(m.provider_name, { ...l, used: l.used + 1 });
  }
  return (
    <Popover.Root>
      <Popover.Trigger
        data-testid="llm-activity"
        aria-label={t("llma.open", {
          text: first ? `${first.model_name}, ${short ?? ""}` : title,
        })}
        className="mr-1 inline-flex h-9 min-w-0 items-center gap-2 rounded-full border border-border px-2.5 text-[0.8125rem] transition-colors hover:bg-accent data-[state=open]:bg-accent sm:h-8"
      >
        <span
          aria-hidden="true"
          className={cn(
            "size-2 shrink-0 rounded-full",
            first
              ? "bg-state-info motion-safe:animate-pulse"
              : queue.length > 0
                ? "bg-state-warn"
                : "bg-state-neutral",
          )}
        />
        {first ? (
          <>
            <span className="hidden max-w-[12rem] truncate font-mono text-xs sm:inline">
              {first.model_name}
            </span>
            <span className="hidden whitespace-nowrap text-muted-foreground lg:inline">
              {short}
            </span>
          </>
        ) : (
          <span className="hidden whitespace-nowrap text-muted-foreground sm:inline">
            {t(queue.length > 0 ? "llma.queue_only" : "llma.idle_short")}
          </span>
        )}
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="end"
          sideOffset={6}
          collisionPadding={8}
          aria-label={title}
          className="z-50 max-h-[var(--radix-popover-content-available-height)] w-[min(23rem,calc(100vw-1rem))] divide-y divide-border overflow-y-auto rounded-lg border border-border bg-popover text-[0.8125rem] leading-5 text-popover-foreground shadow-md data-[state=open]:animate-in"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-x-3 px-3.5 py-2.5">
            <p className="font-medium">{title}</p>
            {[...limits].map(([name, l]) => (
              <span key={name} className="text-xs text-muted-foreground tabular-nums">
                {t("llma.limit", { name, n: l.used, max: l.max })}
              </span>
            ))}
          </div>
          {q.isError ? (
            <p className="px-3.5 py-2.5 text-state-error">{t("llma.load_failed")}</p>
          ) : null}
          {models.map(([m, ...rest]) =>
            m ? (
              <div key={m.model_id} className="px-3.5 py-2.5">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="min-w-0 truncate font-mono text-xs font-medium">
                    {m.model_name}
                  </span>
                  <time dateTime={m.since} className="shrink-0 text-xs text-muted-foreground">
                    {formatRelative(m.since)}
                  </time>
                </div>
                {[m, ...rest].map((w) => (
                  <Work key={`${workOf(w)}:${w.scan_id ?? ""}`} m={w} />
                ))}
              </div>
            ) : null,
          )}
          {queue.length > 0 ? (
            <div className="px-3.5 py-2.5">
              <p className="mb-1.5 text-xs font-medium text-muted-foreground">{t("llma.queue")}</p>
              <ul className="flex flex-col gap-1.5">
                {queue.map((e) => (
                  <Queued key={`${e.work}:${e.model_name ?? ""}:${e.since}`} q={e} />
                ))}
              </ul>
            </div>
          ) : null}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}
