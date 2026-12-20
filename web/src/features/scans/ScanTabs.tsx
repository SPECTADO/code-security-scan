// Scan detail tabs other than "Not scanned": Summary, rejected candidates, analysers, usage and
// configuration (docs/design/stage2.md § 22).

import { useState } from "react";
import { Link } from "react-router";
import { useRpc } from "@/api/queries";
import type { AnalyserTool, HitDisposition, Project, Scan } from "@/api/types";
import { useMe } from "@/app/session";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { SEVERITIES, SeverityBar, severityBg } from "@/components/viz/SeverityBar";
import { Pager } from "@/features/admin/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import {
  durationMs,
  flattenJson,
  formatDuration,
  formatTokens,
  formatUsd,
  readEstimate,
  readSummary,
} from "./logic";
import { BudgetGauge } from "./parts";
import { QuickResultCard } from "./QuickCards";
import { ToolsOnlyResultCard } from "./ToolsOnlyCards";

function Stat({ label, value, tone }: { label: string; value: number | null; tone?: string }) {
  const { formatNumber } = useI18n();
  return (
    <div className="flex min-w-0 flex-col gap-1 px-3 py-3 sm:px-4">
      <span className="truncate text-xs font-medium text-muted-foreground">{label}</span>
      <span className={cn("text-xl font-semibold tabular-nums", tone)}>
        {value === null ? "—" : formatNumber(value)}
      </span>
    </div>
  );
}

/** Unverified findings of the scan (ADR 0043): created, still open, dismissed by the Critic. */
function UnverifiedSummaryCard({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const s = readSummary(scan.summary);
  if (!s) return null;
  const parts = [s.unverifiedNew, s.unverifiedOpen, s.unverifiedDismissed];
  if (parts.every((v) => v === null || v === 0)) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.summary.unverified_title")}</CardTitle>
          <CardDescription>{t("scans.summary.unverified_text")}</CardDescription>
        </div>
      </CardHeader>
      <div className="grid grid-cols-1 divide-y divide-border border-t border-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <Stat label={t("scans.summary.unverified_new")} value={s.unverifiedNew} />
        <Stat label={t("scans.summary.unverified_open")} value={s.unverifiedOpen} />
        <Stat label={t("scans.summary.unverified_dismissed")} value={s.unverifiedDismissed} />
      </div>
    </Card>
  );
}

export function SummaryTab({ project, scan }: { project: Project; scan: Scan }) {
  const { t, locale, formatNumber } = useI18n();
  const summary = readSummary(scan.summary);
  const estimate = readEstimate(scan.estimate);
  const labels = Object.fromEntries(
    SEVERITIES.map((s) => [s, t(`project.severity.${s}` as MessageKey)]),
  ) as Record<(typeof SEVERITIES)[number], string>;
  const total = summary ? SEVERITIES.reduce((n, s) => n + (summary.bySeverity[s] ?? 0), 0) : 0;
  return (
    <div className="flex flex-col gap-4">
      {scan.threat_model_unapproved ? (
        <Alert tone="warn">
          {t("scans.summary.draft_note")}{" "}
          <Link
            to={`/projects/${project.id}/threat-model`}
            className="font-medium text-link hover:underline"
          >
            {t("scans.summary.draft_link")}
          </Link>
        </Alert>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("scans.summary.title")}</CardTitle>
        </CardHeader>
        {summary ? (
          <div className="grid grid-cols-2 divide-x divide-y divide-border border-t border-border sm:grid-cols-5 sm:divide-y-0">
            <Stat label={t("scans.summary.new")} value={summary.new} />
            <Stat label={t("scans.summary.fixed")} value={summary.fixed} />
            <Stat
              label={t("scans.summary.regressions")}
              value={summary.regressions}
              tone={summary.regressions ? "text-state-warn" : undefined}
            />
            <Stat label={t("scans.summary.protected")} value={summary.protected} />
            <Stat label={t("scans.summary.needs_review")} value={summary.needsReview} />
          </div>
        ) : (
          <CardContent>
            <p className="text-sm text-muted-foreground">
              {scan.status === "queued" || scan.status === "running"
                ? t("scans.summary.pending")
                : t("scans.summary.none")}
            </p>
          </CardContent>
        )}
      </Card>
      <UnverifiedSummaryCard scan={scan} />
      <QuickResultCard scan={scan} />
      <ToolsOnlyResultCard scan={scan} />
      {summary && total > 0 ? (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>{t("scans.summary.severity_title")}</CardTitle>
              <CardDescription>{t("scans.summary.severity_text")}</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <SeverityBar counts={summary.bySeverity} labels={labels} />
            <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-[0.8125rem]">
              {SEVERITIES.map((s) => (
                <li key={s} className="inline-flex items-center gap-1.5">
                  <span className={cn("size-2 rounded-[3px]", severityBg[s])} aria-hidden="true" />
                  <span className="text-muted-foreground">{labels[s]}</span>
                  <span className="font-medium tabular-nums">
                    {formatNumber(summary.bySeverity[s] ?? 0)}
                  </span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
      {estimate ? (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>{t("scans.estimate.title")}</CardTitle>
              <CardDescription>{t("scans.estimate.text")}</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
              {estimate.costMicros !== null ? (
                <div>
                  <dt className="text-xs text-muted-foreground">{t("scans.estimate.cost")}</dt>
                  <dd className="font-semibold tabular-nums">
                    {formatUsd(estimate.costMicros, locale)}
                  </dd>
                </div>
              ) : null}
              {estimate.units !== null ? (
                <div>
                  <dt className="text-xs text-muted-foreground">{t("scans.estimate.units")}</dt>
                  <dd className="font-semibold tabular-nums">{formatNumber(estimate.units)}</dd>
                </div>
              ) : null}
              {estimate.tasks !== null ? (
                <div>
                  <dt className="text-xs text-muted-foreground">{t("scans.estimate.tasks")}</dt>
                  <dd className="font-semibold tabular-nums">{formatNumber(estimate.tasks)}</dd>
                </div>
              ) : null}
              {estimate.tiersFit.length > 0 ? (
                <div>
                  <dt className="text-xs text-muted-foreground">{t("scans.estimate.fit")}</dt>
                  <dd className="font-medium">{estimate.tiersFit.join(", ")}</dd>
                </div>
              ) : null}
            </dl>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

// --- candidates ---------------------------------------------------------------------------------

export function CandidatesTab({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const [page, setPage] = useState(1);
  // Unverified candidates are on "Not scanned"; the server filters, so paging is exact.
  const q = useRpc("scans.candidates", {
    scan_id: scan.id,
    statuses: ["rejected"],
    page,
    per_page: 100,
  });
  const rows = q.data?.items ?? [];
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / q.data.per_page)) : 1;
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t("scans.candidates.title")}</CardTitle>
          <CardDescription>{t("scans.candidates.text")}</CardDescription>
        </div>
      </CardHeader>
      {q.isPending ? (
        <div className="flex flex-col gap-2 p-4">
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title={t("scans.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      ) : rows.length === 0 ? (
        <EmptyState title={t("scans.candidates.empty")} className="py-8" />
      ) : (
        <>
          <ul className="divide-y divide-border border-t border-border">
            {rows.map((c) => (
              <li key={c.id} className="flex flex-col gap-1 px-4 py-3 sm:px-5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{c.title}</span>
                  <Badge tone="outline">{t(`findings.class.${c.agent_class}` as MessageKey)}</Badge>
                  <span className="font-mono text-xs text-muted-foreground">{c.cwe}</span>
                </div>
                <p className="truncate font-mono text-xs text-muted-foreground">
                  {c.file_path}
                  {c.start_line ? `:${c.start_line}` : ""}
                  {c.symbol ? ` · ${c.symbol}` : ""}
                </p>
                <p className="text-[0.8125rem] break-words text-muted-foreground">{c.claim}</p>
              </li>
            ))}
          </ul>
          <Pager page={page} pages={pages} onPage={setPage} />
        </>
      )}
    </Card>
  );
}

// --- analysers ----------------------------------------------------------------------------------

const TOOLS: AnalyserTool[] = ["semgrep", "gitleaks", "trivy", "gosec", "osv_scanner"];
const DISPOSITIONS: HitDisposition[] = [
  "pending",
  "used_in_candidate",
  "dismissed_by_hunter",
  "not_reviewed",
];

export function AnalysersTab({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const [tool, setTool] = useState<AnalyserTool | "">("");
  const [disposition, setDisposition] = useState<HitDisposition | "">("");
  const [page, setPage] = useState(1);
  const q = useRpc("scans.analyser_hits", {
    scan_id: scan.id,
    tool: tool || null,
    disposition: disposition || null,
    page,
    per_page: 25,
  });
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / q.data.per_page)) : 1;
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t("scans.analysers.title")}</CardTitle>
          <CardDescription>{t("scans.analysers.text")}</CardDescription>
        </div>
      </CardHeader>
      <div className="flex flex-col gap-2 border-t border-border px-4 py-3 sm:flex-row sm:items-center sm:px-5">
        <div className="w-full sm:w-44">
          <NativeSelect
            aria-label={t("scans.analysers.filter_tool")}
            name="tool"
            value={tool}
            onChange={(e) => {
              setTool(e.target.value as AnalyserTool | "");
              setPage(1);
            }}
          >
            <option value="">{t("scans.analysers.all_tools")}</option>
            {TOOLS.map((x) => (
              <option key={x} value={x}>
                {t(`scans.tool.${x}` as MessageKey)}
              </option>
            ))}
          </NativeSelect>
        </div>
        <div className="w-full sm:w-56">
          <NativeSelect
            aria-label={t("scans.analysers.filter_disposition")}
            name="disposition"
            value={disposition}
            onChange={(e) => {
              setDisposition(e.target.value as HitDisposition | "");
              setPage(1);
            }}
          >
            <option value="">{t("scans.analysers.all_dispositions")}</option>
            {DISPOSITIONS.map((x) => (
              <option key={x} value={x}>
                {t(`scans.disposition.${x}` as MessageKey)}
              </option>
            ))}
          </NativeSelect>
        </div>
        {q.data ? (
          <p className="text-[0.8125rem] text-muted-foreground tabular-nums sm:ml-auto">
            {t("scans.analysers.count", { n: formatNumber(q.data.total) })}
          </p>
        ) : null}
      </div>
      {q.isPending ? (
        <div className="flex flex-col gap-2 p-4">
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title={t("scans.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      ) : q.data.items.length === 0 ? (
        <EmptyState title={t("scans.analysers.empty")} className="py-8" />
      ) : (
        <>
          <ul className="divide-y divide-border border-t border-border">
            {q.data.items.map((h) => (
              <li key={h.id} className="flex flex-col gap-1 px-4 py-3 sm:px-5">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="outline">{t(`scans.tool.${h.tool}` as MessageKey)}</Badge>
                  <Badge tone={h.disposition === "not_reviewed" ? "warn" : "neutral"}>
                    {t(`scans.disposition.${h.disposition}` as MessageKey)}
                  </Badge>
                  <span className="font-mono text-xs text-muted-foreground">{h.rule_id}</span>
                  {h.tool_severity ? (
                    <span className="text-xs text-muted-foreground">{h.tool_severity}</span>
                  ) : null}
                </div>
                <p className="truncate font-mono text-xs text-muted-foreground">
                  {h.file_path}
                  {h.start_line ? `:${h.start_line}` : ""}
                  {h.package
                    ? ` · ${h.package}${h.package_version ? `@${h.package_version}` : ""}`
                    : ""}
                </p>
                <p className="text-[0.8125rem] break-words">{h.message}</p>
              </li>
            ))}
          </ul>
          <Pager page={page} pages={pages} onPage={setPage} />
        </>
      )}
    </Card>
  );
}

// --- usage --------------------------------------------------------------------------------------

function LlmCallsCard({ scan }: { scan: Scan }) {
  const { t, formatDateTime } = useI18n();
  const q = useRpc("scans.llm_calls", { scan_id: scan.id, limit: 50 });
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t("scans.usage.calls_title")}</CardTitle>
          <CardDescription>{t("scans.usage.calls_text")}</CardDescription>
        </div>
      </CardHeader>
      {q.isPending ? (
        <div className="p-4">
          <Skeleton className="h-10" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title={t("scans.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      ) : q.data.items.length === 0 ? (
        <EmptyState title={t("scans.usage.calls_empty")} className="py-8" />
      ) : (
        <ul className="divide-y divide-border border-t border-border">
          {q.data.items.map((c) => (
            <li
              key={c.id}
              className="grid grid-cols-2 gap-x-3 gap-y-0.5 px-4 py-2.5 text-[0.8125rem] sm:grid-cols-[1fr_1fr_7rem_6rem] sm:px-5"
            >
              <span className="truncate font-medium">
                {t(`scans.group.${c.agent_group}` as MessageKey)}
              </span>
              <span className="truncate text-muted-foreground">{c.model_name}</span>
              <span className="text-muted-foreground">
                {t(`scans.call.${c.outcome}` as MessageKey)}
              </span>
              <time
                dateTime={c.created_at}
                className="text-right text-xs text-muted-foreground tabular-nums"
              >
                {formatDateTime(c.created_at)}
              </time>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function UsageTab({ scan }: { scan: Scan }) {
  const { t, locale, formatNumber } = useI18n();
  const me = useMe();
  const q = useRpc("scans.usage", { id: scan.id });
  return (
    <div className="flex flex-col gap-4">
      <Card className="overflow-hidden">
        <CardHeader>
          <div>
            <CardTitle>{t("scans.usage.title")}</CardTitle>
            <CardDescription>{t("scans.usage.text")}</CardDescription>
          </div>
        </CardHeader>
        {q.isPending ? (
          <div className="p-4">
            <Skeleton className="h-10" />
          </div>
        ) : q.isError ? (
          <ErrorState
            title={t("scans.load_error")}
            error={q.error}
            onRetry={() => void q.refetch()}
          />
        ) : q.data.rows.length === 0 ? (
          <EmptyState title={t("scans.usage.empty")} className="py-8" />
        ) : (
          <>
            <div
              aria-hidden="true"
              className="hidden border-y border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground sm:grid sm:grid-cols-[1.2fr_1.4fr_5rem_6rem_6rem_6rem] sm:gap-3"
            >
              <span>{t("scans.usage.col_group")}</span>
              <span>{t("scans.usage.col_model")}</span>
              <span className="text-right">{t("scans.usage.col_calls")}</span>
              <span className="text-right">{t("scans.usage.col_in")}</span>
              <span className="text-right">{t("scans.usage.col_out")}</span>
              <span className="text-right">{t("scans.usage.col_cost")}</span>
            </div>
            <ul className="divide-y divide-border">
              {q.data.rows.map((r) => (
                <li
                  key={`${r.agent_group}:${r.model_name}`}
                  className="grid grid-cols-2 gap-x-3 gap-y-0.5 px-4 py-3 text-[0.8125rem] sm:grid-cols-[1.2fr_1.4fr_5rem_6rem_6rem_6rem] sm:gap-3 sm:px-5"
                >
                  <span className="font-medium">
                    {t(`scans.group.${r.agent_group}` as MessageKey)}
                  </span>
                  <span className="truncate text-muted-foreground">{r.model_name}</span>
                  <span className="text-muted-foreground tabular-nums sm:text-right">
                    <span className="sm:hidden">{t("scans.usage.col_calls")}: </span>
                    {formatNumber(r.calls)}
                    {r.failed_calls > 0 ? (
                      <span className="text-state-warn">
                        {" "}
                        ({t("scans.usage.failed", { n: r.failed_calls })})
                      </span>
                    ) : null}
                  </span>
                  <span className="text-muted-foreground tabular-nums sm:text-right">
                    <span className="sm:hidden">{t("scans.usage.col_in")}: </span>
                    {formatTokens(r.input_tokens, locale)}
                  </span>
                  <span className="text-muted-foreground tabular-nums sm:text-right">
                    <span className="sm:hidden">{t("scans.usage.col_out")}: </span>
                    {formatTokens(r.output_tokens, locale)}
                  </span>
                  <span className="font-medium tabular-nums sm:text-right">
                    {formatUsd(r.cost_micros, locale)}
                  </span>
                </li>
              ))}
            </ul>
          </>
        )}
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("scans.budget.title")}</CardTitle>
        </CardHeader>
        <CardContent>
          <BudgetGauge budget={q.data?.budget ?? scan.budget} />
        </CardContent>
      </Card>
      {me.user.role === "admin" ? <LlmCallsCard scan={scan} /> : null}
    </div>
  );
}

// --- configuration ------------------------------------------------------------------------------

export function ConfigurationTab({ project, scan }: { project: Project; scan: Scan }) {
  const { t, formatDateTime } = useI18n();
  const rows = flattenJson(scan.config_snapshot);
  const dur = durationMs(scan.started_at, scan.finished_at);
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>{t("scans.config.run_title")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="divide-y divide-border text-sm">
            <ConfigRow label={t("scans.config.kind")}>{t(`scans.kind.${scan.kind}`)}</ConfigRow>
            <ConfigRow label={t("scans.config.trigger")}>
              {t(`scans.trigger.${scan.trigger}`)}
              {scan.requested_by ? ` · ${scan.requested_by.display_name}` : ""}
            </ConfigRow>
            <ConfigRow label={t("scans.config.branch")}>
              <span className="font-mono text-[0.8125rem]">{scan.branch}</span>
            </ConfigRow>
            <ConfigRow label={t("scans.config.commit")}>
              <span className="font-mono text-[0.8125rem] break-all">
                {scan.commit_sha ?? t("common.none")}
              </span>
            </ConfigRow>
            <ConfigRow label={t("scans.config.threat_model")}>
              {scan.threat_model_version_id ? (
                <Link
                  to={`/projects/${project.id}/threat-model`}
                  className="text-link hover:underline"
                >
                  <span className="font-mono text-[0.8125rem]">
                    {scan.threat_model_version_id.slice(0, 8)}
                  </span>
                </Link>
              ) : (
                t("common.none")
              )}
              {scan.threat_model_unapproved ? (
                <Badge tone="warn" className="ml-2">
                  {t("scans.threat_model_draft")}
                </Badge>
              ) : null}
            </ConfigRow>
            <ConfigRow label={t("scans.config.created")}>
              {formatDateTime(scan.created_at)}
            </ConfigRow>
            <ConfigRow label={t("scans.config.duration")}>
              {dur === null ? t("common.none") : formatDuration(dur)}
            </ConfigRow>
          </dl>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>{t("scans.config.snapshot_title")}</CardTitle>
            <CardDescription>{t("scans.config.snapshot_text")}</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {rows.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("scans.config.snapshot_empty")}</p>
          ) : (
            <dl className="divide-y divide-border text-sm">
              {rows.map((r) => (
                <div
                  key={r.path}
                  className="flex flex-col gap-0.5 py-2 sm:grid sm:grid-cols-[minmax(0,1fr)_minmax(0,1.5fr)] sm:gap-4"
                >
                  <dt className="font-mono text-xs break-all text-muted-foreground">{r.path}</dt>
                  <dd className="font-mono text-[0.8125rem] break-all">{r.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function ConfigRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 py-2.5 sm:grid sm:grid-cols-[10rem_1fr] sm:gap-4">
      <dt className="text-[0.8125rem] text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}
