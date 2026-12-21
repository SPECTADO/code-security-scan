import { SparklesIcon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import type {
  FocusArea,
  MapNode,
  ProfileModelLayer,
  ProfileModelStatus,
  ProfileStats,
  ProjectProfile,
  Technology,
} from "@/api/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatUsd } from "@/features/scans/logic";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import {
  costShare,
  groupTechnologies,
  languageShares,
  modelStateKind,
  sortFocusAreas,
} from "./logic";

// --- model layer state ---------------------------------------------------------------------------

/** A clear notice when the model layer is off, partial, deferred, failed or running (§ 31.13). */
export function ModelStateNotice({
  status,
  profile,
  canConfigure,
}: {
  status: ProfileModelStatus;
  profile: ProjectProfile;
  canConfigure: boolean;
}) {
  const { t, formatRelative } = useI18n();
  const kind = modelStateKind(status);
  if (kind === "complete" || kind === "none") return null;
  const tone =
    kind === "running"
      ? "info"
      : kind === "off_no_model" || kind === "off_zero_budget"
        ? "info"
        : "warn";
  const key =
    kind === "off_no_model"
      ? "off_no_model"
      : kind === "off_zero_budget"
        ? "off_zero"
        : kind === "deferred"
          ? "deferred"
          : kind;
  const when = profile.next_model_run_after ? formatRelative(profile.next_model_run_after) : "";
  const reasons = (profile.last_run?.partial_reasons ?? [])
    .map((r) => {
      const k = `profile.partial_reason_${r}` as MessageKey;
      const text = t(k);
      return text === k ? t("profile.partial_reason_other") : text;
    })
    .join(" ");
  return (
    <Alert tone={tone} className="p-4">
      <p className="text-sm font-semibold">{t(`profile.state_${key}_title` as MessageKey)}</p>
      <p className="mt-0.5 text-[0.8125rem] leading-5 text-pretty">
        {t(`profile.state_${key}_text` as MessageKey, { when })}
        {kind === "partial" && reasons ? ` ${reasons}` : ""}
      </p>
      {kind === "off_no_model" && canConfigure ? (
        <Button asChild variant="link" className="mt-1.5 text-[0.8125rem]">
          <Link to="/admin/llm">{t("llm.nav_groups")}</Link>
        </Button>
      ) : null}
    </Alert>
  );
}

const STATUS_TONE = {
  complete: "ok",
  partial: "warn",
  running: "info",
  off_no_model: "neutral",
  off_zero_budget: "neutral",
  deferred: "warn",
  failed: "error",
  cancelled: "neutral",
  none: "neutral",
} as const;

export function ModelStatusBadge({ status }: { status: ProfileModelStatus }) {
  const { t } = useI18n();
  return (
    <Badge tone={STATUS_TONE[modelStateKind(status)]}>
      {t(`profile.status_${status}` as MessageKey)}
    </Badge>
  );
}

// --- cost ------------------------------------------------------------------------------------

/** Spent against the ceiling as a generated SVG bar; the text beside it carries the numbers. */
function CostBar({ spent, ceiling }: { spent: number; ceiling: number }) {
  const { t, locale } = useI18n();
  const s = costShare(spent, ceiling);
  return (
    <svg
      role="img"
      aria-label={t("profile.cost_aria", {
        spent: formatUsd(spent, locale),
        ceiling: formatUsd(ceiling, locale),
      })}
      viewBox="0 0 100 8"
      preserveAspectRatio="none"
      height={8}
      className="w-full"
    >
      <rect width="100" height="8" rx="4" className="fill-muted" />
      {s.pct > 0 ? (
        <rect
          width={s.pct}
          height="8"
          rx="4"
          className={s.exhausted ? "fill-state-warn" : "fill-primary dark:fill-link"}
        />
      ) : null}
    </svg>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-2 text-[0.8125rem]">
      <dt className="shrink-0 text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-right break-words">{children}</dd>
    </div>
  );
}

/** What the model layer cost, against the ceiling that applies to each run (ADR 0045). */
export function CostCard({ profile }: { profile: ProjectProfile }) {
  const { t, locale, formatNumber, formatRelative } = useI18n();
  const run = profile.last_run;
  const ceiling = run?.cost_ceiling_micros ?? profile.effective_ceiling_micros;
  const spent = run?.cost_spent_micros ?? 0;
  return (
    <Card className="h-full" data-testid="profile-cost">
      <CardHeader>
        <CardTitle>{t("profile.cost_title")}</CardTitle>
        <ModelStatusBadge status={profile.model_status} />
      </CardHeader>
      <CardContent>
        {run ? (
          <>
            <p className="text-2xl font-semibold tracking-tight tabular-nums">
              {formatUsd(spent, locale)}
              <span className="ml-1.5 text-sm font-normal text-muted-foreground">
                / {formatUsd(ceiling, locale)}
              </span>
            </p>
            <div className="mt-2.5">
              <CostBar spent={spent} ceiling={ceiling} />
            </div>
            <p className="mt-2 text-xs text-muted-foreground text-pretty">
              {t("profile.cost_ceiling_help")}
            </p>
            <dl className="mt-3 divide-y divide-border border-t border-border">
              {run.model_name ? (
                <Row label={t("profile.cost_model")}>
                  <span className="font-mono text-xs">{run.model_name}</span>
                </Row>
              ) : null}
              <Row label={t("profile.cost_tokens")}>
                {t("profile.cost_tokens_value", {
                  in: formatNumber(run.tokens_in),
                  out: formatNumber(run.tokens_out),
                })}
              </Row>
              <Row label={t("profile.cost_run")}>
                {run.trigger === "auto"
                  ? t("profile.cost_trigger_auto")
                  : t("profile.cost_trigger_manual")}
                {" · "}
                {formatRelative(run.created_at)}
              </Row>
              {profile.next_model_run_after ? (
                <Row label={t("profile.cost_next")}>
                  {formatRelative(profile.next_model_run_after)}
                </Row>
              ) : null}
            </dl>
            {run.cost_incomplete ? (
              <p className="mt-2 text-xs text-state-warn">{t("profile.cost_incomplete")}</p>
            ) : null}
          </>
        ) : (
          <>
            <p className="text-2xl font-semibold tracking-tight tabular-nums">
              {formatUsd(0, locale)}
              <span className="ml-1.5 text-sm font-normal text-muted-foreground">
                / {formatUsd(ceiling, locale)}
              </span>
            </p>
            <div className="mt-2.5">
              <CostBar spent={0} ceiling={ceiling} />
            </div>
            <p className="mt-2 text-[0.8125rem] text-muted-foreground">{t("profile.cost_none")}</p>
            <p className="mt-1 text-xs text-muted-foreground text-pretty">
              {t("profile.cost_ceiling_help")}
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}

// --- summary and focus -------------------------------------------------------------------------

export function WrittenByModel() {
  const { t } = useI18n();
  return (
    <Badge tone="accent" title={t("profile.written_by_model_help")}>
      <SparklesIcon /> {t("profile.written_by_model")}
    </Badge>
  );
}

export function SummaryCard({ layer }: { layer: ProfileModelLayer | null }) {
  const { t } = useI18n();
  return (
    <Card className="h-full" data-testid="profile-summary">
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>{t("profile.summary_title")}</CardTitle>
        </div>
        {layer ? <WrittenByModel /> : null}
      </CardHeader>
      <CardContent>
        {layer ? (
          <>
            <p className="max-w-[68ch] text-sm leading-6 text-pretty">{layer.summary}</p>
            {layer.stale ? (
              <p className="mt-2 text-xs text-state-warn">{t("profile.state_stale")}</p>
            ) : null}
            <p className="mt-3 text-xs text-subtle-foreground text-pretty">
              {t("profile.written_by_model_help")}
            </p>
          </>
        ) : (
          <p className="text-[0.8125rem] text-muted-foreground">{t("profile.summary_empty")}</p>
        )}
      </CardContent>
    </Card>
  );
}

const PRIORITY_TONE = { 1: "error", 2: "warn", 3: "neutral" } as const;

export function FocusAreasCard({
  layer,
  nodes,
}: {
  layer: ProfileModelLayer | null;
  nodes: readonly MapNode[];
}) {
  const { t } = useI18n();
  const areas: FocusArea[] = layer ? sortFocusAreas(layer.focus_areas) : [];
  const label = (id: string) => nodes.find((n) => n.id === id)?.label ?? id;
  return (
    <Card data-testid="profile-focus">
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="text-base">{t("profile.focus_title")}</CardTitle>
          <CardDescription className="mt-1 max-w-[62ch] leading-5 text-pretty">
            {t("profile.focus_text")}
          </CardDescription>
        </div>
        {layer ? <WrittenByModel /> : null}
      </CardHeader>
      <CardContent>
        {areas.length === 0 ? (
          <p className="text-[0.8125rem] text-muted-foreground">{t("profile.focus_empty")}</p>
        ) : (
          <ol className="grid gap-3 lg:grid-cols-2">
            {areas.map((a) => (
              <li
                key={`${a.title}|${a.priority}|${a.node_ids.join(",")}`}
                className="flex flex-col gap-2 rounded-lg border border-border p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    tone={
                      PRIORITY_TONE[
                        (a.priority as 1 | 2 | 3) in PRIORITY_TONE ? (a.priority as 1 | 2 | 3) : 3
                      ]
                    }
                  >
                    {t("profile.priority_label", {
                      p: t(
                        `profile.priority_${Math.min(3, Math.max(1, a.priority))}` as MessageKey,
                      ),
                    })}
                  </Badge>
                  {a.classes.map((c) => (
                    <Badge key={c} tone="outline">
                      {c.replaceAll("_", " ")}
                    </Badge>
                  ))}
                </div>
                <h4 className="text-sm leading-5 font-semibold text-pretty">{a.title}</h4>
                <p className="text-[0.8125rem] leading-5 text-muted-foreground text-pretty">
                  {a.reason}
                </p>
                {a.node_ids.length > 0 ? (
                  <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                    <span>{t("profile.focus_nodes")}:</span>
                    {a.node_ids.map((id) => (
                      <Badge key={id} tone="neutral">
                        {label(id)}
                      </Badge>
                    ))}
                  </p>
                ) : null}
              </li>
            ))}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}

// --- technologies ---------------------------------------------------------------------------

const CONFIDENCE_DOT = {
  strong: "bg-state-ok",
  declared: "bg-state-info",
  used: "bg-state-warn",
} as const;

function TechChip({ tech, on, onToggle }: { tech: Technology; on: boolean; onToggle: () => void }) {
  const { t } = useI18n();
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onToggle}
      title={t(`profile.confidence_help_${tech.confidence}` as MessageKey)}
      className={cn(
        "inline-flex max-w-full items-center gap-2 rounded-lg border px-2.5 py-1.5 text-left text-[0.8125rem] outline-none transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
        on
          ? "border-primary/50 bg-primary/8 text-foreground dark:bg-primary/15"
          : "border-border bg-card hover:bg-accent",
      )}
    >
      <span
        aria-hidden="true"
        className={cn("size-1.5 shrink-0 rounded-full", CONFIDENCE_DOT[tech.confidence])}
      />
      <span className="min-w-0 font-medium break-words">{tech.name}</span>
      {tech.version ? (
        <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{tech.version}</span>
      ) : null}
      <span className="sr-only">{t(`profile.confidence_${tech.confidence}` as MessageKey)}</span>
    </button>
  );
}

function Evidence({ tech, onClose }: { tech: Technology; onClose: () => void }) {
  const { t } = useI18n();
  return (
    <div
      className="rounded-lg border border-primary/25 bg-primary/5 p-4 dark:bg-primary/8"
      data-testid="tech-evidence"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <p className="text-sm font-semibold">{tech.name}</p>
          <Badge tone="neutral">{t(`profile.confidence_${tech.confidence}` as MessageKey)}</Badge>
          {tech.version ? (
            <span className="text-xs text-muted-foreground">
              {t("profile.tech_version", { v: tech.version })}
            </span>
          ) : null}
        </div>
        <Button variant="ghost" size="sm" onClick={onClose}>
          {t("profile.tech_close")}
        </Button>
      </div>
      <p className="mt-2 text-xs font-medium text-muted-foreground">{t("profile.tech_where")}</p>
      <ul className="mt-1.5 flex flex-col gap-1.5">
        {tech.evidence.map((e) => (
          <li
            key={`${e.kind}|${e.path}|${e.detail}`}
            className="flex flex-col gap-0.5 text-[0.8125rem] sm:flex-row sm:items-baseline sm:gap-2"
          >
            <span className="shrink-0 text-muted-foreground sm:w-36">
              {t(`profile.evidence_${e.kind}` as MessageKey)}
            </span>
            <span className="min-w-0 font-mono text-xs break-all">
              {e.path ?? ""}
              {e.detail ? (
                <span className="font-sans text-muted-foreground">
                  {e.path ? " · " : ""}
                  {e.detail}
                </span>
              ) : null}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function TechnologiesCard({ techs }: { techs: readonly Technology[] }) {
  const { t } = useI18n();
  const [open, setOpen] = useState<string | null>(null);
  const groups = groupTechnologies(techs);
  const chosen = techs.find((x) => x.id === open) ?? null;
  return (
    <Card data-testid="profile-tech">
      <CardHeader className="flex-col gap-2 sm:flex-row">
        <div className="min-w-0">
          <CardTitle className="text-base">{t("profile.tech_title")}</CardTitle>
          <CardDescription className="mt-1 max-w-[62ch] leading-5 text-pretty">
            {t("profile.tech_text")}
          </CardDescription>
        </div>
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {(["strong", "declared", "used"] as const).map((c) => (
            <li key={c} className="flex items-center gap-1.5">
              <span aria-hidden="true" className={cn("size-1.5 rounded-full", CONFIDENCE_DOT[c])} />
              {t(`profile.confidence_${c}` as MessageKey)}
            </li>
          ))}
        </ul>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid gap-x-8 gap-y-4 md:grid-cols-2">
          {groups.map((g) => (
            <section key={g.category} aria-label={t(`profile.cat_${g.category}` as MessageKey)}>
              <h4 className="mb-1.5 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                {t(`profile.cat_${g.category}` as MessageKey)}
              </h4>
              <ul className="flex flex-wrap gap-1.5">
                {g.items.map((x) => (
                  <li key={x.id} className="max-w-full">
                    <TechChip
                      tech={x}
                      on={open === x.id}
                      onToggle={() => setOpen(open === x.id ? null : x.id)}
                    />
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
        {chosen ? <Evidence tech={chosen} onClose={() => setOpen(null)} /> : null}
      </CardContent>
    </Card>
  );
}

// --- numbers ---------------------------------------------------------------------------------

const LANG_FILL = [
  "fill-chart-1",
  "fill-chart-2",
  "fill-chart-3",
  "fill-chart-4",
  "fill-subtle-foreground/45",
];
const LANG_BG = ["bg-chart-1", "bg-chart-2", "bg-chart-3", "bg-chart-4", "bg-subtle-foreground/45"];

function Tile({ label, value }: { label: string; value: number }) {
  const { formatNumber } = useI18n();
  return (
    <div className="rounded-lg border border-border bg-card px-4 py-3">
      <p className="text-xl font-semibold tracking-tight tabular-nums">{formatNumber(value)}</p>
      <p className="text-xs text-muted-foreground">{label}</p>
    </div>
  );
}

function KindList({
  title,
  items,
  prefix,
}: {
  title: string;
  items: { kind: string; count: number }[];
  prefix: string;
}) {
  const { t, formatNumber } = useI18n();
  return (
    <div className="min-w-0">
      <h4 className="mb-2 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
        {title}
      </h4>
      <ul className="flex flex-wrap gap-1.5">
        {items.map((x) => {
          const k = `${prefix}${x.kind}` as MessageKey;
          const text = t(k);
          return (
            <li key={x.kind}>
              <Badge tone="neutral" className="gap-1.5">
                <span className="font-semibold text-foreground tabular-nums">
                  {formatNumber(x.count)}
                </span>
                {text === k ? x.kind.replaceAll("_", " ") : text}
              </Badge>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function StatsCard({ stats }: { stats: ProfileStats }) {
  const { t, formatNumber } = useI18n();
  const shares = languageShares(stats.languages);
  let acc = 0;
  return (
    <section
      aria-label={t("profile.stats_title")}
      className="flex flex-col gap-3"
      data-testid="profile-stats"
    >
      <h3 className="text-base font-semibold">{t("profile.stats_title")}</h3>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <Tile label={t("profile.stat_files")} value={stats.files} />
        <Tile label={t("profile.stat_units")} value={stats.units} />
        <Tile label={t("profile.stat_lines")} value={stats.lines} />
        <Tile label={t("profile.stat_entry_points")} value={stats.entry_points} />
        <Tile label={t("profile.stat_tests")} value={stats.test_files} />
      </div>
      <Card>
        <CardContent className="grid gap-6 pt-5 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
          <div>
            <h4 className="mb-2 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
              {t("profile.languages_title")}
            </h4>
            <svg
              role="img"
              aria-label={t("profile.languages_aria")}
              viewBox="0 0 100 10"
              preserveAspectRatio="none"
              height={10}
              className="w-full"
            >
              <clipPath id="lang-clip">
                <rect width="100" height="10" rx="5" />
              </clipPath>
              <g clipPath="url(#lang-clip)">
                {shares.map((s, i) => {
                  const x = acc;
                  acc += s.pct;
                  return (
                    <rect
                      key={s.language}
                      x={x}
                      width={Math.max(0, s.pct - 0.4)}
                      height="10"
                      className={LANG_FILL[i % LANG_FILL.length]}
                    />
                  );
                })}
              </g>
            </svg>
            <ul className="mt-3 grid gap-x-5 gap-y-1.5 sm:grid-cols-2">
              {shares.map((s, i) => (
                <li key={s.language} className="flex items-center gap-2 text-[0.8125rem]">
                  <span
                    aria-hidden="true"
                    className={cn("size-2 shrink-0 rounded-sm", LANG_BG[i % LANG_BG.length])}
                  />
                  <span className="font-medium">{s.language}</span>
                  <span
                    className="ml-auto text-muted-foreground tabular-nums"
                    title={t("profile.lang_lines", {
                      lines: formatNumber(s.lines),
                      files: formatNumber(s.files),
                    })}
                  >
                    {s.pct < 1 ? "<1" : Math.round(s.pct)} %
                  </span>
                </li>
              ))}
            </ul>
          </div>
          <div className="flex flex-col gap-4">
            <KindList
              title={t("profile.entry_points_title")}
              items={stats.entry_points_by_kind}
              prefix="profile.entry_kind_"
            />
            <KindList
              title={t("profile.sinks_title")}
              items={stats.sinks_by_kind}
              prefix="profile.sink_kind_"
            />
          </div>
        </CardContent>
      </Card>
      {stats.manifests_missing ? (
        <Alert tone="info">{t("profile.note_manifests_missing")}</Alert>
      ) : null}
      {stats.library_mode ? <Alert tone="info">{t("profile.note_library_mode")}</Alert> : null}
    </section>
  );
}
