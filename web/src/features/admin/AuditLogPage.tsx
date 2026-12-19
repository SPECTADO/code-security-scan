import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDownIcon,
  FilterIcon,
  RotateCwIcon,
  ScrollTextIcon,
  SearchXIcon,
  XIcon,
} from "lucide-react";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { getWsClient } from "@/api/connection";
import { useRpc } from "@/api/queries";
import type { AuditEntry, AuditOutcome } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, NativeSelect } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { DayBars } from "@/components/viz/DayBars";
import { PageHeader } from "@/features/projects/parts";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { useDebounced, useTopic } from "./hooks";
import {
  AUDIT_ACTIONS,
  AUDIT_GROUPS,
  AUDIT_TARGET_TYPES,
  type AuditFilters,
  activeFilterCount,
  auditFiltersFromParams,
  auditFiltersToParams,
  auditQuery,
  bucketByDay,
  EMPTY_AUDIT_FILTERS,
  flattenSummary,
  isKnownAction,
  summaryLabel,
} from "./logic";

const PAGE_SIZE = 50;

const OUTCOME_TONE: Record<AuditOutcome, "ok" | "error" | "warn"> = {
  success: "ok",
  failure: "error",
  denied: "warn",
};

function useActionLabel() {
  const { t } = useI18n();
  return (action: string) =>
    isKnownAction(action) ? t(`admin.audit.action.${action}` as MessageKey) : action;
}

function ActorText({ e }: { e: AuditEntry }) {
  const { t } = useI18n();
  const kind = t(`admin.audit.actor_${e.actor.kind}` as MessageKey);
  if (e.actor.kind === "user") return <>{e.actor.label ?? e.actor.user_id ?? kind}</>;
  return (
    <>
      {kind}
      {e.actor.label ? <span className="text-subtle-foreground"> · {e.actor.label}</span> : null}
    </>
  );
}

function targetLink(e: AuditEntry): string | null {
  if (!e.target_id) return null;
  if (e.target_type === "user") return `/admin/users/${e.target_id}`;
  if (e.target_type === "project") return `/projects/${e.target_id}`;
  if (e.target_type === "github_credential") return "/admin/github";
  return null;
}

function TargetText({ e }: { e: AuditEntry }) {
  const { t } = useI18n();
  if (!e.target_type) return <span className="text-subtle-foreground">{t("common.none")}</span>;
  const type = (AUDIT_TARGET_TYPES as readonly string[]).includes(e.target_type)
    ? t(`admin.audit.target_${e.target_type}` as MessageKey)
    : e.target_type;
  const label = summaryLabel(e.summary) ?? (e.target_id ? `${e.target_id.slice(0, 8)}…` : "");
  return (
    <>
      {type}
      {label ? <span className="text-subtle-foreground"> · {label}</span> : null}
    </>
  );
}

function Detail({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid min-w-0 grid-cols-[7rem_minmax(0,1fr)] gap-3 py-1.5 sm:grid-cols-[9rem_minmax(0,1fr)]">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function EntryRow({
  e,
  open,
  onToggle,
  onFilter,
}: {
  e: AuditEntry;
  open: boolean;
  onToggle: () => void;
  onFilter: (patch: Partial<AuditFilters>) => void;
}) {
  const { t, formatDateTime, formatRelative } = useI18n();
  const actionLabel = useActionLabel();
  const summary = useMemo(() => (open ? flattenSummary(e.summary) : []), [open, e.summary]);
  const link = targetLink(e);
  const panelId = `audit-entry-${e.id}`;
  return (
    <li className={cn(open && "bg-muted/30")}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={onToggle}
        className="grid w-full grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 px-4 py-3 text-left transition-colors outline-offset-[-2px] hover:bg-accent/60 md:grid-cols-[7.5rem_minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1.2fr)_5.5rem_1rem] md:gap-4 md:px-5"
      >
        <time
          dateTime={e.occurred_at}
          title={formatDateTime(e.occurred_at)}
          className="order-3 col-span-2 text-xs text-muted-foreground tabular-nums md:order-none md:col-span-1 md:text-[0.8125rem]"
        >
          {formatRelative(e.occurred_at)}
          <span className="md:hidden">
            {" · "}
            <ActorText e={e} />
            {e.target_type ? (
              <>
                {" → "}
                <TargetText e={e} />
              </>
            ) : null}
          </span>
        </time>
        <span className="order-1 min-w-0 md:order-none">
          <span className="block truncate text-sm font-medium text-foreground">
            {actionLabel(e.action)}
          </span>
          <span className="block truncate font-mono text-[0.6875rem] text-subtle-foreground">
            {e.action}
          </span>
        </span>
        <span className="hidden min-w-0 truncate text-[0.8125rem] md:block">
          <ActorText e={e} />
        </span>
        <span className="hidden min-w-0 truncate text-[0.8125rem] text-muted-foreground md:block">
          <TargetText e={e} />
        </span>
        <span className="order-2 flex items-center gap-1.5 justify-self-end md:order-none md:justify-self-start">
          <Badge tone={OUTCOME_TONE[e.outcome]}>{t(`admin.audit.outcome_${e.outcome}`)}</Badge>
          <ChevronDownIcon
            className={cn(
              "size-4 text-subtle-foreground transition-transform md:hidden",
              open && "rotate-180",
            )}
            aria-hidden="true"
          />
        </span>
        <ChevronDownIcon
          className={cn(
            "hidden size-4 text-subtle-foreground transition-transform md:block",
            open && "rotate-180",
          )}
          aria-hidden="true"
        />
      </button>
      {open ? (
        <div
          id={panelId}
          className="border-t border-border/70 px-4 pt-3 pb-4 md:px-5 md:pl-[9.75rem]"
        >
          <dl className="text-[0.8125rem]">
            <Detail label={t("admin.audit.time")}>
              <time dateTime={e.occurred_at}>{formatDateTime(e.occurred_at)}</time>
            </Detail>
            <Detail label={t("admin.audit.actor")}>
              <ActorText e={e} />
              {e.actor.user_id ? (
                <button
                  type="button"
                  onClick={() => onFilter({ actor_id: e.actor.user_id ?? "" })}
                  className="ml-1 inline-flex min-h-10 items-center rounded px-1.5 text-link hover:underline sm:min-h-6"
                >
                  {t("admin.audit.filter_this")}
                </button>
              ) : null}
            </Detail>
            {e.target_type ? (
              <Detail label={t("admin.audit.target")}>
                <span className="font-mono text-xs break-all">
                  {e.target_type}
                  {e.target_id ? `:${e.target_id}` : ""}
                </span>
                {link ? (
                  <Link
                    to={link}
                    className="ml-1 inline-flex min-h-10 items-center rounded px-1.5 text-link hover:underline sm:min-h-6"
                  >
                    {t("admin.audit.open_target")}
                  </Link>
                ) : null}
                {e.target_id ? (
                  <button
                    type="button"
                    onClick={() =>
                      onFilter({ target_type: e.target_type ?? "", target_id: e.target_id ?? "" })
                    }
                    className="ml-1 inline-flex min-h-10 items-center rounded px-1.5 text-link hover:underline sm:min-h-6"
                  >
                    {t("admin.audit.filter_this")}
                  </button>
                ) : null}
              </Detail>
            ) : null}
            {e.ip ? (
              <Detail label={t("admin.audit.ip")}>
                <span className="font-mono text-xs">{e.ip}</span>
              </Detail>
            ) : null}
            {e.user_agent ? (
              <Detail label={t("admin.audit.user_agent")}>
                <span className="text-xs text-muted-foreground">{e.user_agent}</span>
              </Detail>
            ) : null}
            {e.request_id ? (
              <Detail label={t("admin.audit.request_id")}>
                <span className="font-mono text-xs break-all">{e.request_id}</span>
              </Detail>
            ) : null}
          </dl>
          <div className="mt-3">
            <p className="mb-1.5 text-xs font-medium text-muted-foreground">
              {t("admin.audit.summary")}
            </p>
            {summary.length === 0 ? (
              <p className="text-[0.8125rem] text-subtle-foreground">
                {t("admin.audit.no_summary")}
              </p>
            ) : (
              <dl className="overflow-hidden rounded-lg border border-border bg-card font-mono text-xs">
                {summary.map((l) => (
                  <div
                    key={l.path}
                    className="grid grid-cols-1 gap-x-4 border-b border-border px-3 py-1.5 last:border-0 sm:grid-cols-[minmax(8rem,14rem)_minmax(0,1fr)]"
                  >
                    <dt className="text-muted-foreground break-all">{l.path}</dt>
                    <dd className="whitespace-pre-wrap break-all text-foreground">{l.value}</dd>
                  </div>
                ))}
              </dl>
            )}
          </div>
        </div>
      ) : null}
    </li>
  );
}

function FilterField({
  id,
  label,
  className,
  children,
}: {
  id: string;
  label: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-1", className)}>
      <Label htmlFor={id} className="text-xs font-medium text-muted-foreground">
        {label}
      </Label>
      {children}
    </div>
  );
}

function Filters({
  filters,
  onChange,
}: {
  filters: AuditFilters;
  onChange: (patch: Partial<AuditFilters>) => void;
}) {
  const { t } = useI18n();
  const actionLabel = useActionLabel();
  const users = useRpc("users.list", { include_disabled: true, per_page: 200 });
  const [targetId, setTargetId] = useState(filters.target_id);
  const debouncedTarget = useDebounced(targetId.trim(), 350);
  useEffect(() => setTargetId(filters.target_id), [filters.target_id]);
  // Only typing (the debounced value) changes the filter; the latest props are read via a ref.
  const latest = useRef({ current: filters.target_id, onChange });
  latest.current = { current: filters.target_id, onChange };
  useEffect(() => {
    if (debouncedTarget !== latest.current.current)
      latest.current.onChange({ target_id: debouncedTarget });
  }, [debouncedTarget]);
  const knownActor = (users.data?.items ?? []).some((u) => u.id === filters.actor_id);
  return (
    // Phones: two columns, the action and actor pickers on full rows, the rest in pairs.
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)_minmax(0,0.9fr)_minmax(0,1fr)_9.5rem_9.5rem]">
      <FilterField
        id="af-action"
        className="col-span-2 sm:col-span-1"
        label={t("admin.audit.action")}
      >
        <NativeSelect
          id="af-action"
          name="action"
          value={filters.action}
          onChange={(e) => onChange({ action: e.target.value })}
        >
          <option value="">{t("admin.audit.any_action")}</option>
          <optgroup label={t("admin.audit.groups")}>
            {AUDIT_GROUPS.map((g) => (
              <option key={g} value={`${g}.`}>
                {t(`admin.audit.group_${g}` as MessageKey)}
              </option>
            ))}
          </optgroup>
          {AUDIT_GROUPS.map((g) => (
            <optgroup key={g} label={t(`admin.audit.group_${g}` as MessageKey)}>
              {AUDIT_ACTIONS.filter((a) => a.startsWith(`${g}.`)).map((a) => (
                <option key={a} value={a}>
                  {actionLabel(a)}
                </option>
              ))}
            </optgroup>
          ))}
        </NativeSelect>
      </FilterField>
      <FilterField
        id="af-actor"
        className="col-span-2 sm:col-span-1"
        label={t("admin.audit.actor")}
      >
        <NativeSelect
          id="af-actor"
          name="actor_id"
          value={filters.actor_id}
          onChange={(e) => onChange({ actor_id: e.target.value })}
        >
          <option value="">{t("admin.audit.any_actor")}</option>
          {filters.actor_id && !knownActor ? (
            <option value={filters.actor_id}>{`${filters.actor_id.slice(0, 8)}…`}</option>
          ) : null}
          {(users.data?.items ?? []).map((u) => (
            <option key={u.id} value={u.id}>
              {u.display_name} (@{u.username})
            </option>
          ))}
        </NativeSelect>
      </FilterField>
      <FilterField id="af-target-type" label={t("admin.audit.target_type")}>
        <NativeSelect
          id="af-target-type"
          name="target_type"
          value={filters.target_type}
          onChange={(e) => onChange({ target_type: e.target.value })}
        >
          <option value="">{t("admin.audit.any_target")}</option>
          {AUDIT_TARGET_TYPES.map((tt) => (
            <option key={tt} value={tt}>
              {t(`admin.audit.target_${tt}` as MessageKey)}
            </option>
          ))}
        </NativeSelect>
      </FilterField>
      <FilterField id="af-target-id" label={t("admin.audit.target_id")}>
        <Input
          id="af-target-id"
          name="target_id"
          value={targetId}
          onChange={(e) => setTargetId(e.target.value)}
          placeholder="uuid"
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
        />
      </FilterField>
      <FilterField id="af-from" label={t("admin.audit.from")}>
        <Input
          id="af-from"
          name="from"
          type="date"
          value={filters.from}
          max={filters.to || undefined}
          onChange={(e) => onChange({ from: e.target.value })}
        />
      </FilterField>
      <FilterField id="af-to" label={t("admin.audit.to")}>
        <Input
          id="af-to"
          name="to"
          type="date"
          value={filters.to}
          min={filters.from || undefined}
          onChange={(e) => onChange({ to: e.target.value })}
        />
      </FilterField>
    </div>
  );
}

function RowsSkeleton() {
  return (
    <ul aria-hidden="true" className="divide-y divide-border">
      {Array.from({ length: 6 }, (_, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: static skeleton rows
        <li key={i} className="flex items-center gap-4 px-5 py-3.5">
          <Skeleton className="hidden h-3 w-20 md:block" />
          <div className="flex flex-1 flex-col gap-1.5">
            <Skeleton className="h-3.5 w-48" />
            <Skeleton className="h-2.5 w-32" />
          </div>
          <Skeleton className="h-5 w-16 rounded-full" />
        </li>
      ))}
    </ul>
  );
}

export function AuditLogPage() {
  const { t, formatNumber, formatDate } = useI18n();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const filters = auditFiltersFromParams(params);
  const active = activeFilterCount(filters);
  const [showFilters, setShowFilters] = useState(active > 0);
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set());

  const query = auditQuery(filters, PAGE_SIZE);
  const log = useInfiniteQuery({
    queryKey: ["audit_log.list", query, "infinite"],
    queryFn: ({ pageParam }) =>
      getWsClient().rpc("audit_log.list", {
        ...query,
        ...(pageParam ? { before_id: pageParam } : {}),
      }),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => last.next_before_id,
    retry: false,
  });

  // New entries are written by every admin action; refetch on admin events (invalidation hint).
  useTopic("admin", () => void qc.invalidateQueries({ queryKey: ["audit_log.list"] }));

  const onFilter = (patch: Partial<AuditFilters>) => {
    setExpanded(new Set());
    setParams(auditFiltersToParams({ ...filters, ...patch }), { replace: true });
    setShowFilters(true);
  };
  const clear = () => {
    setExpanded(new Set());
    setParams(auditFiltersToParams(EMPTY_AUDIT_FILTERS), { replace: true });
  };

  const entries = useMemo(() => log.data?.pages.flatMap((p) => p.items) ?? [], [log.data]);
  const days = useMemo(() => bucketByDay(entries, 14), [entries]);
  const failed = entries.filter((e) => e.outcome !== "success").length;

  const toggle = (id: number) =>
    setExpanded((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  return (
    <>
      <PageHeader
        title={t("admin.audit.title")}
        subtitle={t("admin.audit.subtitle")}
        actions={
          <Button
            variant="secondary"
            onClick={() => void log.refetch()}
            disabled={log.isFetching}
            aria-label={t("admin.audit.refresh")}
          >
            {log.isFetching && !log.isFetchingNextPage ? <Spinner /> : <RotateCwIcon />}
            <span className="hidden sm:inline">{t("admin.audit.refresh")}</span>
          </Button>
        }
      />

      {entries.length > 0 ? (
        <div className="mb-4 flex flex-col gap-3 rounded-xl border border-border bg-card p-4 shadow-xs sm:flex-row sm:items-center sm:justify-between">
          <div className="flex gap-6">
            <div>
              <p className="text-[0.8125rem] font-medium text-muted-foreground">
                {t("admin.audit.stat_loaded")}
              </p>
              <p className="mt-1 text-2xl leading-8 font-semibold tracking-tight tabular-nums">
                {formatNumber(entries.length)}
                {log.hasNextPage ? (
                  <span className="text-base text-subtle-foreground">+</span>
                ) : null}
              </p>
            </div>
            <div>
              <p className="text-[0.8125rem] font-medium text-muted-foreground">
                {t("admin.audit.stat_failed")}
              </p>
              <p
                className={cn(
                  "mt-1 text-2xl leading-8 font-semibold tracking-tight tabular-nums",
                  failed > 0 && "text-state-error",
                )}
              >
                {formatNumber(failed)}
              </p>
            </div>
          </div>
          {days.length > 1 ? (
            <div className="flex min-w-0 flex-col gap-1 sm:items-end">
              <DayBars
                label={t("admin.audit.per_day")}
                highlightLabel={t("admin.audit.failed_short")}
                bars={days.map((d) => ({
                  label: formatDate(`${d.day}T12:00:00`, { day: "numeric", month: "short" }),
                  total: d.total,
                  highlighted: d.failed,
                }))}
                barWidth={days.length > 10 ? 10 : 14}
              />
              <p className="text-xs text-subtle-foreground">
                {t("admin.audit.per_day_hint", { days: days.length })}
              </p>
            </div>
          ) : null}
        </div>
      ) : null}

      <Card className="overflow-hidden">
        <div className="flex items-center justify-between gap-3 border-b border-border px-3 py-2.5 sm:px-4">
          <Button
            variant="ghost"
            onClick={() => setShowFilters((s) => !s)}
            aria-expanded={showFilters}
            aria-controls="audit-filters"
            className="-ml-1"
          >
            <FilterIcon /> {t("admin.audit.filters")}
            {active > 0 ? (
              <span className="rounded-full bg-primary/10 px-1.5 text-[0.6875rem] leading-[1.125rem] font-semibold text-link tabular-nums">
                {active}
              </span>
            ) : null}
            <ChevronDownIcon
              className={cn("transition-transform", showFilters && "rotate-180")}
              aria-hidden="true"
            />
          </Button>
          {active > 0 ? (
            <Button variant="ghost" onClick={clear}>
              <XIcon /> {t("admin.clear_filters")}
            </Button>
          ) : null}
        </div>
        {showFilters ? (
          <div id="audit-filters" className="border-b border-border bg-muted/30 p-3 sm:px-4">
            <Filters filters={filters} onChange={onFilter} />
          </div>
        ) : null}

        <div
          aria-hidden="true"
          className="hidden grid-cols-[7.5rem_minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1.2fr)_5.5rem_1rem] gap-4 border-b border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground md:grid"
        >
          <span>{t("admin.audit.time")}</span>
          <span>{t("admin.audit.action")}</span>
          <span>{t("admin.audit.actor")}</span>
          <span>{t("admin.audit.target")}</span>
          <span>{t("admin.audit.outcome")}</span>
          <span />
        </div>

        {log.isPending ? (
          <RowsSkeleton />
        ) : log.isError ? (
          <ErrorState
            title={t("admin.audit.load_error")}
            error={log.error}
            onRetry={() => void log.refetch()}
          />
        ) : entries.length === 0 ? (
          active > 0 ? (
            <EmptyState
              icon={SearchXIcon}
              title={t("admin.audit.no_results_title")}
              text={t("admin.audit.no_results")}
              action={
                <Button variant="secondary" onClick={clear}>
                  <XIcon /> {t("admin.clear_filters")}
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={ScrollTextIcon}
              title={t("admin.audit.empty_title")}
              text={t("admin.audit.empty_text")}
            />
          )
        ) : (
          <ul className="divide-y divide-border" aria-label={t("admin.audit.title")}>
            {entries.map((e) => (
              <EntryRow
                key={e.id}
                e={e}
                open={expanded.has(e.id)}
                onToggle={() => toggle(e.id)}
                onFilter={onFilter}
              />
            ))}
          </ul>
        )}

        {log.hasNextPage ? (
          <div className="flex justify-center border-t border-border px-4 py-3">
            <Button
              variant="secondary"
              onClick={() => void log.fetchNextPage()}
              disabled={log.isFetchingNextPage}
              aria-busy={log.isFetchingNextPage}
            >
              {log.isFetchingNextPage ? <Spinner /> : null}
              {t("admin.audit.load_more")}
            </Button>
          </div>
        ) : entries.length > 0 ? (
          <p className="border-t border-border px-4 py-3 text-center text-xs text-subtle-foreground">
            {t("admin.audit.end")}
          </p>
        ) : null}
      </Card>
    </>
  );
}
