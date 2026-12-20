// Project › Findings (docs/design/stage2.md § 22): the tabs Open, Protected and Closed, filters
// kept in the URL, severity and outcome chips, and bulk actions for resolvers.

import { useMutation } from "@tanstack/react-query";
import {
  CheckIcon,
  FilterIcon,
  SearchIcon,
  SearchXIcon,
  ShieldAlertIcon,
  XIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { getWsClient } from "@/api/connection";
import { useRpc } from "@/api/queries";
import type {
  AgentClass,
  FindingListItem,
  FindingState,
  Project,
  Severity,
  VerificationLevel,
} from "@/api/types";
import { AGENT_CLASS_VALUES, FINDING_SORT_VALUES, VERIFICATION_LEVEL_VALUES } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, NativeSelect } from "@/components/ui/input";
import { SEVERITIES, severityBg } from "@/components/viz/SeverityBar";
import { useDebounced } from "@/features/admin/hooks";
import { Pager, RowsSkeleton } from "@/features/admin/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { StateDialog, type StateMode } from "./dialogs";
import { useRefreshFindings } from "./hooks";
import {
  buildQuery,
  EMPTY_FILTERS,
  FINDING_TABS,
  type FindingFilters,
  type FindingTab,
  filtersFromParams,
  filtersToParams,
  hasActiveFilters,
  PER_PAGE,
  severityView,
  TAB_STATES,
} from "./logic";
import { LevelBadge, OutcomeBadge, RegressionBadge, SeverityCell, StateBadge } from "./parts";

const GRID =
  "md:grid-cols-[minmax(0,2.4fr)_minmax(0,1.3fr)_minmax(0,1.1fr)_minmax(0,1fr)_6rem] md:gap-4";

function useTabCounts(projectId: string, f: FindingFilters) {
  const q = (tab: FindingTab) =>
    buildQuery(projectId, { ...f, tab, states: [], page: 1 }, { page: 1, perPage: 1 });
  const open = useRpc("findings.list", q("open"));
  const prot = useRpc("findings.list", q("protected"));
  const closed = useRpc("findings.list", q("closed"));
  return {
    open: open.data?.total,
    protected: prot.data?.total,
    closed: closed.data?.total,
  } as Record<FindingTab, number | undefined>;
}

function FindingRow({
  project,
  f,
  selectable,
  selected,
  onToggle,
}: {
  project: Project;
  f: FindingListItem;
  selectable: boolean;
  selected: boolean;
  onToggle: () => void;
}) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const view = severityView(f);
  return (
    <li className="flex items-stretch transition-colors hover:bg-accent/40">
      {selectable ? (
        <label className="flex shrink-0 cursor-pointer items-start px-3 pt-4 sm:px-4 md:items-center md:pt-0">
          <input
            type="checkbox"
            name={`select-${f.number}`}
            checked={selected}
            onChange={onToggle}
            aria-label={t("findings.select_one", { number: f.number })}
            className="size-4 accent-primary"
          />
        </label>
      ) : null}
      <Link
        to={`/projects/${project.id}/findings/${f.number}`}
        className={cn(
          "grid min-w-0 flex-1 grid-cols-1 items-center gap-x-3 gap-y-2 py-3.5 pr-4 outline-offset-[-2px] md:pr-5",
          selectable ? "pl-0" : "pl-4 md:pl-5",
          GRID,
        )}
      >
        <div className="min-w-0">
          <p className="flex min-w-0 items-baseline gap-2">
            <span className="shrink-0 font-mono text-xs text-muted-foreground">#{f.number}</span>
            <span className="truncate text-sm font-medium text-foreground">{f.title}</span>
          </p>
          <p className="mt-0.5 truncate font-mono text-xs text-muted-foreground">
            {f.submodule_path ? `${f.submodule_path}/ · ` : ""}
            {f.file_path}
            {f.symbol ? ` · ${f.symbol}` : ""}
          </p>
          <p className="mt-0.5 text-xs text-subtle-foreground">
            {t(`findings.class.${f.agent_class}` as MessageKey)} · {f.cwe}
          </p>
        </div>
        <div>
          <SeverityCell view={view} compact />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <OutcomeBadge outcome={f.outcome} counted={f.counted} />
          <LevelBadge level={f.level} />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <StateBadge state={f.state} />
          {f.is_regression ? <RegressionBadge /> : null}
          {f.changed_since_decision ? (
            <Badge tone="info">{t("findings.changed_since_decision")}</Badge>
          ) : null}
          {f.threat_model_unapproved ? (
            <Badge tone="warn">{t("scans.threat_model_draft")}</Badge>
          ) : null}
        </div>
        <div className="text-xs text-muted-foreground md:text-right">
          <time dateTime={f.updated_at} title={formatDateTime(f.updated_at)}>
            {formatRelative(f.updated_at)}
          </time>
          {f.assignee ? <p className="truncate">{f.assignee.display_name}</p> : null}
        </div>
      </Link>
    </li>
  );
}

function SeverityChips({
  value,
  onChange,
}: {
  value: Severity[];
  onChange: (v: Severity[]) => void;
}) {
  const { t } = useI18n();
  return (
    <fieldset
      aria-label={t("findings.filter.severity")}
      className="flex min-w-0 flex-wrap items-center gap-1.5"
    >
      {[...SEVERITIES].map((s) => {
        const on = value.includes(s);
        return (
          <button
            key={s}
            type="button"
            aria-pressed={on}
            onClick={() => onChange(on ? value.filter((x) => x !== s) : [...value, s])}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[0.8125rem] font-medium transition-colors",
              on
                ? "border-primary/40 bg-primary/10 text-foreground"
                : "border-border bg-card text-muted-foreground hover:text-foreground",
            )}
          >
            <span className={cn("size-2 rounded-[3px]", severityBg[s])} aria-hidden="true" />
            {t(`project.severity.${s}` as MessageKey)}
            {on ? <CheckIcon className="size-3" aria-hidden="true" /> : null}
          </button>
        );
      })}
    </fieldset>
  );
}

export function FindingsTab({ project }: { project: Project }) {
  const { t, formatNumber } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const [params, setParams] = useSearchParams();
  const filters = filtersFromParams(params);
  const [qText, setQText] = useState(filters.q);
  const [pathText, setPathText] = useState(filters.path);
  const dq = useDebounced(qText.trim(), 300);
  const dpath = useDebounced(pathText.trim(), 300);
  const [more, setMore] = useState(() => {
    const f = filtersFromParams(params);
    return (
      f.classes.length > 0 ||
      f.levels.length > 0 ||
      f.states.length > 0 ||
      f.assigneeId !== "" ||
      f.regression ||
      f.reviewDue ||
      f.changedSinceDecision ||
      f.path !== ""
    );
  });
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [stateMode, setStateMode] = useState<StateMode | null>(null);
  const canResolve = project.my_access !== "reader";

  const update = (patch: Partial<FindingFilters>, resetPage = true) => {
    const next = { ...filters, ...patch };
    if (resetPage && !("page" in patch)) next.page = 1;
    setParams(filtersToParams(next), { replace: true });
    setSelected(new Set());
  };
  // Typed text reaches the URL after a short pause.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only the debounced text drives it
  useEffect(() => {
    if (dq !== filters.q.trim() || dpath !== filters.path.trim()) {
      setParams(filtersToParams({ ...filters, q: dq, path: dpath, page: 1 }), { replace: true });
    }
  }, [dq, dpath]);

  const members = useRpc("projects.members.list", { project_id: project.id });
  const list = useRpc("findings.list", buildQuery(project.id, filters), {
    placeholderData: (prev) => prev,
  });
  const counts = useTabCounts(project.id, filters);
  const items = list.data?.items ?? [];
  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PER_PAGE));
  const active = hasActiveFilters(filters);
  const bulkAssign = useMutation<{ ok: number; failed: number }, Error, string | null>({
    mutationFn: async (assignee) => {
      let ok = 0;
      let failed = 0;
      for (const id of selected) {
        try {
          await getWsClient().rpc("findings.assign", { id, assignee_id: assignee });
          ok += 1;
        } catch {
          failed += 1;
        }
      }
      return { ok, failed };
    },
    onSuccess: (r) => {
      refresh();
      toast(
        r.failed
          ? t("findings.bulk.partial", { ok: r.ok, failed: r.failed })
          : t("findings.assigned"),
        r.failed ? "error" : "success",
      );
      setSelected(new Set());
    },
  });

  const toggle = (id: string) =>
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  const allOnPage = items.length > 0 && items.every((i) => selected.has(i.id));
  const tabStates: FindingState[] = TAB_STATES[filters.tab];
  const clear = () => {
    setQText("");
    setPathText("");
    setParams(filtersToParams({ ...EMPTY_FILTERS, tab: filters.tab }), { replace: true });
    setSelected(new Set());
  };

  return (
    <>
      <Card className="overflow-hidden">
        <nav
          aria-label={t("findings.title")}
          className="flex gap-1 overflow-x-auto border-b border-border px-3 sm:px-4"
        >
          {FINDING_TABS.map((tab) => (
            <button
              key={tab}
              type="button"
              aria-current={filters.tab === tab ? "page" : undefined}
              onClick={() => update({ tab, states: [] })}
              className={cn(
                "relative inline-flex h-11 items-center gap-2 px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground",
                "after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full after:bg-transparent",
                filters.tab === tab && "text-foreground after:bg-primary dark:after:bg-link",
              )}
            >
              {t(`findings.tab.${tab}` as MessageKey)}
              {counts[tab] !== undefined ? (
                <span className="rounded-full bg-muted px-1.5 text-[0.6875rem] leading-[1.125rem] font-semibold text-muted-foreground tabular-nums">
                  {formatNumber(counts[tab] ?? 0)}
                </span>
              ) : null}
            </button>
          ))}
        </nav>
        {filters.tab === "unverified" ? (
          <p className="border-b border-border bg-muted/40 px-4 py-2.5 text-[0.8125rem] text-muted-foreground sm:px-5">
            {t("findings.tab.unverified_hint")}
          </p>
        ) : null}

        <div className="flex flex-col gap-3 border-b border-border px-4 py-3 sm:px-5">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <div className="relative min-w-0 flex-1">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-subtle-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                name="q"
                aria-label={t("findings.filter.search")}
                placeholder={t("findings.filter.search")}
                value={qText}
                onChange={(e) => setQText(e.target.value)}
                className="pl-9"
                autoComplete="off"
              />
            </div>
            <Button
              variant="secondary"
              aria-expanded={more}
              onClick={() => setMore((m) => !m)}
              className="shrink-0"
            >
              <FilterIcon /> {t("findings.filter.more")}
            </Button>
          </div>
          <SeverityChips
            value={filters.severities}
            onChange={(severities) => update({ severities })}
          />
          {more ? (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <NativeSelect
                aria-label={t("findings.filter.class")}
                name="class"
                value={filters.classes[0] ?? ""}
                onChange={(e) =>
                  update({ classes: e.target.value ? [e.target.value as AgentClass] : [] })
                }
              >
                <option value="">{t("findings.filter.all_classes")}</option>
                {AGENT_CLASS_VALUES.map((c) => (
                  <option key={c} value={c}>
                    {t(`findings.class.${c}` as MessageKey)}
                  </option>
                ))}
              </NativeSelect>
              <NativeSelect
                aria-label={t("findings.filter.level")}
                name="level"
                value={filters.levels[0] ?? ""}
                onChange={(e) =>
                  update({ levels: e.target.value ? [e.target.value as VerificationLevel] : [] })
                }
              >
                <option value="">{t("findings.filter.all_levels")}</option>
                {VERIFICATION_LEVEL_VALUES.filter((l) => l !== "live").map((l) => (
                  <option key={l} value={l}>
                    {t(`findings.level.${l}` as MessageKey)}
                  </option>
                ))}
              </NativeSelect>
              <NativeSelect
                aria-label={t("findings.filter.state")}
                name="state"
                value={filters.states[0] ?? ""}
                onChange={(e) =>
                  update({ states: e.target.value ? [e.target.value as FindingState] : [] })
                }
              >
                <option value="">{t("findings.filter.all_states")}</option>
                {tabStates.map((s) => (
                  <option key={s} value={s}>
                    {t(`findings.state.${s}` as MessageKey)}
                  </option>
                ))}
              </NativeSelect>
              <NativeSelect
                aria-label={t("findings.filter.assignee")}
                name="assignee"
                value={filters.assigneeId}
                onChange={(e) => update({ assigneeId: e.target.value })}
              >
                <option value="">{t("findings.filter.all_assignees")}</option>
                {(members.data ?? []).map((m) => (
                  <option key={m.user.id} value={m.user.id}>
                    {m.user.display_name}
                  </option>
                ))}
              </NativeSelect>
              <Input
                name="path"
                aria-label={t("findings.filter.path")}
                placeholder={t("findings.filter.path")}
                value={pathText}
                onChange={(e) => setPathText(e.target.value)}
                autoComplete="off"
                className="font-mono"
              />
              <NativeSelect
                aria-label={t("findings.filter.sort")}
                name="sort"
                value={filters.sort}
                onChange={(e) => update({ sort: e.target.value as FindingFilters["sort"] })}
              >
                {FINDING_SORT_VALUES.map((s) => (
                  <option key={s} value={s}>
                    {t(`findings.sort.${s}` as MessageKey)}
                  </option>
                ))}
              </NativeSelect>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 sm:col-span-2">
                {(
                  [
                    ["regression", "findings.filter.regression"],
                    ["reviewDue", "findings.filter.review_due"],
                    ["changedSinceDecision", "findings.filter.changed"],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    className="inline-flex h-10 cursor-pointer items-center gap-2 text-[0.8125rem] text-muted-foreground select-none hover:text-foreground sm:h-9"
                  >
                    <input
                      type="checkbox"
                      name={key}
                      checked={filters[key]}
                      onChange={(e) => update({ [key]: e.target.checked })}
                      className="size-4 accent-primary"
                    />
                    {t(label as MessageKey)}
                  </label>
                ))}
              </div>
            </div>
          ) : null}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[0.8125rem] text-muted-foreground tabular-nums" aria-live="polite">
              {list.data ? t("findings.count", { n: formatNumber(total) }) : "\u00a0"}
            </p>
            {active ? (
              <Button variant="ghost" size="sm" onClick={clear}>
                <XIcon /> {t("findings.filter.clear")}
              </Button>
            ) : null}
          </div>
        </div>

        {canResolve && selected.size > 0 ? (
          <div className="flex flex-wrap items-center gap-2 border-b border-border bg-primary/6 px-4 py-2.5 sm:px-5">
            <p className="mr-auto text-[0.8125rem] font-medium">
              {t("findings.bulk.selected", { n: selected.size })}
            </p>
            <div className="w-44">
              <NativeSelect
                aria-label={t("findings.bulk.assign")}
                name="bulk-assign"
                value=""
                disabled={bulkAssign.isPending}
                onChange={(e) => {
                  const v = e.target.value;
                  if (v) bulkAssign.mutate(v === "-" ? null : v);
                }}
                className="h-9 sm:h-8"
              >
                <option value="">{t("findings.bulk.assign")}</option>
                <option value="-">{t("findings.unassigned")}</option>
                {(members.data ?? []).map((m) => (
                  <option key={m.user.id} value={m.user.id}>
                    {m.user.display_name}
                  </option>
                ))}
              </NativeSelect>
            </div>
            {filters.tab !== "closed" ? (
              <>
                <Button size="sm" variant="secondary" onClick={() => setStateMode("confirmed")}>
                  {t("findings.bulk.confirm")}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setStateMode("false_positive")}
                >
                  {t("findings.bulk.false_positive")}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setStateMode("accepted_risk")}>
                  {t("findings.bulk.accept_risk")}
                </Button>
              </>
            ) : (
              <Button size="sm" variant="secondary" onClick={() => setStateMode("reopen")}>
                {t("findings.bulk.reopen")}
              </Button>
            )}
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              {t("findings.bulk.clear")}
            </Button>
          </div>
        ) : null}

        <div
          aria-hidden="true"
          className={cn(
            "hidden items-center border-b border-border bg-muted/40 py-2 text-xs font-medium text-muted-foreground md:flex",
          )}
        >
          {canResolve ? <span className="w-12 shrink-0" /> : null}
          <div className={cn("grid min-w-0 flex-1 pr-5", canResolve ? "pl-0" : "pl-5", GRID)}>
            <span>{t("findings.col_finding")}</span>
            <span>{t("findings.col_severity")}</span>
            <span>{t("findings.col_verification")}</span>
            <span>{t("findings.col_state")}</span>
            <span className="text-right">{t("findings.col_updated")}</span>
          </div>
        </div>

        {list.isPending ? (
          <RowsSkeleton />
        ) : list.isError ? (
          <ErrorState
            title={t("findings.load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : items.length === 0 ? (
          active ? (
            <EmptyState
              icon={SearchXIcon}
              title={t("findings.no_results_title")}
              text={t("findings.no_results")}
              action={
                <Button variant="secondary" onClick={clear}>
                  <XIcon /> {t("findings.filter.clear")}
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={ShieldAlertIcon}
              title={t(`findings.empty_${filters.tab}_title` as MessageKey)}
              text={t(`findings.empty_${filters.tab}_text` as MessageKey)}
            />
          )
        ) : (
          <>
            {canResolve ? (
              <label className="flex cursor-pointer items-center gap-2 border-b border-border px-4 py-2 text-[0.8125rem] text-muted-foreground select-none sm:px-5">
                <input
                  type="checkbox"
                  name="select-all"
                  checked={allOnPage}
                  onChange={() =>
                    setSelected(allOnPage ? new Set() : new Set(items.map((i) => i.id)))
                  }
                  className="size-4 accent-primary"
                />
                {t("findings.select_all")}
              </label>
            ) : null}
            <ul
              className={cn(
                "divide-y divide-border transition-opacity",
                list.isPlaceholderData && "opacity-60",
              )}
              aria-label={t("findings.title")}
            >
              {items.map((f) => (
                <FindingRow
                  key={f.id}
                  project={project}
                  f={f}
                  selectable={canResolve}
                  selected={selected.has(f.id)}
                  onToggle={() => toggle(f.id)}
                />
              ))}
            </ul>
          </>
        )}
        {list.data ? (
          <Pager page={filters.page} pages={pages} onPage={(n) => update({ page: n }, false)} />
        ) : null}
      </Card>
      {canResolve && stateMode ? (
        <StateDialog
          ids={[...selected]}
          mode={stateMode}
          open
          onOpenChange={(o) => {
            if (!o) setStateMode(null);
          }}
          onDone={() => setSelected(new Set())}
        />
      ) : null}
    </>
  );
}
