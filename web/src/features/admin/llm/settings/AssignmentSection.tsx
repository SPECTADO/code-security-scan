import { useQueryClient } from "@tanstack/react-query";
import {
  CheckIcon,
  LightbulbIcon,
  PencilIcon,
  SparklesIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type {
  AgentGroup,
  AgentGroupConfig,
  AssignmentProposal,
  LlmModel,
  LlmSettings,
  ProposalWarning,
  PutAgentConfigParams,
} from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { formatUsd } from "../../scan-settings/money";
import { GROUPS_NEEDING_TOOLS, GROUPS_WITH_ENSEMBLE } from "../logic";
import {
  applyGroups,
  changedPlaces,
  type GroupSeats,
  isOut,
  type Plan,
  planFromConfigs,
  planFromProposal,
  priceText,
  reviewable,
  type Seat,
  type Seats,
  seatCandidates,
  setSeat,
} from "./logic";
import { ErrorNote } from "./parts";

const SEAT_LABELS = ["llmx.seat_primary", "llmx.seat_backup1", "llmx.seat_backup2"] as const;

const WARNING_KEY: Record<ProposalWarning, MessageKey> = {
  no_candidate: "llmx.warn_no_candidate",
  one_backup: "llmx.warn_one_backup",
  no_backup: "llmx.warn_no_backup",
  backups_same_provider: "llmx.warn_same_provider",
  same_family_as_hunters: "llmx.warn_same_family",
  unpriced_ignored: "llmx.warn_unpriced",
  referee_failed_rule_used: "llmx.warn_referee_failed",
  nothing_probed: "llmx.warn_nothing_probed",
};

function SeatCell({
  group,
  index,
  seat,
  was,
  showDiff,
  models,
  connectorNames,
  busy,
  onPick,
}: {
  group: AgentGroup;
  index: number;
  seat: Seat | null;
  was: Seat | null;
  showDiff: boolean;
  models: readonly LlmModel[];
  connectorNames: ReadonlyMap<string, string>;
  busy: boolean;
  onPick: (modelId: string | null) => void;
}) {
  const { t, locale } = useI18n();
  const [editing, setEditing] = useState(false);
  const byId = new Map(models.map((m) => [m.id, m]));
  const model = seat ? byId.get(seat.modelId) : undefined;
  const wasModel = was ? byId.get(was.modelId) : undefined;
  const changed = showDiff && (seat?.modelId ?? null) !== (was?.modelId ?? null);
  const seatLabel = t(SEAT_LABELS[index] as MessageKey);
  const label = t("llmx.seat_edit", {
    seat: seatLabel,
    group: t(`scans.group.${group}` as MessageKey),
  });
  const price = model ? priceText(model, (n) => formatUsd(n, locale), t("llmx.seat_free")) : null;
  const options = useMemo(() => {
    const list = seatCandidates(group, models);
    return model && !list.some((m) => m.id === model.id) ? [model, ...list] : list;
  }, [group, models, model]);
  return (
    <div
      data-testid={`seat-${group}-${index}`}
      data-changed={changed ? "true" : undefined}
      className={cn(
        "flex min-w-0 flex-col gap-1 rounded-lg border px-3 py-2.5",
        seat ? "border-border bg-card" : "border-dashed border-border-strong/60 bg-muted/30",
        changed && "border-primary/60 bg-primary/6 ring-2 ring-primary/20",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[0.6875rem] font-medium tracking-wide text-muted-foreground uppercase xl:hidden">
          {seatLabel}
        </span>
        <span className="hidden xl:block" />
        <div className="flex items-center gap-1.5">
          {changed ? <Badge tone="accent">{t("llmx.prop_changed")}</Badge> : null}
          {busy ? <Spinner /> : null}
          <button
            type="button"
            aria-label={label}
            aria-expanded={editing}
            disabled={busy}
            onClick={() => setEditing((v) => !v)}
            className="inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground disabled:opacity-50"
          >
            <PencilIcon className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>
      {model && seat ? (
        <>
          <p className="font-mono text-[0.8125rem] leading-5 font-medium break-all">
            {model.model_name}
          </p>
          <p className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted-foreground">
            <span>{connectorNames.get(model.connector_id) ?? ""}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {model.evaluation.score !== null
                ? t("llmx.seat_score", { n: model.evaluation.score })
                : t("llmx.seat_unscored")}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{price ?? t("llmx.price_missing")}</span>
            {isOut(model) ? <Badge tone="error">{t("llmx.seat_out")}</Badge> : null}
          </p>
          {seat.reason ? (
            <p className="text-xs text-foreground/80 italic">
              {t(`llmx.reason_${seat.reason}` as MessageKey)}
            </p>
          ) : null}
        </>
      ) : (
        <p className="py-1 text-[0.8125rem] text-muted-foreground">
          {seat ? t("llmx.seat_unknown") : t("llmx.seat_empty")}
        </p>
      )}
      {changed ? (
        <p className="text-xs text-muted-foreground">
          {wasModel ? t("llmx.prop_was", { name: wasModel.model_name }) : t("llmx.prop_was_empty")}
        </p>
      ) : null}
      {editing ? (
        <NativeSelect
          aria-label={label}
          value={seat?.modelId ?? ""}
          onChange={(e) => {
            onPick(e.target.value === "" ? null : e.target.value);
            setEditing(false);
          }}
          className="mt-1 h-9 text-[0.8125rem]"
        >
          {index === 0 && !seat ? <option value="">{t("llmx.seat_choose")}</option> : null}
          {index > 0 ? <option value="">{t("llmx.seat_clear")}</option> : null}
          {options.map((m) => (
            <option key={m.id} value={m.id}>
              {m.model_name}
              {m.evaluation.score !== null
                ? ` (${m.evaluation.score})`
                : ` (${t("llmx.seat_unscored")})`}
              {isOut(m) ? ` - ${t("llmx.seat_out")}` : ""}
            </option>
          ))}
        </NativeSelect>
      ) : null}
    </div>
  );
}

function GroupRow({
  row,
  was,
  showDiff,
  models,
  connectorNames,
  busyIndex,
  onSeats,
}: {
  row: GroupSeats;
  was: GroupSeats | undefined;
  showDiff: boolean;
  models: readonly LlmModel[];
  connectorNames: ReadonlyMap<string, string>;
  busyIndex: boolean;
  onSeats: (seats: Seats) => void;
}) {
  const { t } = useI18n();
  return (
    <li
      data-testid={`group-${row.group}`}
      className="grid gap-3 px-4 py-4 sm:px-5 xl:grid-cols-[11rem_repeat(3,minmax(0,1fr))] xl:gap-x-4"
    >
      <div className="min-w-0">
        <h4 className="text-sm font-semibold">{t(`scans.group.${row.group}` as MessageKey)}</h4>
        {GROUPS_NEEDING_TOOLS.has(row.group) ? (
          <p className="text-xs text-muted-foreground">{t("llmx.group_need_tools")}</p>
        ) : null}
        {row.kept && showDiff ? (
          <p className="mt-1 text-xs text-muted-foreground">{t("llmx.group_kept")}</p>
        ) : null}
      </div>
      {[0, 1, 2].map((i) => (
        <SeatCell
          key={i}
          group={row.group}
          index={i}
          seat={row.seats[i] ?? null}
          was={was?.seats[i] ?? null}
          showDiff={showDiff && !row.kept}
          models={models}
          connectorNames={connectorNames}
          busy={busyIndex}
          onPick={(id) => onSeats(setSeat(row.seats, i, id))}
        />
      ))}
      {row.warnings.length > 0 ? (
        <ul className="flex flex-wrap gap-2 xl:col-start-2 xl:col-end-5">
          {row.warnings.map((w) => (
            <li key={w}>
              <Badge tone="warn">
                <TriangleAlertIcon aria-hidden="true" />
                {t(WARNING_KEY[w])}
              </Badge>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function configPut(
  cfg: AgentGroupConfig | undefined,
  group: AgentGroup,
  seats: Seats,
): PutAgentConfigParams {
  return {
    agent_group: group,
    primary_model_id: seats[0]?.modelId ?? "",
    backup_model_ids: [seats[1]?.modelId, seats[2]?.modelId].filter(
      (x): x is string => x !== undefined,
    ),
    ...(GROUPS_WITH_ENSEMBLE.has(group)
      ? { ensemble_models: (cfg?.ensemble_models ?? []).map((m) => m.id) }
      : {}),
    max_iterations: cfg?.max_iterations ?? null,
    max_output_tokens: cfg?.max_output_tokens ?? null,
  };
}

/** Section 3: primary and two backups per group, the proposal and its review (§ 34.13). */
export function AssignmentSection({
  models,
  connectorNames,
  settings,
}: {
  models: readonly LlmModel[];
  connectorNames: ReadonlyMap<string, string>;
  settings: LlmSettings | undefined;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const configs = useRpc("agent_configs.get", undefined);
  // The proposal the admin asked for; else the better one the worker wrote; else the newest.
  const [activeId, setActiveId] = useState<string | null>(null);
  const [dismissed, setDismissed] = useState<ReadonlySet<string>>(new Set());
  const [reviewing, setReviewing] = useState(false);
  const [draft, setDraft] = useState<Plan | null>(null);
  const [editingGroup, setEditingGroup] = useState<AgentGroup | null>(null);

  const wanted = activeId ?? settings?.better_proposal_id ?? undefined;
  const proposalQ = useRpc("llm_assignment.get", wanted ? { proposal_id: wanted } : {}, {
    refetchInterval: (q) => {
      const s = q.state.data?.proposal?.status;
      return s === "queued" || s === "running" ? 2000 : false;
    },
  });
  const proposal: AssignmentProposal | null =
    proposalQ.data?.proposal && !dismissed.has(proposalQ.data.proposal.id)
      ? proposalQ.data.proposal
      : null;

  const current: Plan = useMemo(() => planFromConfigs(configs.data?.global ?? []), [configs.data]);
  const proposed: Plan | null = useMemo(
    () => (reviewable(proposal) ? planFromProposal(proposal, current) : null),
    [proposal, current],
  );
  // A new proposal starts from its own seats.
  const proposalId = proposal?.id;
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset the draft when another proposal shows
  useEffect(() => setDraft(null), [proposalId]);
  const plan = reviewing && proposed ? (draft ?? proposed) : current;
  const n = proposed ? changedPlaces(current, draft ?? proposed) : 0;

  const refresh = () => {
    for (const k of ["agent_configs.get", "llm_assignment.get", "llm_settings.get"])
      void qc.invalidateQueries({ queryKey: [k] });
  };
  const propose = useRpcMutation("llm_assignment.propose", {
    onSuccess: (p) => {
      setActiveId(p.id);
      setReviewing(false);
      refresh();
    },
  });
  const apply = useRpcMutation("llm_assignment.apply", {
    onSuccess: () => {
      setReviewing(false);
      setDraft(null);
      setActiveId(null);
      refresh();
      toast(t("llmx.prop_applied"));
    },
  });
  const put = useRpcMutation("agent_configs.put", {
    onSuccess: () => refresh(),
    onSettled: () => setEditingGroup(null),
  });

  const setSeats = (group: AgentGroup, seats: Seats) => {
    if (reviewing && proposed) {
      const base = draft ?? proposed;
      setDraft(base.map((r) => (r.group === group ? { ...r, seats, kept: false } : r)));
      return;
    }
    if (!seats[0]) return;
    setEditingGroup(group);
    put.mutate(
      configPut(
        configs.data?.global.find((c) => c.agent_group === group),
        group,
        seats,
      ),
    );
  };

  const refereeReady =
    settings?.decision_model.model != null && settings.decision_model.health?.state === "healthy";
  const running = proposal?.status === "queued" || proposal?.status === "running";
  const failed = proposal?.status === "failed";
  const empty = current.every((g) => g.seats[0] === null);

  const discard = () => {
    if (proposal) setDismissed((d) => new Set(d).add(proposal.id));
    setReviewing(false);
    setDraft(null);
    setActiveId(null);
  };

  return (
    <Card data-testid="llmx-assignment" className="overflow-hidden">
      <CardHeader className="flex-col sm:flex-row sm:items-start">
        <div className="min-w-0">
          <CardTitle>{t("llmx.asg_title")}</CardTitle>
          <CardDescription>{t("llmx.asg_text")}</CardDescription>
        </div>
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:justify-end">
          <Button
            variant="secondary"
            disabled={propose.isPending || running}
            aria-busy={propose.isPending}
            onClick={() => propose.mutate({ use_referee: false })}
          >
            {propose.isPending && !propose.variables?.use_referee ? (
              <Spinner />
            ) : (
              <SparklesIcon aria-hidden="true" />
            )}
            {t("llmx.asg_propose")}
          </Button>
          <Button
            variant="secondary"
            disabled={!refereeReady || propose.isPending || running}
            title={refereeReady ? undefined : t("llmx.asg_referee_off")}
            onClick={() => propose.mutate({ use_referee: true })}
          >
            {t("llmx.asg_propose_referee")}
          </Button>
        </div>
      </CardHeader>
      <div className="flex flex-col gap-3 px-5 pb-4 empty:hidden">
        <ErrorNote error={propose.error ?? apply.error ?? put.error} />
        {running ? (
          <Alert tone="info">
            <span className="flex items-center gap-2" role="status">
              <Spinner /> {t("llmx.prop_running")}
            </span>
          </Alert>
        ) : null}
        {failed ? (
          <Alert tone="error">
            {t("llmx.prop_failed")}
            {proposal?.error ? (
              <span className="mt-1 block font-mono text-xs whitespace-pre-wrap">
                {proposal.error}
              </span>
            ) : null}
          </Alert>
        ) : null}
        {proposal?.legacy && proposal.status === "ready" ? (
          <Alert tone="warn">{t("llmx.prop_legacy")}</Alert>
        ) : null}
        {proposed && !reviewing && n === 0 ? (
          <Alert tone="info">
            <span className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              {t("llmx.prop_same")}
              <Button size="sm" variant="secondary" onClick={discard}>
                {t("llmx.prop_dismiss")}
              </Button>
            </span>
          </Alert>
        ) : null}
        {proposed && !reviewing && n > 0 ? (
          <Alert tone="info">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
              <div className="min-w-0">
                <p className="flex items-center gap-1.5 font-medium text-foreground">
                  <LightbulbIcon className="size-3.5" aria-hidden="true" />
                  {proposal?.origin === "auto"
                    ? t("llmx.prop_banner_title")
                    : t("llmx.prop_ready_title")}
                </p>
                <p>
                  {t("llmx.prop_banner_text", { n })}
                  {proposal && proposal.cost_spent_micros > 0
                    ? ` ${t("llmx.prop_cost", { amount: formatUsd(proposal.cost_spent_micros, locale) })}`
                    : ""}
                </p>
              </div>
              <Button size="sm" className="shrink-0 self-start" onClick={() => setReviewing(true)}>
                {t("llmx.prop_review")}
              </Button>
            </div>
          </Alert>
        ) : null}
        {proposed && reviewing ? (
          <div className="flex flex-col gap-3 rounded-lg border border-primary/40 bg-primary/6 px-3.5 py-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="text-sm font-semibold">{t("llmx.prop_mode_title")}</p>
              <p className="text-[0.8125rem] text-muted-foreground">{t("llmx.prop_mode_text")}</p>
              {proposal?.method_applied === "referee" && proposal.referee_model ? (
                <p className="text-[0.8125rem] text-muted-foreground">
                  {t("llmx.prop_referee", { name: proposal.referee_model.model_name })}
                </p>
              ) : null}
            </div>
            <div className="flex shrink-0 flex-col gap-2 sm:flex-row">
              <Button variant="secondary" onClick={discard}>
                {t("llmx.prop_discard")}
              </Button>
              <Button
                disabled={apply.isPending}
                aria-busy={apply.isPending}
                onClick={() =>
                  proposal && apply.mutate({ proposal_id: proposal.id, groups: applyGroups(plan) })
                }
              >
                {apply.isPending ? <Spinner /> : <CheckIcon aria-hidden="true" />}
                {t("llmx.prop_confirm")}
              </Button>
            </div>
          </div>
        ) : null}
      </div>
      <div
        aria-hidden="true"
        className="hidden border-y border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground xl:grid xl:grid-cols-[11rem_repeat(3,minmax(0,1fr))] xl:gap-x-4"
      >
        <span />
        {SEAT_LABELS.map((k) => (
          <span key={k}>{t(k)}</span>
        ))}
      </div>
      {configs.isPending ? (
        <div aria-hidden="true" className="flex flex-col gap-3 px-5 pb-5">
          <Skeleton className="h-20" />
          <Skeleton className="h-20" />
        </div>
      ) : configs.isError ? (
        <ErrorState
          title={t("llmx.asg_load_error")}
          error={configs.error}
          onRetry={() => void configs.refetch()}
        />
      ) : (
        <>
          {empty && !reviewing ? (
            <p className="border-t border-border px-5 py-3 text-[0.8125rem] text-muted-foreground">
              {t("llmx.asg_empty")}
            </p>
          ) : null}
          <ul
            aria-label={t("llmx.asg_list")}
            className="divide-y divide-border border-t border-border xl:border-t-0"
          >
            {plan.map((row) => (
              <GroupRow
                key={row.group}
                row={row}
                was={current.find((c) => c.group === row.group)}
                showDiff={reviewing && proposed !== null}
                models={models}
                connectorNames={connectorNames}
                busyIndex={put.isPending && editingGroup === row.group}
                onSeats={(s) => setSeats(row.group, s)}
              />
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}
