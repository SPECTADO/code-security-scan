import { useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, PlusIcon, XIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { AgentGroup, AgentGroupConfig } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { describedBy, Field } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { FormError } from "@/features/auth/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { serverFieldErrors } from "../scan-settings/reasons";
import {
  buildPutConfig,
  chainOf,
  criticSharesFamily,
  draftEqual,
  draftOf,
  GROUPS_NEEDING_TOOLS,
  GROUPS_WITH_ENSEMBLE,
  type GroupDraft,
  groupWarnings,
  type ModelOption,
  moveItem,
  optionFromRef,
  validateDraft,
} from "./logic";

/** An ordered list of models with up/down buttons (keyboard accessible) and an "add" picker. */
export function ModelList({
  id,
  label,
  ids,
  onChange,
  options,
  available,
  requireTools,
}: {
  id: string;
  label: string;
  ids: string[];
  onChange: (ids: string[]) => void;
  options: ReadonlyMap<string, ModelOption>;
  available: readonly ModelOption[];
  requireTools: boolean;
}) {
  const { t } = useI18n();
  const [pick, setPick] = useState("");
  const addable = available.filter((m) => !ids.includes(m.id));
  return (
    <div className="flex flex-col gap-2">
      <ol
        aria-label={label}
        className="flex flex-col divide-y divide-border rounded-lg border border-border bg-card"
      >
        {ids.length === 0 ? (
          <li className="px-3 py-2.5 text-[0.8125rem] text-muted-foreground">
            {t("llm.list_empty")}
          </li>
        ) : null}
        {ids.map((mid, i) => {
          const m = options.get(mid);
          const name = m?.display_name ?? mid;
          return (
            <li key={mid} className="flex items-center gap-2 px-3 py-2">
              <span className="w-5 shrink-0 text-xs text-subtle-foreground tabular-nums">
                {i + 1}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium">{name}</span>
                <span className="block truncate text-xs text-muted-foreground">
                  {m?.connector_name ?? ""}
                </span>
              </span>
              <Button
                variant="ghost"
                size="icon-sm"
                className="size-9 sm:size-8"
                disabled={i === 0}
                onClick={() => onChange(moveItem(ids, i, -1))}
                aria-label={t("llm.move_up", { name })}
              >
                <ArrowUpIcon />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                className="size-9 sm:size-8"
                disabled={i === ids.length - 1}
                onClick={() => onChange(moveItem(ids, i, 1))}
                aria-label={t("llm.move_down", { name })}
              >
                <ArrowDownIcon />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                className="size-9 sm:size-8"
                onClick={() => onChange(ids.filter((x) => x !== mid))}
                aria-label={t("llm.remove_from_list", { name })}
              >
                <XIcon />
              </Button>
            </li>
          );
        })}
      </ol>
      <div className="flex gap-2">
        <div className="min-w-0 flex-1">
          <NativeSelect
            id={`${id}-add`}
            aria-label={t("llm.add_to_list", { list: label })}
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            disabled={addable.length === 0}
          >
            <option value="">
              {addable.length === 0 ? t("llm.no_more_models") : t("llm.pick_model")}
            </option>
            {addable.map((m) => (
              <option key={m.id} value={m.id} disabled={requireTools && !m.supports_tools}>
                {m.connector_name} · {m.display_name}
                {requireTools && !m.supports_tools ? ` (${t("llm.no_tools_suffix")})` : ""}
                {!m.enabled || !m.connector_enabled ? ` (${t("llm.disabled")})` : ""}
              </option>
            ))}
          </NativeSelect>
        </div>
        <Button
          variant="secondary"
          disabled={!pick}
          onClick={() => {
            onChange([...ids, pick]);
            setPick("");
          }}
        >
          <PlusIcon /> {t("llm.add")}
        </Button>
      </div>
    </div>
  );
}

function WarningText({ w }: { w: ReturnType<typeof groupWarnings>[number] }) {
  const { t } = useI18n();
  switch (w.code) {
    case "empty":
      return <>{t("llm.warn_empty")}</>;
    case "no_tools":
      return <>{t("llm.warn_no_tools", { model: w.model })}</>;
    case "disabled":
      return <>{t("llm.warn_disabled", { model: w.model })}</>;
    case "unpriced":
      return <>{t("llm.warn_unpriced", { model: w.model })}</>;
    case "critic_same_family":
      return <>{t("llm.warn_critic_family")}</>;
  }
}

/**
 * Editor of one group's configuration: global (`projectId` absent) or a project override. Owns its
 * draft and its save call; the API validates models and capabilities again.
 */
export function GroupEditor({
  group,
  config,
  options,
  projectId,
  peer,
  idPrefix,
  onSaved,
  saveLabel,
  startFrom,
}: {
  group: AgentGroup;
  /** The stored configuration (or the one to start from); `undefined` = none yet. */
  config: AgentGroupConfig | undefined;
  options: ReadonlyMap<string, ModelOption>;
  projectId?: string;
  /** Saved draft of the Hunters (for the Critic) or the Critic (for the Hunters). */
  peer?: GroupDraft | undefined;
  idPrefix: string;
  onSaved?: () => void;
  saveLabel?: string;
  /** A new project override starts from this configuration (the global one) and is saveable as is. */
  startFrom?: AgentGroupConfig | undefined;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const saved = useMemo(() => draftOf(config), [config]);
  const [draft, setDraft] = useState<GroupDraft>(() => (config ? saved : draftOf(startFrom)));
  // A refetch (an event, another admin) replaces the draft only when nothing was edited here.
  const [base, setBase] = useState(saved);
  if (saved !== base) {
    setBase(saved);
    if (draftEqual(draft, base)) setDraft(saved);
  }
  const dirty = (!config && startFrom !== undefined) || !draftEqual(draft, saved);
  const local = validateDraft(draft);

  const put = useRpcMutation("agent_configs.put", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["agent_configs.get"] });
      toast(t("llm.group_saved", { group: t(`llm.group_${group}` as MessageKey) }));
      onSaved?.();
    },
  });
  const server = serverFieldErrors(t, put.error);
  const [touched, setTouched] = useState(false);
  const set = <K extends keyof GroupDraft>(k: K, v: GroupDraft[K]) =>
    setDraft((d) => ({ ...d, [k]: v }));

  const all = useMemo(() => [...options.values()], [options]);
  const withRefs = useMemo(() => {
    const m = new Map(options);
    for (const r of [...(config ? chainOf(config) : []), ...(config?.ensemble_models ?? [])])
      if (!m.has(r.id)) m.set(r.id, optionFromRef(r));
    return m;
  }, [options, config]);
  const warnings = groupWarnings(group, draft, withRefs);
  if (
    peer &&
    (group === "critic"
      ? criticSharesFamily(peer, draft, withRefs)
      : group === "hunters" && criticSharesFamily(draft, peer, withRefs))
  )
    warnings.push({ code: "critic_same_family" });
  const requireTools = GROUPS_NEEDING_TOOLS.has(group);
  const ensemble = GROUPS_WITH_ENSEMBLE.has(group);
  const rangeErr = touched ? local : {};

  return (
    <form
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        setTouched(true);
        if (Object.keys(local).length > 0) return;
        put.mutate(buildPutConfig(group, draft, projectId));
      }}
      className="flex flex-col gap-4"
    >
      {put.error && Object.keys(server).length === 0 ? <FormError error={put.error} /> : null}
      {server.fallback_models || server.ensemble_models ? (
        <Alert tone="error">{server.fallback_models ?? server.ensemble_models}</Alert>
      ) : null}
      <div className="flex flex-col gap-1.5">
        <p className="text-sm font-medium" id={`${idPrefix}-fb-label`}>
          {t("llm.fallback_list")}
        </p>
        <p className="text-[0.8125rem] text-muted-foreground">{t("llm.fallback_list_help")}</p>
        <ModelList
          id={`${idPrefix}-fb`}
          label={t("llm.fallback_list")}
          ids={draft.fallback}
          onChange={(v) => set("fallback", v)}
          options={withRefs}
          available={all}
          requireTools={requireTools}
        />
      </div>
      {ensemble ? (
        <div className="flex flex-col gap-1.5">
          <p className="text-sm font-medium">{t("llm.ensemble_list")}</p>
          <p className="text-[0.8125rem] text-muted-foreground">{t("llm.ensemble_list_help")}</p>
          <ModelList
            id={`${idPrefix}-en`}
            label={t("llm.ensemble_list")}
            ids={draft.ensemble}
            onChange={(v) => set("ensemble", v)}
            options={withRefs}
            available={all}
            requireTools={requireTools}
          />
        </div>
      ) : null}
      <div className="grid gap-4 sm:grid-cols-2">
        <Field
          id={`${idPrefix}-iter`}
          label={t("llm.max_iterations")}
          help={t("llm.max_iterations_help")}
          error={rangeErr.max_iterations ? t("llm.range_error") : server.max_iterations}
        >
          <Input
            id={`${idPrefix}-iter`}
            name="max_iterations"
            inputMode="numeric"
            autoComplete="off"
            value={draft.max_iterations}
            onChange={(e) => set("max_iterations", e.target.value)}
            aria-describedby={describedBy(`${idPrefix}-iter`, undefined, true)}
          />
        </Field>
        <Field
          id={`${idPrefix}-out`}
          label={t("llm.group_max_output")}
          optionalLabel={t("common.optional")}
          help={t("llm.group_max_output_help")}
          error={
            rangeErr.max_output_tokens ? t("reasons.invalid_format") : server.max_output_tokens
          }
        >
          <Input
            id={`${idPrefix}-out`}
            name="max_output_tokens"
            inputMode="numeric"
            autoComplete="off"
            value={draft.max_output_tokens}
            onChange={(e) => set("max_output_tokens", e.target.value)}
          />
        </Field>
      </div>
      {group === "decision" ? (
        <Field
          id={`${idPrefix}-engine`}
          label={t("llm.decision_engine")}
          help={t("llm.decision_engine_help")}
        >
          <NativeSelect
            id={`${idPrefix}-engine`}
            value={draft.decision_engine}
            onChange={(e) =>
              set("decision_engine", e.target.value as GroupDraft["decision_engine"])
            }
          >
            <option value="">{t("llm.engine_auto")}</option>
            <option value="systemone">{t("llm.engine_systemone")}</option>
            <option value="structured_llm">{t("llm.engine_structured_llm")}</option>
          </NativeSelect>
        </Field>
      ) : null}
      {group === "critic" ? <Alert tone="info">{t("llm.critic_recommendation")}</Alert> : null}
      {group === "decision" ? <Alert tone="info">{t("llm.decision_licence_notice")}</Alert> : null}
      {warnings.length > 0 ? (
        <ul className="flex flex-col gap-2" aria-label={t("llm.warnings")}>
          {warnings.map((w, i) => (
            <li key={`${w.code}-${"model" in w ? w.model : i}`}>
              <Alert tone="warn">
                <WarningText w={w} />
              </Alert>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="flex items-center justify-end gap-2">
        {dirty ? (
          <Button variant="ghost" onClick={() => setDraft(config ? saved : draftOf(startFrom))}>
            {t("llm.discard")}
          </Button>
        ) : null}
        <Button type="submit" disabled={!dirty || put.isPending} aria-busy={put.isPending}>
          {put.isPending ? <Spinner /> : null}
          {saveLabel ?? t("common.save")}
        </Button>
      </div>
    </form>
  );
}
