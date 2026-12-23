// What a scan says about its models (docs/design/stage2.md § 34.17, ADR 0049): which model was
// switched for which, why (error class and HTTP status, never provider text), and the share of
// the work each model did. Members see names, roles, classes and times only.

import { InfoIcon, TriangleAlertIcon } from "lucide-react";
import { Link } from "react-router";
import { useRpc } from "@/api/queries";
import type { ModelRole, ModelSwitch, Scan, UsageRole } from "@/api/types";
import { useMe } from "@/app/session";
import { Alert } from "@/components/ui/alert";
import { type MessageKey, useI18n } from "@/i18n";
import { errorClassKey, isHardRefusal } from "@/lib/llmErrors";

const ROLE_KEY: Record<ModelRole | UsageRole, MessageKey> = {
  primary: "llmx.role_primary",
  backup_1: "llmx.role_backup_1",
  backup_2: "llmx.role_backup_2",
  ensemble: "llmx.role_ensemble",
  other: "llmx.role_other",
};

export const roleKey = (r: ModelRole | UsageRole): MessageKey => ROLE_KEY[r];

function useSwitchText() {
  const { t, formatDate } = useI18n();
  const time = (iso: string) => formatDate(iso, { hour: "2-digit", minute: "2-digit" });
  const group = (s: ModelSwitch) => t(`scans.group.${s.agent_group}` as MessageKey);
  const none = "?";
  /** The line of one event: what happened. */
  const line = (s: ModelSwitch): string => {
    switch (s.kind) {
      case "switched":
        return t("llmx.sw_switched", {
          group: group(s),
          from: s.from_model_name ?? none,
          to: s.to_model_name ?? none,
          role: s.to_role ? t(roleKey(s.to_role)) : none,
        });
      case "restored":
        return t("llmx.sw_restored", {
          group: group(s),
          model: s.to_model_name ?? s.from_model_name ?? none,
        });
      case "group_exhausted":
        return t("llmx.sw_exhausted", { group: group(s) });
      case "decision_fixed_rule":
        return t("llmx.sw_fixed_rule");
    }
  };
  /** The reason of a switch: class and status of the failure, the time it is out until. */
  const why = (s: ModelSwitch): string | null => {
    if (s.kind !== "switched" && s.kind !== "group_exhausted") return null;
    const parts: string[] = [];
    if (s.error_class) {
      const status = s.http_status !== null ? t("llmx.sw_status", { status: s.http_status }) : "";
      parts.push(
        t(isHardRefusal(s.error_class) ? "llmx.sw_why_hard" : "llmx.sw_why_soft", {
          model: s.from_model_name ?? none,
          class: t(errorClassKey(s.error_class)),
          status,
        }),
      );
    }
    if (s.cause === "connector") parts.push(t("llmx.sw_cause_connector"));
    if (s.out_until) parts.push(t("llmx.sw_until", { time: time(s.out_until) }));
    return parts.length > 0 ? parts.join(" ") : null;
  };
  return { time, line, why };
}

/** Why a queued scan has not started: its provider works for another scan or an evaluation. */
export function LlmWaitNotice({ scan }: { scan: Pick<Scan, "llm_wait" | "status"> }) {
  const { t } = useI18n();
  const wait = scan.status === "queued" ? scan.llm_wait : null;
  const projects = useRpc("projects.list", { per_page: 200 }, { enabled: wait !== null });
  if (!wait) return null;
  const name = projects.data?.items.find((p) => p.id === wait.project_id)?.name;
  return (
    <Alert tone="info">
      {wait.waits_for === "evaluation"
        ? t("llma.scan_waits_evaluation")
        : name
          ? t("llma.scan_waits_scan", { name })
          : t("llma.scan_waits_other")}
    </Alert>
  );
}

/** Neutral notice: a switch is not an error, but results can differ; a dead end is a warning. */
export function ModelSwitchesNotice({ scan }: { scan: Pick<Scan, "model_switches"> }) {
  const { t } = useI18n();
  const me = useMe();
  const text = useSwitchText();
  const events = scan.model_switches;
  if (events.length === 0) return null;
  const exhausted = events.some((e) => e.kind === "group_exhausted");
  const Icon = exhausted ? TriangleAlertIcon : InfoIcon;
  return (
    <section
      data-testid="model-switches"
      className="rounded-lg border border-border bg-muted/40 px-3 py-2.5 text-[0.8125rem] leading-5"
    >
      <div className="flex gap-2.5">
        <Icon
          className={`mt-0.5 size-4 shrink-0 ${exhausted ? "text-state-warn" : "text-muted-foreground"}`}
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1">
          <p className="font-medium text-foreground">{t("llmx.sw_title")}</p>
          <p className="text-muted-foreground">{t("llmx.sw_text")}</p>
          <ul aria-label={t("llmx.sw_list")} className="mt-1 divide-y divide-border">
            {events.map((e) => {
              const why = text.why(e);
              return (
                <li
                  key={`${e.at}:${e.agent_group}:${e.kind}:${e.from_model_id ?? ""}:${e.to_model_id ?? ""}`}
                  className="grid gap-x-3 gap-y-0.5 py-2 sm:grid-cols-[4.5rem_minmax(0,1fr)]"
                >
                  <time dateTime={e.at} className="text-muted-foreground tabular-nums">
                    {text.time(e.at)}
                  </time>
                  <div className="min-w-0">
                    <p className="font-medium break-words">{text.line(e)}</p>
                    {why ? <p className="text-muted-foreground">{why}</p> : null}
                  </div>
                </li>
              );
            })}
          </ul>
          {me.user.role === "admin" ? (
            <Link to="/admin/llm" className="mt-1 inline-block text-link hover:underline">
              {t("llmx.sw_admin")}
            </Link>
          ) : null}
        </div>
      </div>
    </section>
  );
}
