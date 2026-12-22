import {
  CircleAlertIcon,
  CircleCheckIcon,
  DownloadCloudIcon,
  HistoryIcon,
  ListRestartIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlayIcon,
  PowerIcon,
  PowerOffIcon,
  RotateCcwIcon,
  RotateCwIcon,
  Trash2Icon,
} from "lucide-react";
import type { ReactNode } from "react";
import type { LlmConnector } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { Spinner } from "@/components/feedback/Spinner";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { type MessageKey, useI18n } from "@/i18n";
import { errorClassKey } from "@/lib/llmErrors";
import { hostOf, isOpenRouter } from "../logic";
import {
  type AffectedSlot,
  isProjectOverrideConflict,
  lowerFirst,
  type ProviderStatus,
  providerStatus,
  resetMethod,
} from "./logic";
import { TestResult } from "./ProviderParts";
import { ErrorNote, useHealthText } from "./parts";

const TONE: Record<ProviderStatus, "ok" | "warn" | "error" | "info" | "neutral"> = {
  ok: "ok",
  recovered: "warn",
  out_credit: "error",
  out_auth: "error",
  out_other: "error",
  out_temporary: "error",
  trial: "info",
  test_failed: "warn",
  disabled: "neutral",
};

export function StatusBadge({ status }: { status: ProviderStatus }) {
  const { t } = useI18n();
  const icon =
    status === "ok" ? (
      <CircleCheckIcon aria-hidden="true" />
    ) : status === "trial" ? (
      <RotateCwIcon aria-hidden="true" />
    ) : status === "disabled" ? (
      <PowerOffIcon aria-hidden="true" />
    ) : status === "recovered" ? (
      <HistoryIcon aria-hidden="true" />
    ) : (
      <CircleAlertIcon aria-hidden="true" />
    );
  return (
    <Badge tone={TONE[status]}>
      {icon}
      {t(`llmx.ps_${status}` as MessageKey)}
    </Badge>
  );
}

/** A small box: name, kind and address, number of models, state. Errors only get a label. */
export function ProviderBox({
  c,
  modelCount,
  onDetails,
  onTest,
  onEdit,
  onDelete,
  onToggle,
  onList,
  onImportPrices,
  testing,
}: {
  c: LlmConnector;
  testing: boolean;
  modelCount: number;
  onDetails: () => void;
  onTest: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onToggle: () => void;
  onList: () => void;
  onImportPrices: () => void;
}) {
  const { t, formatRelative } = useI18n();
  const status = providerStatus(c);
  const out = status.startsWith("out_");
  return (
    <Card
      data-testid={`provider-${c.id}`}
      data-status={status}
      className="flex h-full flex-col gap-2.5 p-3.5"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h4 className="truncate text-sm font-semibold">{c.name}</h4>
          <p className="truncate text-xs text-muted-foreground">{t(`llm.kind_${c.kind}`)}</p>
          <p className="truncate font-mono text-xs text-muted-foreground" title={c.base_url}>
            {hostOf(c.base_url)}
          </p>
        </div>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              className="-mt-1 -mr-1.5 size-8 shrink-0"
              aria-label={t("llm.connector_actions", { name: c.name })}
            >
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={onTest}>
              <PlayIcon /> {t("llm.test")}
            </DropdownMenuItem>
            {c.kind !== "systemone" ? (
              <DropdownMenuItem onSelect={onList}>
                <ListRestartIcon /> {t("llmx.prov_list")}
              </DropdownMenuItem>
            ) : null}
            {isOpenRouter(c) ? (
              <DropdownMenuItem onSelect={onImportPrices}>
                <DownloadCloudIcon /> {t("llm.import_prices")}
              </DropdownMenuItem>
            ) : null}
            <DropdownMenuItem onSelect={onEdit}>
              <PencilIcon /> {t("llm.edit")}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={onToggle}>
              {c.enabled ? <PowerOffIcon /> : <PowerIcon />}
              {c.enabled ? t("llmx.ps_disable") : t("llmx.ps_enable")}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={onDelete}>
              <Trash2Icon /> {t("common.delete")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <div className="mt-auto flex flex-wrap items-center gap-x-2 gap-y-1.5">
        <span className="text-[0.8125rem] text-muted-foreground tabular-nums">
          {t(modelCount === 1 ? "llmx.ps_models_one" : "llmx.ps_models_many", { n: modelCount })}
        </span>
        <span
          className="ml-auto inline-flex items-center gap-1.5"
          data-testid={out ? `provider-out-${c.id}` : undefined}
        >
          <StatusBadge status={status} />
        </span>
      </div>
      {testing ? (
        <TestResult c={c} testing />
      ) : status === "ok" && c.last_tested_at ? (
        <p className="text-xs text-muted-foreground" role="status">
          {t(`llm.test_status_${c.last_test_status}`)} ·{" "}
          {t("llm.tested_ago", { when: formatRelative(c.last_tested_at) })}
        </p>
      ) : null}
      {status !== "ok" ? (
        <button
          type="button"
          onClick={onDetails}
          aria-label={t("llmx.ps_details_for", { name: c.name })}
          data-testid={`provider-details-${c.id}`}
          className="-mb-0.5 self-start rounded text-[0.8125rem] font-medium text-link hover:underline"
        >
          {t("llmx.ps_details")}
        </button>
      ) : null}
    </Card>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 sm:grid-cols-[9rem_minmax(0,1fr)] sm:gap-3">
      <dt className="text-xs font-medium text-muted-foreground sm:pt-0.5">{label}</dt>
      <dd className="min-w-0 text-[0.8125rem]">{children}</dd>
    </div>
  );
}

/** What happened, when, the provider's own text (admins only) and when it is tried next. */
export function ProviderDetails({
  c,
  modelCount,
  testing,
  resetting,
  error,
  onReset,
  onTest,
  onClose,
}: {
  c: LlmConnector | null;
  modelCount: number;
  testing: boolean;
  resetting: boolean;
  error: unknown;
  onReset: () => void;
  onTest: () => void;
  onClose: () => void;
}) {
  const { t, formatDateTime, formatRelative } = useI18n();
  const health = useHealthText();
  const status = c ? providerStatus(c) : "ok";
  const h = c?.health;
  const f = c?.last_failure ?? null;
  const out = status.startsWith("out_") || status === "trial";
  const cls = h?.reason_class ?? f?.error_class ?? null;
  const http = h?.reason_http_status ?? f?.http_status ?? null;
  const testOnly = status === "test_failed";
  const since = out
    ? (h?.out_since ?? null)
    : testOnly
      ? (c?.last_tested_at ?? null)
      : (f?.at ?? null);
  const text = (out ? h?.reason_message : null) ?? f?.message ?? null;
  const next =
    h && (h.state === "out_soft" || h.state === "trial") && h.out_until
      ? health.time(h.out_until)
      : null;
  const canReset = c !== null && resetMethod(c) !== null;
  return (
    <Dialog open={c !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent closeLabel={t("common.close")} className="sm:max-w-xl">
        {c ? (
          <>
            <DialogHeader>
              <DialogTitle>{t("llmx.pd_title", { name: c.name })}</DialogTitle>
              <DialogDescription className="flex flex-wrap items-center gap-2">
                <StatusBadge status={status} />
                <span>
                  {t(modelCount === 1 ? "llmx.ps_models_one" : "llmx.ps_models_many", {
                    n: modelCount,
                  })}
                </span>
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-4" data-testid="provider-details">
              <p className="text-sm">{t(`llmx.pd_x_${status}` as MessageKey)}</p>
              <dl className="flex flex-col gap-3">
                {cls ? (
                  <Row label={t("llmx.pd_error")}>
                    {t(errorClassKey(cls))}
                    {http !== null ? (
                      <span className="text-muted-foreground">
                        {" · "}
                        {t("llm.http_status", { status: http })}
                      </span>
                    ) : null}
                  </Row>
                ) : null}
                {since ? (
                  <Row
                    label={
                      out
                        ? t("llmx.pd_since")
                        : testOnly
                          ? t("llmx.pd_last_test")
                          : t("llmx.pd_last_call")
                    }
                  >
                    <time dateTime={since}>{formatDateTime(since)}</time>
                    <span className="text-muted-foreground"> · {formatRelative(since)}</span>
                    {!out && f ? (
                      <span className="mt-0.5 block font-mono text-xs text-muted-foreground">
                        {f.model_name}
                      </span>
                    ) : null}
                  </Row>
                ) : null}
                {out ? (
                  <Row label={t("llmx.pd_next")}>
                    {next ?? (status === "trial" ? t("llmx.pd_next_none") : t("llmx.pd_next_hard"))}
                  </Row>
                ) : null}
              </dl>
              {text ? (
                <div className="rounded-md border border-border bg-muted/40 px-3 py-2">
                  <p className="text-xs font-medium text-muted-foreground">{t("llmx.pd_text")}</p>
                  <p className="mt-1 font-mono text-xs break-words whitespace-pre-wrap">{text}</p>
                  <p className="mt-1.5 text-xs text-subtle-foreground">{t("llmx.pd_text_note")}</p>
                </div>
              ) : null}
              <TestResult c={c} testing={testing} />
              <ErrorNote error={error} />
              {canReset ? (
                <p className="text-[0.8125rem] text-muted-foreground">
                  {status === "recovered" || status === "test_failed"
                    ? t("llmx.pd_reset_help_recovered")
                    : t("llmx.pd_reset_help")}
                </p>
              ) : null}
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={onTest}>
                <PlayIcon aria-hidden="true" /> {t("llm.test")}
              </Button>
              {canReset ? (
                <Button
                  onClick={onReset}
                  disabled={resetting}
                  aria-busy={resetting}
                  data-testid="provider-reset"
                >
                  {resetting ? <Spinner /> : <RotateCcwIcon aria-hidden="true" />}
                  {t("llmx.pd_reset")}
                </Button>
              ) : null}
            </DialogFooter>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

/** The words of a place: "Hunters: primary". */
export function useSeatName() {
  const { t } = useI18n();
  return (s: Pick<AffectedSlot, "group" | "seat">): string =>
    `${t(`scans.group.${s.group}` as MessageKey)}: ${lowerFirst(
      t(
        s.seat === "ensemble"
          ? "llmx.role_ensemble"
          : (["llmx.seat_primary", "llmx.seat_backup1", "llmx.seat_backup2"] as const)[s.seat],
      ),
    )}`;
}

/**
 * Disabling or deleting a provider: says what will happen (its models leave the list and their
 * places in the assignment), then does it.
 */
export function ProviderImpactDialog({
  c,
  action,
  modelCount,
  slots,
  decisionModel,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  c: LlmConnector | null;
  action: "disable" | "delete";
  modelCount: number;
  slots: readonly AffectedSlot[];
  decisionModel: string | null;
  busy: boolean;
  error: unknown;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const seatName = useSeatName();
  const del = action === "delete";
  const override = isProjectOverrideConflict(error);
  return (
    <ConfirmDialog
      destructive
      open={c !== null}
      onOpenChange={(o) => !o && onClose()}
      title={t(del ? "llmx.im_delete_title" : "llmx.im_disable_title", { name: c?.name ?? "" })}
      text={t(modelCount === 1 ? "llmx.im_models_one" : "llmx.im_models_many", { n: modelCount })}
      confirmLabel={t(del ? "llmx.im_delete_confirm" : "llmx.im_disable_confirm")}
      busy={busy}
      error={override ? null : error}
      onConfirm={onConfirm}
    >
      {override ? (
        <div data-testid="impact-override">
          <Alert tone="error">{t("llmx.im_override")}</Alert>
        </div>
      ) : null}
      <div data-testid="impact" className="flex flex-col gap-3 text-[0.8125rem]">
        {slots.length > 0 ? (
          <div>
            <p className="font-medium">{t("llmx.im_slots")}</p>
            <ul className="mt-1.5 flex flex-wrap gap-1.5" aria-label={t("llmx.im_slots")}>
              {slots.map((s) => (
                <li
                  key={`${s.group}-${s.seat}`}
                  className="rounded-md border border-border bg-muted px-2 py-1 text-xs"
                  title={s.modelName}
                >
                  {seatName(s)}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="text-muted-foreground">{t("llmx.im_no_slots")}</p>
        )}
        {decisionModel ? <p>{t("llmx.im_decision", { model: decisionModel })}</p> : null}
        <Alert tone="warn">{t("llmx.im_proposal")}</Alert>
        {!del ? <p className="text-muted-foreground">{t("llmx.im_back_note")}</p> : null}
      </div>
    </ConfirmDialog>
  );
}
