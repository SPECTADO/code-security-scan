import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type {
  ChangeRequestStatus,
  Project,
  ThreatModelChangeRequest,
  ThreatModelContent,
  ThreatModelVersionSummary,
  TmPatchKind,
  TmSection,
} from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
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
import { Field } from "@/components/ui/field";
import { NativeSelect, Textarea } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError } from "@/features/auth/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { ItemFields } from "./ItemFields";
import { sectionLabel } from "./labels";
import {
  CHANGE_REQUEST_SECTIONS,
  describeOp,
  emptyItem,
  type Item,
  itemsOf,
  itemTitle,
  type PatchDraft,
  toPatchOp,
} from "./logic";

const STATUS_TONE: Record<ChangeRequestStatus, "neutral" | "ok" | "error" | "warn"> = {
  pending: "warn",
  approved: "ok",
  rejected: "error",
  stale: "neutral",
};

/**
 * Dialog of a resolver's change request (§ 16.3): one typed operation and a reason. Exported for
 * the finding detail ("propose a threat model change"), which passes the finding id.
 */
export function ChangeRequestDialog({
  project,
  findingId,
  open,
  onOpenChange,
}: {
  project: Project;
  findingId?: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const base = useRpc("threat_models.get", { project_id: project.id }, { enabled: open });
  const content: ThreatModelContent | null = base.data?.content ?? null;
  const [op, setOp] = useState<TmPatchKind>("add");
  const [section, setSection] = useState<TmSection>("not_a_vulnerability");
  const [targetId, setTargetId] = useState("");
  const [item, setItem] = useState<Item>(() => emptyItem("not_a_vulnerability"));
  const [reason, setReason] = useState("");
  useEffect(() => {
    if (!open) return;
    setOp("add");
    setSection("not_a_vulnerability");
    setTargetId("");
    setItem(emptyItem("not_a_vulnerability"));
    setReason("");
  }, [open]);

  const existing = content ? itemsOf(content, section) : [];
  const pick = (id: string, sec = section) => {
    setTargetId(id);
    const found = content ? itemsOf(content, sec).find((i) => i.id === id) : undefined;
    if (found) setItem({ ...found });
  };
  const create = useRpcMutation("threat_models.change_requests.create", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["threat_models.change_requests.list"] });
      toast(t("threat_model.cr_created"));
      onOpenChange(false);
    },
  });
  const needsTarget = op !== "add";
  const valid = reason.trim().length > 0 && (!needsTarget || targetId !== "") && base.isSuccess;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!valid || !content) return;
    const draft: PatchDraft =
      op === "remove"
        ? { op, section, itemId: targetId }
        : { op, section, item: op === "update" ? { ...item, id: targetId } : item };
    create.mutate({
      project_id: project.id,
      finding_id: findingId ?? null,
      patch: [toPatchOp(draft)],
      reason: reason.trim(),
    });
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) create.reset();
        onOpenChange(o);
      }}
    >
      <DialogContent closeLabel={t("common.close")} className="sm:max-w-xl">
        <form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{t("threat_model.cr_title")}</DialogTitle>
            <DialogDescription>{t("threat_model.cr_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            <FormError error={create.error ?? base.error} />
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="cr-op" label={t("threat_model.cr_operation")}>
                <NativeSelect
                  id="cr-op"
                  value={op}
                  onChange={(e) => {
                    const next = e.target.value as TmPatchKind;
                    setOp(next);
                    setTargetId("");
                    setItem(emptyItem(section));
                  }}
                >
                  {(["add", "update", "remove"] as const).map((o) => (
                    <option key={o} value={o}>
                      {t(`threat_model.op_${o}` as MessageKey)}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              <Field id="cr-section" label={t("threat_model.cr_section")}>
                <NativeSelect
                  id="cr-section"
                  value={section}
                  onChange={(e) => {
                    const next = e.target.value as TmSection;
                    setSection(next);
                    setTargetId("");
                    setItem(emptyItem(next));
                  }}
                >
                  {CHANGE_REQUEST_SECTIONS.map((s) => (
                    <option key={s} value={s}>
                      {t(sectionLabel(s))}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
            </div>
            {needsTarget ? (
              <Field id="cr-target" label={t("threat_model.cr_target")}>
                <NativeSelect
                  id="cr-target"
                  value={targetId}
                  onChange={(e) => pick(e.target.value)}
                >
                  <option value="">{t("threat_model.cr_pick_item")}</option>
                  {existing.map((i) => (
                    <option key={i.id} value={i.id}>
                      {itemTitle(section, i)}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
            ) : null}
            {op === "add" || (op === "update" && targetId) ? (
              <div className="rounded-lg border border-border p-3">
                <ItemFields
                  section={section}
                  item={item}
                  idPrefix="cr-item"
                  onChange={(n) => setItem(n as Item)}
                />
              </div>
            ) : null}
            <Field
              id="cr-reason"
              label={t("threat_model.cr_reason")}
              help={t("threat_model.cr_reason_help")}
            >
              <Textarea
                id="cr-reason"
                rows={3}
                required
                maxLength={2000}
                autoComplete="off"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </Field>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              disabled={!valid || create.isPending}
              aria-busy={create.isPending}
            >
              {create.isPending ? <Spinner /> : null}
              {t("threat_model.cr_submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function DecideDialog({
  request,
  onClose,
}: {
  request: ThreatModelChangeRequest | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const decide = useRpcMutation("threat_models.change_requests.decide", {
    onSuccess: (_r, vars) => {
      void qc.invalidateQueries({ queryKey: ["threat_models.change_requests.list"] });
      void qc.invalidateQueries({ queryKey: ["threat_models.get"] });
      void qc.invalidateQueries({ queryKey: ["threat_models.versions"] });
      toast(
        vars.approve ? t("threat_model.cr_approved_toast") : t("threat_model.cr_rejected_toast"),
      );
      setNote("");
      onClose();
    },
  });
  return (
    <Dialog
      open={request !== null}
      onOpenChange={(o) => {
        if (!o) {
          decide.reset();
          setNote("");
          onClose();
        }
      }}
    >
      <DialogContent closeLabel={t("common.close")}>
        <DialogHeader>
          <DialogTitle>{t("threat_model.cr_decide_title")}</DialogTitle>
          <DialogDescription>{request?.reason}</DialogDescription>
        </DialogHeader>
        <DialogBody className="flex flex-col gap-3">
          <FormError error={decide.error} />
          <Field id="cr-note" label={t("threat_model.note")} optionalLabel={t("common.optional")}>
            <Textarea
              id="cr-note"
              rows={3}
              maxLength={2000}
              autoComplete="off"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
        </DialogBody>
        <DialogFooter>
          <Button
            variant="destructive-outline"
            disabled={decide.isPending}
            onClick={() =>
              request &&
              decide.mutate({ id: request.id, approve: false, note: note.trim() || null })
            }
          >
            {t("threat_model.reject")}
          </Button>
          <Button
            disabled={decide.isPending}
            aria-busy={decide.isPending}
            onClick={() =>
              request && decide.mutate({ id: request.id, approve: true, note: note.trim() || null })
            }
          >
            {decide.isPending ? <Spinner /> : null}
            {t("threat_model.approve")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** Change requests of the project; admins decide, a stale request is shown against the current version. */
export function ChangeRequestsCard({
  project,
  approved,
  versions,
  content,
  isAdmin,
}: {
  project: Project;
  approved: ThreatModelVersionSummary | undefined;
  versions: readonly ThreatModelVersionSummary[];
  content: ThreatModelContent | null;
  isAdmin: boolean;
}) {
  const { t, formatRelative } = useI18n();
  const list = useRpc("threat_models.change_requests.list", { project_id: project.id });
  const [deciding, setDeciding] = useState<ThreatModelChangeRequest | null>(null);
  const versionNo = (id: string) => versions.find((v) => v.id === id)?.version_no;
  const items = [...(list.data ?? [])].sort(
    (a, b) => Number(b.status === "pending") - Number(a.status === "pending"),
  );
  return (
    <Card className="p-5">
      <h3 className="text-sm font-semibold">{t("threat_model.cr_list_title")}</h3>
      <p className="mt-0.5 mb-3 text-[0.8125rem] text-muted-foreground">
        {t("threat_model.cr_list_text")}
      </p>
      {list.isPending ? (
        <Skeleton className="h-16" aria-hidden="true" />
      ) : list.isError ? (
        <Alert tone="error">{t("threat_model.cr_load_error")}</Alert>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("threat_model.cr_empty")}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-border">
          {items.map((r) => (
            <li key={r.id} className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={STATUS_TONE[r.status]}>
                  {t(`threat_model.cr_status_${r.status}` as MessageKey)}
                </Badge>
                <span className="text-[0.8125rem] text-muted-foreground">
                  {r.requested_by?.display_name ?? t("threat_model.unknown_user")} ·{" "}
                  {formatRelative(r.created_at)}
                </span>
                {isAdmin && (r.status === "pending" || r.status === "stale") ? (
                  <Button size="sm" className="ml-auto" onClick={() => setDeciding(r)}>
                    {t("threat_model.cr_review")}
                  </Button>
                ) : null}
              </div>
              <ul className="flex flex-col gap-1 text-sm">
                {r.patch.map((p, i) => {
                  const d = describeOp(p, content);
                  return (
                    // biome-ignore lint/suspicious/noArrayIndexKey: operations have no id
                    <li key={i}>
                      <span className="font-medium">
                        {t(`threat_model.op_${d.op}` as MessageKey)}
                      </span>{" "}
                      <span className="text-muted-foreground">{t(sectionLabel(d.section))}:</span>{" "}
                      {d.title}
                    </li>
                  );
                })}
              </ul>
              <p className="text-[0.8125rem] text-muted-foreground">{r.reason}</p>
              {r.status === "stale" && approved ? (
                <p className="text-[0.8125rem] text-state-warn">
                  {t("threat_model.cr_stale", {
                    base: versionNo(r.base_version_id) ?? "?",
                    current: approved.version_no,
                  })}
                </p>
              ) : null}
              {r.decision_note ? (
                <p className="text-[0.8125rem] text-muted-foreground">
                  {t("threat_model.cr_decision_note", { note: r.decision_note })}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      <DecideDialog request={deciding} onClose={() => setDeciding(null)} />
    </Card>
  );
}
