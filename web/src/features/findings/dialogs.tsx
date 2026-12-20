// Action dialogs of the findings screens (docs/design/stage2.md § 15, § 11.5, § 12.5, § 16.3).
// Every dialog asks for what the API requires (a reason, a note) and shows the API's refusal in
// place. The UI offers these actions only to roles that may use them; the API checks each call.

import { useMutation } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { getWsClient } from "@/api/connection";
import { useRpc, useRpcMutation } from "@/api/queries";
import type {
  Finding,
  FindingState,
  Project,
  ProjectMember,
  ReviewAction,
  Severity,
  SeverityOverride,
  TmSection,
} from "@/api/types";
import { SEVERITY_VALUES } from "@/api/types";
import { useMe } from "@/app/session";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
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
import { Input, NativeSelect, Textarea } from "@/components/ui/input";
import { FormError } from "@/features/auth/shared";
import { startErrorText } from "@/features/scans/errors";
import { countRecent } from "@/features/scans/logic";
import { type MessageKey, useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { useRefreshFindings } from "./hooks";
import { SeverityBadge } from "./parts";

function FormDialog({
  open,
  onOpenChange,
  title,
  text,
  submitLabel,
  destructive,
  busy,
  error,
  canSubmit = true,
  onSubmit,
  children,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: string;
  text?: ReactNode;
  submitLabel: string;
  destructive?: boolean;
  busy: boolean;
  error: ReactNode;
  canSubmit?: boolean;
  onSubmit: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (canSubmit && !busy) onSubmit();
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={submit} className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            {text ? <DialogDescription>{text}</DialogDescription> : null}
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {children}
            {error}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant={destructive ? "destructive" : "default"}
              disabled={!canSubmit || busy}
              aria-busy={busy}
            >
              {busy ? <Spinner /> : null}
              {submitLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// --- state changes (also used for several findings at once) ------------------------------------

export type StateMode = "confirmed" | "false_positive" | "accepted_risk" | "reopen";

const MODE_STATE: Record<StateMode, FindingState> = {
  confirmed: "confirmed",
  false_positive: "false_positive",
  accepted_risk: "accepted_risk",
  reopen: "new",
};

export interface BulkResult {
  ok: number;
  failed: number;
  firstError: unknown;
}

/**
 * Sets the state of one or more findings (the API has no bulk method, so the calls run one after
 * another and the dialog reports how many were refused). A reason is required for everything
 * except plain confirmation, as § 15 says.
 */
export function StateDialog({
  ids,
  mode,
  open,
  onOpenChange,
  onDone,
}: {
  ids: string[];
  mode: StateMode;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onDone?: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const [reason, setReason] = useState("");
  const [reviewDate, setReviewDate] = useState("");
  const needsReason = mode !== "confirmed";
  const run = useMutation<BulkResult, Error, void>({
    mutationFn: async () => {
      const result: BulkResult = { ok: 0, failed: 0, firstError: null };
      for (const id of ids) {
        try {
          await getWsClient().rpc("findings.set_state", {
            id,
            state: MODE_STATE[mode],
            reason: needsReason ? reason.trim() : null,
            review_date: mode === "accepted_risk" && reviewDate ? reviewDate : null,
          });
          result.ok += 1;
        } catch (e) {
          result.failed += 1;
          result.firstError ??= e;
        }
      }
      if (result.ok === 0 && result.firstError) throw result.firstError;
      return result;
    },
    onSuccess: (r) => {
      refresh();
      toast(
        r.failed
          ? t("findings.bulk.partial", { ok: r.ok, failed: r.failed })
          : t("findings.state_saved"),
        r.failed ? "error" : "success",
      );
      onDone?.();
      onOpenChange(false);
    },
  });
  useEffect(() => {
    if (!open) {
      setReason("");
      setReviewDate("");
      run.reset();
    }
  }, [open, run.reset]);
  const many = ids.length > 1;
  const today = new Date().toISOString().slice(0, 10);
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t(`findings.dlg.${mode}.title` as MessageKey, { count: ids.length })}
      text={t(`findings.dlg.${mode}.text` as MessageKey, { count: ids.length })}
      submitLabel={t(`findings.dlg.${mode}.submit` as MessageKey)}
      busy={run.isPending}
      canSubmit={!needsReason || reason.trim().length > 0}
      error={<FormError error={run.error} />}
      onSubmit={() => run.mutate()}
    >
      {needsReason ? (
        <Field
          id="fs-reason"
          label={t(mode === "accepted_risk" ? "findings.dlg.justification" : "findings.dlg.reason")}
          help={many ? t("findings.dlg.reason_many") : t("findings.dlg.reason_help")}
        >
          <Textarea
            id="fs-reason"
            name="reason"
            rows={4}
            maxLength={4000}
            required
            autoComplete="off"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
      ) : null}
      {mode === "accepted_risk" ? (
        <Field
          id="fs-review-date"
          label={t("findings.dlg.review_date")}
          optionalLabel={t("common.optional")}
          help={t("findings.dlg.review_date_help")}
        >
          <Input
            id="fs-review-date"
            name="review_date"
            type="date"
            min={today}
            autoComplete="off"
            value={reviewDate}
            onChange={(e) => setReviewDate(e.target.value)}
          />
        </Field>
      ) : null}
    </FormDialog>
  );
}

// --- needs review ------------------------------------------------------------------------------

export function ResolveReviewDialog({
  finding,
  action,
  open,
  onOpenChange,
}: {
  finding: Finding;
  action: Exclude<ReviewAction, "reverify">;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const [note, setNote] = useState("");
  const resolve = useRpcMutation("findings.resolve_review", {
    onSuccess: () => {
      refresh();
      toast(t("findings.review_saved"));
      onOpenChange(false);
    },
  });
  useEffect(() => {
    if (!open) {
      setNote("");
      resolve.reset();
    }
  }, [open, resolve.reset]);
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t(`findings.dlg.review_${action}.title` as MessageKey)}
      text={t(`findings.dlg.review_${action}.text` as MessageKey)}
      submitLabel={t(`findings.dlg.review_${action}.submit` as MessageKey)}
      busy={resolve.isPending}
      canSubmit={action === "confirm" || note.trim().length > 0}
      error={<FormError error={resolve.error} />}
      onSubmit={() => resolve.mutate({ id: finding.id, action, note: note.trim() || null })}
    >
      <Field
        id="fr-note"
        label={t("findings.dlg.note")}
        optionalLabel={action === "confirm" ? t("common.optional") : undefined}
      >
        <Textarea
          id="fr-note"
          name="note"
          rows={3}
          maxLength={4000}
          autoComplete="off"
          required={action !== "confirm"}
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </Field>
    </FormDialog>
  );
}

/** Request re-verification: a new `reverify` scan for the finding (§ 11.5), cap shown (D10). */
export function ReverifyDialog({
  project,
  finding,
  open,
  onOpenChange,
}: {
  project: Project;
  finding: Finding;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const navigate = useNavigate();
  const me = useMe();
  const refresh = useRefreshFindings();
  const [note, setNote] = useState("");
  const config = useRpc("projects.scan_config.get", { project_id: project.id }, { enabled: open });
  const recent = useRpc("scans.list", { project_id: project.id, limit: 50 }, { enabled: open });
  const used = recent.data ? countRecent(recent.data.items, "reverify") : null;
  const cap = config.data?.effective.reverify_per_day;
  const isAdmin = me.user.role === "admin";
  const reverify = useRpcMutation("findings.reverify", {
    onSuccess: (scan) => {
      refresh();
      toast(t("findings.reverify_started"));
      onOpenChange(false);
      navigate(`/projects/${project.id}/scans/${scan.id}`);
    },
  });
  useEffect(() => {
    if (!open) {
      setNote("");
      reverify.reset();
    }
  }, [open, reverify.reset]);
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("findings.dlg.reverify.title")}
      text={t("findings.dlg.reverify.text")}
      submitLabel={t("findings.dlg.reverify.submit")}
      busy={reverify.isPending}
      error={
        reverify.error ? (
          <Alert tone="error">{startErrorText(t, reverify.error, "reverify")}</Alert>
        ) : null
      }
      onSubmit={() => reverify.mutate({ id: finding.id, note: note.trim() || null })}
    >
      <p className="rounded-lg border border-border bg-muted/40 px-3 py-2 text-[0.8125rem] text-muted-foreground">
        {isAdmin
          ? t("findings.dlg.reverify.cap_admin")
          : cap !== undefined && used !== null
            ? t("findings.dlg.reverify.cap_used", { used, cap })
            : "…"}
      </p>
      <Field
        id="fv-note"
        label={t("findings.dlg.reverify.note")}
        optionalLabel={t("common.optional")}
        help={t("findings.dlg.reverify.note_help")}
      >
        <Textarea
          id="fv-note"
          name="note"
          rows={3}
          maxLength={2000}
          autoComplete="off"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </Field>
    </FormDialog>
  );
}

// --- severity override (D4) ----------------------------------------------------------------------

const REASON_MIN = 10;
const REASON_MAX = 4000;

export function ProposeSeverityDialog({
  finding,
  open,
  onOpenChange,
}: {
  finding: Finding;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const [severity, setSeverity] = useState<Severity>(finding.severity);
  const [reason, setReason] = useState("");
  const propose = useRpcMutation("findings.severity.propose", {
    onSuccess: () => {
      refresh();
      toast(t("findings.sev.proposed"));
      onOpenChange(false);
    },
  });
  useEffect(() => {
    if (!open) {
      setSeverity(finding.severity);
      setReason("");
      propose.reset();
    }
  }, [open, finding.severity, propose.reset]);
  const len = reason.trim().length;
  const errs = fieldErrors(t, propose.error);
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("findings.dlg.propose.title")}
      text={t("findings.dlg.propose.text")}
      submitLabel={t("findings.dlg.propose.submit")}
      busy={propose.isPending}
      canSubmit={len >= REASON_MIN && len <= REASON_MAX && severity !== finding.severity}
      error={<FormError error={propose.error} />}
      onSubmit={() => propose.mutate({ id: finding.id, severity, reason: reason.trim() })}
    >
      <Field
        id="fp-severity"
        label={t("findings.dlg.propose.severity")}
        help={t("findings.dlg.propose.current", {
          severity: t(`project.severity.${finding.severity}` as MessageKey),
        })}
        error={errs.severity}
      >
        <NativeSelect
          id="fp-severity"
          name="severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value as Severity)}
        >
          {[...SEVERITY_VALUES].reverse().map((s) => (
            <option key={s} value={s}>
              {t(`project.severity.${s}` as MessageKey)}
            </option>
          ))}
        </NativeSelect>
      </Field>
      <Field
        id="fp-reason"
        label={t("findings.dlg.reason")}
        help={t("findings.dlg.propose.reason_help", { min: REASON_MIN, count: len })}
        error={errs.reason}
      >
        <Textarea
          id="fp-reason"
          name="reason"
          rows={4}
          required
          minLength={REASON_MIN}
          maxLength={REASON_MAX}
          autoComplete="off"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </Field>
    </FormDialog>
  );
}

export function DecideSeverityDialog({
  request,
  open,
  onOpenChange,
}: {
  request: SeverityOverride;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const [approve, setApprove] = useState(true);
  const [note, setNote] = useState("");
  const decide = useRpcMutation("findings.severity.decide", {
    onSuccess: () => {
      refresh();
      toast(t("findings.sev.decided"));
      onOpenChange(false);
    },
  });
  useEffect(() => {
    if (!open) {
      setApprove(true);
      setNote("");
      decide.reset();
    }
  }, [open, decide.reset]);
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("findings.dlg.decide.title")}
      text={t("findings.dlg.decide.text")}
      submitLabel={approve ? t("findings.dlg.decide.approve") : t("findings.dlg.decide.reject")}
      destructive={!approve}
      busy={decide.isPending}
      error={<FormError error={decide.error} />}
      onSubmit={() => decide.mutate({ request_id: request.id, approve, note: note.trim() || null })}
    >
      <div className="rounded-lg border border-border bg-muted/40 p-3 text-sm">
        <p className="mb-1 flex items-center gap-2">
          <span className="text-muted-foreground">{t("findings.dlg.propose.severity")}:</span>
          <SeverityBadge severity={request.proposed_severity} />
        </p>
        <p className="text-[0.8125rem] break-words whitespace-pre-wrap text-muted-foreground">
          {request.reason}
        </p>
      </div>
      <fieldset className="flex flex-col gap-2">
        <legend className="mb-1.5 text-[0.8125rem] font-medium">
          {t("findings.dlg.decide.decision")}
        </legend>
        {[true, false].map((v) => (
          <label key={String(v)} className="flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="radio"
              name="decision"
              checked={approve === v}
              onChange={() => setApprove(v)}
              className="size-4 accent-primary"
            />
            {v ? t("findings.dlg.decide.approve") : t("findings.dlg.decide.reject")}
          </label>
        ))}
      </fieldset>
      <Field id="fd-note" label={t("findings.dlg.note")} optionalLabel={t("common.optional")}>
        <Textarea
          id="fd-note"
          name="note"
          rows={3}
          maxLength={4000}
          autoComplete="off"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </Field>
    </FormDialog>
  );
}

// --- assign ------------------------------------------------------------------------------------

export function AssignSelect({
  finding,
  members,
  id,
}: {
  finding: Finding;
  members: ProjectMember[];
  id: string;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const assign = useRpcMutation("findings.assign", {
    onSuccess: () => {
      refresh();
      toast(t("findings.assigned"));
    },
    onError: () => toast(t("findings.assign_failed"), "error"),
  });
  return (
    <NativeSelect
      id={id}
      name="assignee"
      aria-label={t("findings.assignee")}
      value={finding.assignee?.id ?? ""}
      disabled={assign.isPending}
      onChange={(e) => assign.mutate({ id: finding.id, assignee_id: e.target.value || null })}
    >
      <option value="">{t("findings.unassigned")}</option>
      {finding.assignee && !members.some((m) => m.user.id === finding.assignee?.id) ? (
        <option value={finding.assignee.id}>{finding.assignee.display_name}</option>
      ) : null}
      {members.map((m) => (
        <option key={m.user.id} value={m.user.id}>
          {m.user.display_name}
        </option>
      ))}
    </NativeSelect>
  );
}

// --- threat model change request (D2, § 16.3) ----------------------------------------------------------------

type CrSection = Extract<TmSection, "not_a_vulnerability" | "security_controls" | "assumptions">;
type CrOp = "add" | "update" | "remove";
const CR_SECTIONS: CrSection[] = ["not_a_vulnerability", "security_controls", "assumptions"];

/** Proposes one typed change of the threat model from a finding; an admin decides (§ 16.3). */
export function ChangeRequestDialog({
  project,
  finding,
  open,
  onOpenChange,
}: {
  project: Project;
  finding: Finding;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [op, setOp] = useState<CrOp>("add");
  const [section, setSection] = useState<CrSection>("not_a_vulnerability");
  const [itemId, setItemId] = useState("");
  const [text, setText] = useState("");
  const [extra, setExtra] = useState("");
  const [reason, setReason] = useState("");
  const model = useRpc("threat_models.get", { project_id: project.id }, { enabled: open });
  const items: { id: string; label: string }[] = model.data
    ? section === "not_a_vulnerability"
      ? model.data.content.not_a_vulnerability.map((x) => ({ id: x.id, label: x.statement }))
      : section === "security_controls"
        ? model.data.content.security_controls.map((x) => ({ id: x.id, label: x.description }))
        : model.data.content.assumptions.map((x) => ({ id: x.id, label: x.statement }))
    : [];
  const create = useRpcMutation("threat_models.change_requests.create", {
    onSuccess: () => {
      toast(t("findings.cr.sent"));
      onOpenChange(false);
    },
  });
  useEffect(() => {
    if (!open) {
      setOp("add");
      setSection("not_a_vulnerability");
      setItemId("");
      setText("");
      setExtra("");
      setReason("");
      create.reset();
    }
  }, [open, create.reset]);
  const needsItem = op !== "add";
  const needsBody = op !== "remove";
  const buildItem = (): unknown => {
    if (!needsBody) return null;
    const body =
      section === "not_a_vulnerability"
        ? { statement: text.trim(), scope: extra.trim() }
        : section === "security_controls"
          ? { kind: "other", description: text.trim(), where: extra.trim() }
          : { statement: text.trim() };
    return needsItem ? { id: itemId, ...body } : body;
  };
  const canSubmit =
    reason.trim().length > 0 && (!needsItem || itemId !== "") && (!needsBody || text.trim() !== "");
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("findings.cr.title")}
      text={t("findings.cr.text")}
      submitLabel={t("findings.cr.submit")}
      busy={create.isPending}
      canSubmit={canSubmit}
      error={<FormError error={create.error} />}
      onSubmit={() =>
        create.mutate({
          project_id: project.id,
          finding_id: finding.id,
          reason: reason.trim(),
          patch: [{ op, section, item_id: needsItem ? itemId : null, item: buildItem() }],
        })
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="cr-op" label={t("findings.cr.op")}>
          <NativeSelect
            id="cr-op"
            name="op"
            value={op}
            onChange={(e) => {
              setOp(e.target.value as CrOp);
              setItemId("");
            }}
          >
            {(["add", "update", "remove"] as CrOp[]).map((o) => (
              <option key={o} value={o}>
                {t(`findings.cr.op_${o}` as MessageKey)}
              </option>
            ))}
          </NativeSelect>
        </Field>
        <Field id="cr-section" label={t("findings.cr.section")}>
          <NativeSelect
            id="cr-section"
            name="section"
            value={section}
            onChange={(e) => {
              setSection(e.target.value as CrSection);
              setItemId("");
            }}
          >
            {CR_SECTIONS.map((s) => (
              <option key={s} value={s}>
                {t(`findings.cr.section_${s}` as MessageKey)}
              </option>
            ))}
          </NativeSelect>
        </Field>
      </div>
      {needsItem ? (
        <Field id="cr-item" label={t("findings.cr.item")}>
          <NativeSelect
            id="cr-item"
            name="item"
            value={itemId}
            required
            onChange={(e) => {
              setItemId(e.target.value);
              const found = items.find((i) => i.id === e.target.value);
              if (found && op === "update" && !text) setText(found.label);
            }}
          >
            <option value="">{t("findings.cr.pick_item")}</option>
            {items.map((i) => (
              <option key={i.id} value={i.id}>
                {i.label.length > 80 ? `${i.label.slice(0, 80)}…` : i.label}
              </option>
            ))}
          </NativeSelect>
        </Field>
      ) : null}
      {needsBody ? (
        <>
          <Field id="cr-text" label={t(`findings.cr.text_${section}` as MessageKey)}>
            <Textarea
              id="cr-text"
              name="item_text"
              rows={3}
              maxLength={2000}
              required
              autoComplete="off"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
          </Field>
          {section !== "assumptions" ? (
            <Field
              id="cr-extra"
              label={t(`findings.cr.extra_${section}` as MessageKey)}
              optionalLabel={t("common.optional")}
            >
              <Input
                id="cr-extra"
                name="item_extra"
                maxLength={500}
                autoComplete="off"
                value={extra}
                onChange={(e) => setExtra(e.target.value)}
              />
            </Field>
          ) : null}
        </>
      ) : null}
      <Field id="cr-reason" label={t("findings.dlg.reason")} help={t("findings.cr.reason_help")}>
        <Textarea
          id="cr-reason"
          name="reason"
          rows={3}
          maxLength={4000}
          required
          autoComplete="off"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </Field>
    </FormDialog>
  );
}
