import { useQueryClient } from "@tanstack/react-query";
import { CheckIcon, PencilIcon, XIcon } from "lucide-react";
import { useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type {
  Project,
  ThreatModelContent,
  ThreatModelVersion,
  ThreatModelVersionSummary,
} from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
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
import { Textarea } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { ContentView, DiffView } from "./ContentView";
import { ContentEditor } from "./ItemFields";
import { sameContent, validateContent } from "./logic";

/** Dialog that edits a content draft and saves it through `onSave`. */
export function EditDialog({
  open,
  title,
  text,
  initial,
  busy,
  error,
  saveLabel,
  onSave,
  onClose,
}: {
  open: boolean;
  title: string;
  text: string;
  initial: ThreatModelContent;
  busy: boolean;
  error: unknown;
  saveLabel: string;
  onSave: (content: ThreatModelContent, note: string) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [draft, setDraft] = useState(initial);
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const problems = validateContent(draft);
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
    >
      <DialogContent closeLabel={t("common.close")} className="sm:max-w-3xl">
        <form
          noValidate
          className="flex min-h-0 flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            setTouched(true);
            if (problems.length === 0) onSave(draft, note.trim());
          }}
        >
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{text}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            <FormError error={error} />
            {touched && problems.length > 0 ? (
              <Alert tone="error">{t("threat_model.edit_invalid")}</Alert>
            ) : null}
            <ContentEditor value={draft} onChange={setDraft} />
            <Field
              id="tm-edit-note"
              label={t("threat_model.note")}
              optionalLabel={t("common.optional")}
            >
              <Textarea
                id="tm-edit-note"
                rows={2}
                maxLength={2000}
                autoComplete="off"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </Field>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={busy || sameContent(draft, initial)} aria-busy={busy}>
              {busy ? <Spinner /> : null}
              {saveLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function NoteDialog({
  open,
  title,
  text,
  confirmLabel,
  noteRequired,
  destructive,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  text: string;
  confirmLabel: string;
  noteRequired: boolean;
  destructive?: boolean;
  busy: boolean;
  error: unknown;
  onConfirm: (note: string) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [note, setNote] = useState("");
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) {
          setNote("");
          onClose();
        }
      }}
    >
      <DialogContent closeLabel={t("common.close")}>
        <form
          className="flex min-h-0 flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            if (!noteRequired || note.trim()) onConfirm(note.trim());
          }}
        >
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{text}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-3">
            <FormError error={error} />
            <Field
              id="tm-note"
              label={t("threat_model.note")}
              optionalLabel={noteRequired ? undefined : t("common.optional")}
            >
              <Textarea
                id="tm-note"
                rows={3}
                required={noteRequired}
                maxLength={2000}
                autoComplete="off"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </Field>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant={destructive ? "destructive" : "default"}
              disabled={busy || (noteRequired && !note.trim())}
              aria-busy={busy}
            >
              {busy ? <Spinner /> : null}
              {confirmLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Review of the pending proposal: the diff against the approved version (everything is "added"
 * when none is approved yet) and, for admins, approve (also with edits) and reject.
 */
export function ReviewPanel({
  project,
  proposal,
  approved,
  isAdmin,
  onDone,
}: {
  project: Project;
  proposal: ThreatModelVersionSummary;
  approved: ThreatModelVersionSummary | undefined;
  isAdmin: boolean;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const version = useRpc("threat_models.get", {
    project_id: project.id,
    version_id: proposal.id,
  });
  const diff = useRpc(
    "threat_models.diff",
    { project_id: project.id, from: approved?.id ?? proposal.id, to: proposal.id },
    { enabled: approved !== undefined },
  );
  const [mode, setMode] = useState<"approve" | "reject" | "edit" | null>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["threat_models.get"] });
    void qc.invalidateQueries({ queryKey: ["threat_models.versions"] });
    void qc.invalidateQueries({ queryKey: ["threat_models.diff"] });
  };
  const done = (msg: string) => {
    refresh();
    toast(msg);
    setMode(null);
    onDone();
  };
  const approve = useRpcMutation("threat_models.approve", {
    onSuccess: () => done(t("threat_model.approved_toast")),
  });
  const reject = useRpcMutation("threat_models.reject", {
    onSuccess: () => done(t("threat_model.rejected_toast")),
  });
  const close = () => {
    approve.reset();
    reject.reset();
    setMode(null);
  };

  const v: ThreatModelVersion | undefined = version.data;
  return (
    <Card className="p-5" data-testid="tm-review">
      <h3 className="text-sm font-semibold">
        {t("threat_model.review_title", { no: proposal.version_no })}
      </h3>
      <p className="mt-0.5 mb-4 text-[0.8125rem] text-muted-foreground">
        {approved
          ? t("threat_model.review_text", { no: approved.version_no })
          : t("threat_model.review_text_first")}
      </p>
      {version.isPending || (approved && diff.isPending) ? (
        <div aria-hidden="true">
          <Skeleton className="h-32" />
        </div>
      ) : version.isError || diff.isError ? (
        <ErrorState
          title={t("threat_model.review_load_error")}
          error={version.error ?? diff.error}
          onRetry={() => {
            void version.refetch();
            void diff.refetch();
          }}
        />
      ) : approved && diff.data ? (
        <DiffView changes={diff.data.changes} />
      ) : v ? (
        <ContentView content={v.content} />
      ) : null}
      {isAdmin && v ? (
        <div className="mt-5 flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button variant="destructive-outline" onClick={() => setMode("reject")}>
            <XIcon /> {t("threat_model.reject")}
          </Button>
          <Button variant="secondary" onClick={() => setMode("edit")}>
            <PencilIcon /> {t("threat_model.edit_and_approve")}
          </Button>
          <Button onClick={() => setMode("approve")}>
            <CheckIcon /> {t("threat_model.approve")}
          </Button>
        </div>
      ) : null}
      <NoteDialog
        open={mode === "approve"}
        title={t("threat_model.approve_title")}
        text={t("threat_model.approve_text")}
        confirmLabel={t("threat_model.approve")}
        noteRequired={false}
        busy={approve.isPending}
        error={approve.error}
        onClose={close}
        onConfirm={(note) => approve.mutate({ id: proposal.id, note: note || null })}
      />
      <NoteDialog
        open={mode === "reject"}
        title={t("threat_model.reject_title")}
        text={t("threat_model.reject_text")}
        confirmLabel={t("threat_model.reject")}
        noteRequired
        destructive
        busy={reject.isPending}
        error={reject.error}
        onClose={close}
        onConfirm={(note) => reject.mutate({ id: proposal.id, note })}
      />
      {v && mode === "edit" ? (
        <EditDialog
          open
          title={t("threat_model.edit_and_approve")}
          text={t("threat_model.edit_and_approve_text")}
          initial={v.content}
          busy={approve.isPending}
          error={approve.error}
          saveLabel={t("threat_model.approve")}
          onClose={close}
          onSave={(content, note) =>
            approve.mutate({ id: proposal.id, content, note: note || null })
          }
        />
      ) : null}
    </Card>
  );
}
