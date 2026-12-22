import { useQueryClient } from "@tanstack/react-query";
import { FileSearchIcon, PencilIcon, ShieldCheckIcon } from "lucide-react";
import { useState } from "react";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, ThreatModelStatus, ThreatModelVersionSummary } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useTopic } from "@/features/admin/hooks";
import { type MessageKey, useI18n } from "@/i18n";
import { ChangeRequestDialog, ChangeRequestsCard } from "./ChangeRequests";
import { ContentView, DiffView } from "./ContentView";
import { currentApproved, isPreliminary, pendingProposal } from "./logic";
import { PreliminaryPanel } from "./PreliminaryPanel";
import { EditDialog, ReviewPanel } from "./ReviewPanel";

const STATUS_TONE: Record<ThreatModelStatus, "ok" | "warn" | "error" | "neutral" | "info"> = {
  approved: "ok",
  proposed: "warn",
  rejected: "error",
  superseded: "neutral",
  draft: "info",
};

function StatusBadge({ status }: { status: ThreatModelStatus }) {
  const { t } = useI18n();
  return (
    <Badge tone={STATUS_TONE[status]}>{t(`threat_model.status_${status}` as MessageKey)}</Badge>
  );
}

function VersionHistory({
  versions,
  selected,
  onSelect,
}: {
  versions: readonly ThreatModelVersionSummary[];
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const { t, formatDateTime } = useI18n();
  const sorted = [...versions].sort((a, b) => b.version_no - a.version_no);
  return (
    <Card className="p-5">
      <h3 className="text-sm font-semibold">{t("threat_model.history_title")}</h3>
      <ul className="mt-3 flex flex-col divide-y divide-border">
        {sorted.map((v) => (
          <li
            key={v.id}
            className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 first:pt-0 last:pb-0"
          >
            <span className="w-10 text-sm font-medium tabular-nums">v{v.version_no}</span>
            <StatusBadge status={v.status} />
            <span className="text-[0.8125rem] text-muted-foreground">
              {t(`threat_model.origin_${v.origin}` as MessageKey)}
              {v.decided_by ? ` · ${v.decided_by.display_name}` : ""}
              {" · "}
              {formatDateTime(v.decided_at ?? v.created_at)}
            </span>
            <Button
              variant={selected === v.id ? "secondary" : "ghost"}
              size="sm"
              className="ml-auto"
              aria-pressed={selected === v.id}
              onClick={() => onSelect(selected === v.id ? null : v.id)}
            >
              {selected === v.id ? t("threat_model.hide_version") : t("threat_model.view_version")}
            </Button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function SelectedVersion({
  project,
  version,
  approved,
  onClose,
}: {
  project: Project;
  version: ThreatModelVersionSummary;
  approved: ThreatModelVersionSummary | undefined;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const data = useRpc("threat_models.get", { project_id: project.id, version_id: version.id });
  const [compare, setCompare] = useState(false);
  const canCompare = approved !== undefined && approved.id !== version.id;
  const diff = useRpc(
    "threat_models.diff",
    { project_id: project.id, from: approved?.id ?? version.id, to: version.id },
    { enabled: compare && canCompare },
  );
  return (
    <Card className="p-5" data-testid="tm-selected">
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold">
          {t("threat_model.viewing", { no: version.version_no })}
        </h3>
        <StatusBadge status={version.status} />
        <span className="ml-auto flex items-center gap-2">
          {canCompare ? (
            <label className="flex items-center gap-2 text-[0.8125rem] text-muted-foreground">
              <input
                type="checkbox"
                className="size-4 accent-[var(--primary)]"
                checked={compare}
                onChange={(e) => setCompare(e.target.checked)}
              />
              {t("threat_model.compare_with_approved")}
            </label>
          ) : null}
          <Button variant="ghost" size="sm" onClick={onClose}>
            {t("threat_model.back_to_approved")}
          </Button>
        </span>
      </div>
      {data.isPending ? (
        <Skeleton className="h-40" aria-hidden="true" />
      ) : data.isError ? (
        <ErrorState
          title={t("threat_model.load_error")}
          error={data.error}
          onRetry={() => void data.refetch()}
        />
      ) : compare && canCompare ? (
        diff.data ? (
          <DiffView changes={diff.data.changes} />
        ) : (
          <Skeleton className="h-24" aria-hidden="true" />
        )
      ) : (
        <ContentView content={data.data.content} />
      )}
    </Card>
  );
}

/** Project › Threat model (§ 16, § 22): readable approved version, review of proposals, requests. */
export function ThreatModelTab({ project }: { project: Project }) {
  const { t, formatDateTime } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const isAdmin = project.my_access === "admin";
  const canPropose = project.my_access === "admin" || project.my_access === "resolver";
  const versions = useRpc("threat_models.versions", { project_id: project.id });
  const approvedModel = useRpc(
    "threat_models.get",
    { project_id: project.id },
    {
      retry: (n, e) => n < 2 && !(isApiError(e) && e.code === "not_found"),
    },
  );
  useTopic(`project:${project.id}`);
  const [selected, setSelected] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [requesting, setRequesting] = useState(false);

  const edit = useRpcMutation("threat_models.edit", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["threat_models.get"] });
      void qc.invalidateQueries({ queryKey: ["threat_models.versions"] });
      toast(t("threat_model.saved_toast"));
      setEditing(false);
    },
  });

  const noApproved = isApiError(approvedModel.error) && approvedModel.error.code === "not_found";
  if (versions.isPending || (approvedModel.isPending && !noApproved)) {
    return (
      <div className="flex flex-col gap-4" aria-hidden="true">
        <Skeleton className="h-16 rounded-xl" />
        <Skeleton className="h-72 rounded-xl" />
      </div>
    );
  }
  if (versions.isError || (approvedModel.isError && !noApproved)) {
    return (
      <Card>
        <ErrorState
          title={t("threat_model.load_error")}
          error={versions.error ?? approvedModel.error}
          onRetry={() => {
            void versions.refetch();
            void approvedModel.refetch();
          }}
        />
      </Card>
    );
  }

  const list = versions.data;
  const approved = currentApproved(list);
  const proposal = pendingProposal(list);
  const selectedVersion = selected ? list.find((v) => v.id === selected) : undefined;
  // The preliminary draft from the profile is not the approved model (ADR 0050): it has its own
  // labelled panel and never feeds the edit and change request actions.
  const prelim =
    approvedModel.data && isPreliminary(approvedModel.data) && !proposal
      ? approvedModel.data
      : undefined;
  const content = prelim ? null : (approvedModel.data?.content ?? null);

  return (
    <section aria-labelledby="tm-title" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 id="tm-title" className="text-[1.125rem] leading-7 font-semibold tracking-tight">
            {t("threat_model.title")}
          </h2>
          <p className="text-sm text-muted-foreground">
            {approved
              ? t("threat_model.approved_line", {
                  no: approved.version_no,
                  who: approved.decided_by?.display_name ?? t("threat_model.unknown_user"),
                  when: formatDateTime(approved.decided_at ?? approved.created_at),
                })
              : t("threat_model.no_approved_line")}
          </p>
        </div>
        <div className="flex gap-2">
          {canPropose && content ? (
            <Button variant="secondary" onClick={() => setRequesting(true)}>
              {t("threat_model.cr_open")}
            </Button>
          ) : null}
          {isAdmin && content ? (
            <Button onClick={() => setEditing(true)}>
              <PencilIcon /> {t("threat_model.edit")}
            </Button>
          ) : null}
        </div>
      </div>

      {proposal ? (
        <Alert tone="warn">
          <p className="font-medium">
            {t("threat_model.proposed_banner_title", { no: proposal.version_no })}
          </p>
          <p>
            {isAdmin
              ? t("threat_model.proposed_banner_admin")
              : t("threat_model.proposed_banner_member")}
          </p>
        </Alert>
      ) : null}
      {!approved ? <Alert tone="info">{t("threat_model.unapproved_note")}</Alert> : null}

      {proposal ? (
        <ReviewPanel
          project={project}
          proposal={proposal}
          approved={approved}
          isAdmin={isAdmin}
          onDone={() => setSelected(null)}
        />
      ) : null}

      {prelim && !selectedVersion ? <PreliminaryPanel version={prelim} isAdmin={isAdmin} /> : null}

      {selectedVersion ? (
        <SelectedVersion
          project={project}
          version={selectedVersion}
          approved={approved}
          onClose={() => setSelected(null)}
        />
      ) : prelim ? null : content ? (
        <Card className="p-5" data-testid="tm-approved">
          <ContentView content={content} />
        </Card>
      ) : (
        <Card>
          <EmptyState
            icon={proposal ? FileSearchIcon : ShieldCheckIcon}
            title={t("threat_model.empty_title")}
            text={proposal ? t("threat_model.empty_text_proposal") : t("threat_model.empty_text")}
          />
        </Card>
      )}

      <ChangeRequestsCard
        project={project}
        approved={approved}
        versions={list}
        content={content}
        isAdmin={isAdmin}
      />
      {list.length > 0 ? (
        <VersionHistory versions={list} selected={selected} onSelect={setSelected} />
      ) : null}

      {editing && content && approved ? (
        <EditDialog
          open
          title={t("threat_model.edit_title")}
          text={t("threat_model.edit_text")}
          initial={content}
          busy={edit.isPending}
          error={edit.error}
          saveLabel={t("threat_model.save_new_version")}
          onClose={() => {
            edit.reset();
            setEditing(false);
          }}
          onSave={(c, note) =>
            edit.mutate({
              project_id: project.id,
              base_version_id: approved.id,
              content: c,
              note: note || null,
            })
          }
        />
      ) : null}
      <ChangeRequestDialog project={project} open={requesting} onOpenChange={setRequesting} />
    </section>
  );
}
