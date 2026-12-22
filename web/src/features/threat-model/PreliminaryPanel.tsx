import { useQueryClient } from "@tanstack/react-query";
import { CheckIcon, XIcon } from "lucide-react";
import { useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { ThreatModelVersion, TmThreat } from "@/api/types";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { type MessageKey, useI18n } from "@/i18n";
import { ContentView } from "./ContentView";
import { NoteDialog } from "./ReviewPanel";

/** One threat of the list: rank, title as plain text, CWE ids and who put it there. */
function ThreatRow({ threat }: { threat: TmThreat }) {
  const { t } = useI18n();
  return (
    <li className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2.5 first:pt-0 last:pb-0">
      <span className="w-6 text-sm font-medium tabular-nums text-muted-foreground">
        {threat.rank}
      </span>
      {/* Model text is shown as text only (React escapes it); never as markup. */}
      <span className="min-w-0 flex-1 text-sm">{threat.title}</span>
      <span className="text-[0.8125rem] text-muted-foreground">
        {t("threat_model.prelim_threat_cwe", { cwe: threat.cwe.join(", ") })}
      </span>
      <Badge tone={threat.origin === "model" ? "info" : "neutral"}>
        {t(`threat_model.prelim_threat_origin_${threat.origin}` as MessageKey)}
      </Badge>
    </li>
  );
}

/**
 * The preliminary threat model made from the project profile (ADR 0050, § 36.5): clearly
 * labelled, never approved by itself, with the ranked threat list and what the draft says. A
 * project admin approves it as it is or rejects it (the note is required).
 */
export function PreliminaryPanel({
  version,
  isAdmin,
}: {
  version: ThreatModelVersion;
  isAdmin: boolean;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [mode, setMode] = useState<"approve" | "reject" | null>(null);
  const done = (msg: string) => {
    void qc.invalidateQueries({ queryKey: ["threat_models.get"] });
    void qc.invalidateQueries({ queryKey: ["threat_models.versions"] });
    toast(msg);
    setMode(null);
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
  const fill = version.preliminary_fill ?? "rules";
  return (
    <section aria-labelledby="tm-prelim-title" className="flex flex-col gap-4">
      <Alert tone="info">
        <p id="tm-prelim-title" className="flex flex-wrap items-center gap-2 font-medium">
          {t("threat_model.prelim_title")}
          <Badge tone="info" data-testid="tm-prelim-label">
            {t("threat_model.prelim_label")}
          </Badge>
        </p>
        <p>{t("threat_model.prelim_text")}</p>
        <p className="text-muted-foreground">
          {t(`threat_model.prelim_fill_${fill}` as MessageKey)}
        </p>
      </Alert>
      <Card className="p-5" data-testid="tm-prelim-threats">
        <h3 className="text-sm font-semibold">{t("threat_model.prelim_threats_title")}</h3>
        {version.threats.some((x) => x.origin === "model") ? (
          <p className="mt-0.5 text-[0.8125rem] text-muted-foreground">
            {t("threat_model.prelim_threats_note")}
          </p>
        ) : null}
        {version.threats.length === 0 ? (
          <p className="mt-3 text-sm text-muted-foreground">
            {t("threat_model.prelim_no_threats")}
          </p>
        ) : (
          <ul className="mt-3 flex flex-col divide-y divide-border">
            {[...version.threats]
              .sort((a, b) => a.rank - b.rank)
              .map((th) => (
                <ThreatRow key={th.id} threat={th} />
              ))}
          </ul>
        )}
        {isAdmin ? (
          <div className="mt-5 flex flex-wrap justify-end gap-2 border-t border-border pt-4">
            <Button variant="destructive-outline" onClick={() => setMode("reject")}>
              <XIcon /> {t("threat_model.reject")}
            </Button>
            <Button onClick={() => setMode("approve")}>
              <CheckIcon /> {t("threat_model.approve")}
            </Button>
          </div>
        ) : null}
      </Card>
      <Card className="p-5" data-testid="tm-prelim-content">
        <h3 className="mb-3 text-sm font-semibold">{t("threat_model.prelim_content_title")}</h3>
        <ContentView content={version.content} />
      </Card>
      <NoteDialog
        open={mode === "approve"}
        title={t("threat_model.prelim_approve_title")}
        text={t("threat_model.prelim_approve_text")}
        confirmLabel={t("threat_model.approve")}
        noteRequired={false}
        busy={approve.isPending}
        error={approve.error}
        onClose={close}
        onConfirm={(note) => approve.mutate({ id: version.id, note: note || null })}
      />
      <NoteDialog
        open={mode === "reject"}
        title={t("threat_model.prelim_reject_title")}
        text={t("threat_model.prelim_reject_text")}
        confirmLabel={t("threat_model.reject")}
        noteRequired
        destructive
        busy={reject.isPending}
        error={reject.error}
        onClose={close}
        onConfirm={(note) => reject.mutate({ id: version.id, note })}
      />
    </section>
  );
}
