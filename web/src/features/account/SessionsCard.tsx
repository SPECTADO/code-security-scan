import { useQueryClient } from "@tanstack/react-query";
import { LogOutIcon, MonitorIcon, MonitorSmartphoneIcon, SmartphoneIcon } from "lucide-react";
import { useState } from "react";
import { getWsClient } from "@/api/connection";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { SessionSummary } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useAsyncAction } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { useDeviceLabel } from "./hooks";
import { describeUserAgent, distinctMethods, sortSessions } from "./logic";
import { Row, RowIcon, RowsSkeleton, SecurityCard } from "./parts";

const LIST_KEY = ["me.sessions.list"] as const;

function SessionRow({
  s,
  busy,
  onRevoke,
}: {
  s: SessionSummary;
  busy: boolean;
  onRevoke: () => void;
}) {
  const { t, formatDate, formatRelative, formatDateTime } = useI18n();
  const deviceLabel = useDeviceLabel();
  const device = describeUserAgent(s.user_agent);
  const label = deviceLabel(device) ?? t("account.session_unknown_device");
  const methods = distinctMethods(s.auth_methods)
    .map((m) => t(`account.method_${m}`))
    .join(" + ");
  return (
    <Row
      lead={<RowIcon icon={device.mobile ? SmartphoneIcon : MonitorIcon} />}
      title={
        <>
          <span className="min-w-0 truncate" title={s.user_agent ?? undefined}>
            {label}
          </span>
          {s.current ? <Badge tone="accent">{t("account.session_current")}</Badge> : null}
          {/* A password was given but the second factor or forced step is still open. */}
          {s.state !== "full" ? <Badge tone="warn">{t("account.session_pending")}</Badge> : null}
        </>
      }
      meta={
        <>
          <span className="flex flex-wrap gap-x-1.5">
            {s.ip ? <span className="font-mono text-xs leading-5">{s.ip}</span> : null}
            {s.ip ? <span aria-hidden="true">·</span> : null}
            <time dateTime={s.last_seen_at} title={formatDateTime(s.last_seen_at)}>
              {s.current
                ? t("account.session_active_now")
                : t("account.session_seen", { when: formatRelative(s.last_seen_at) })}
            </time>
          </span>
          <span className="block text-subtle-foreground">
            {t("account.session_signed_in", { date: formatDate(s.created_at) })}
            {methods ? ` · ${methods}` : null}
          </span>
        </>
      }
      actions={
        s.current ? null : (
          <Button
            variant="ghost"
            onClick={onRevoke}
            disabled={busy}
            aria-label={`${t("account.session_revoke")}: ${label}`}
            className="hover:text-destructive"
          >
            <LogOutIcon /> {t("account.session_revoke")}
          </Button>
        )
      }
    />
  );
}

export function SessionsCard() {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  // Refetched now and then: a new sign-in elsewhere sends no event (revocations do).
  const list = useRpc("me.sessions.list", undefined, { refetchInterval: 60_000 });
  const [othersOpen, setOthersOpen] = useState(false);
  const revokeAll = useAsyncAction();
  const revoke = useRpcMutation("me.sessions.revoke", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: LIST_KEY });
      toast(t("account.session_revoked"));
    },
    onError: (e) => {
      void qc.invalidateQueries({ queryKey: LIST_KEY });
      toast(errorText(t, e), "error");
    },
  });
  const sessions = list.data ? sortSessions(list.data) : [];
  const others = sessions.filter((s) => !s.current);

  // There is no bulk method: revoke one by one; a session already gone (not_found) is fine.
  const revokeOthers = () =>
    void revokeAll.run(async () => {
      const ws = getWsClient();
      const results = await Promise.allSettled(
        others.map((s) => ws.rpc("me.sessions.revoke", { id: s.id })),
      );
      void qc.invalidateQueries({ queryKey: LIST_KEY });
      const failed = results.find(
        (r): r is PromiseRejectedResult =>
          r.status === "rejected" &&
          !(r.reason && (r.reason as { code?: string }).code === "not_found"),
      );
      if (failed) throw failed.reason;
      toast(t("account.sessions_others_revoked"));
      setOthersOpen(false);
    });

  return (
    <SecurityCard
      id="sec-sessions"
      icon={MonitorSmartphoneIcon}
      title={t("account.sessions_title")}
      badge={list.data ? <Badge tone="neutral">{list.data.length}</Badge> : null}
      hint={t("account.sessions_hint")}
      actions={
        others.length > 0 ? (
          <Button
            variant="destructive-outline"
            onClick={() => setOthersOpen(true)}
            className="w-full sm:w-auto"
          >
            <LogOutIcon /> {t("account.sessions_revoke_others")}
          </Button>
        ) : null
      }
    >
      {list.isPending ? (
        <RowsSkeleton rows={2} />
      ) : list.isError ? (
        <ErrorState
          title={t("account.sessions_load_error")}
          error={list.error}
          onRetry={() => void list.refetch()}
          className="py-8"
        />
      ) : (
        <>
          <ul className="divide-y divide-border" aria-label={t("account.sessions_title")}>
            {sessions.map((s) => (
              <SessionRow
                key={s.id}
                s={s}
                busy={revoke.isPending && revoke.variables?.id === s.id}
                onRevoke={() => revoke.mutate({ id: s.id })}
              />
            ))}
          </ul>
          {others.length === 0 ? (
            <p className="border-t border-border bg-muted/30 px-4 py-3 text-[0.8125rem] text-muted-foreground sm:px-5">
              {t("account.sessions_only_this")}
            </p>
          ) : null}
        </>
      )}
      <ConfirmDialog
        open={othersOpen}
        onOpenChange={(o) => {
          if (!o) revokeAll.setError(null);
          setOthersOpen(o);
        }}
        title={t("account.sessions_revoke_others_title")}
        text={t("account.sessions_revoke_others_text", { count: others.length })}
        confirmLabel={t("account.sessions_revoke_others")}
        destructive
        busy={revokeAll.busy}
        error={revokeAll.error}
        onConfirm={revokeOthers}
      />
    </SecurityCard>
  );
}
