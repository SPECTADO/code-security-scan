import { useQueryClient } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { isApiError } from "@/api/errors";
import { useRpcMutation } from "@/api/queries";
import type { Project } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { accessTextKey, accessTone, lockedUntil, secondsUntil, stateLabelKey } from "./repoAccess";

/** Seconds left until `until` (ms), ticking once a second only while there is something to wait for. */
function useCountdown(until: number | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (until === null || until <= Date.now()) return;
    setNow(Date.now());
    const h = setInterval(() => {
      setNow(Date.now());
      if (Date.now() >= until) clearInterval(h);
    }, 500);
    return () => clearInterval(h);
  }, [until]);
  return secondsUntil(until, now);
}

/**
 * The "Check again" action (ADR 0052). Open to resolvers and administrators (`may_check`); the
 * server limits it, and this shows its answer: disabled with a countdown from the next allowed
 * time or from the refusal's `retry_after_seconds`. Readers get no button.
 */
export function RepoAccessCheck({ project }: { project: Project }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const access = project.repo_access;
  const [localUntil, setLocalUntil] = useState<number | null>(null);
  const until = lockedUntil(access?.next_manual_check_at, localUntil);
  const wait = useCountdown(until);
  const check = useRpcMutation("projects.repo_access.check", {
    onSuccess: (r) => {
      setLocalUntil(Date.parse(r.next_manual_check_at));
      toast(r.job_id === null ? t("access.check_already") : t("access.check_queued"));
      void qc.invalidateQueries({ queryKey: ["projects.get", { id: project.id }] });
    },
    onError: (e) => {
      if (isApiError(e) && e.code === "too_many_requests" && e.retryAfterSeconds) {
        setLocalUntil(Date.now() + e.retryAfterSeconds * 1000);
      }
    },
  });
  if (!access) return null;
  if (!access.may_check) {
    return <p className="text-xs text-subtle-foreground">{t("access.check_reader_note")}</p>;
  }
  const waiting = wait > 0;
  const refused = check.error;
  let refusal: string | null = null;
  if (isApiError(refused)) {
    if (refused.code === "too_many_requests") {
      refusal = t("access.check_limit", {
        seconds: Math.max(wait, refused.retryAfterSeconds ?? 0),
      });
    } else if (refused.code === "validation_failed" && refused.fieldReason("github_credential")) {
      refusal = t("access.check_no_credential");
    }
  }
  return (
    <div className="flex flex-col gap-2">
      <div>
        <Button
          size="sm"
          variant="secondary"
          disabled={waiting || check.isPending}
          aria-busy={check.isPending}
          onClick={() => check.mutate({ project_id: project.id })}
        >
          {check.isPending ? <Spinner /> : <RefreshCwIcon aria-hidden="true" />}
          {check.isPending
            ? t("access.check_busy")
            : waiting
              ? t("access.check_wait", { seconds: wait })
              : t("access.check")}
        </Button>
      </div>
      {refused ? (
        <Alert tone={refusal ? "warn" : "error"}>
          {refusal ?? (isApiError(refused) ? refused.code : t("errors.unexpected_response"))}
        </Alert>
      ) : null}
    </div>
  );
}

/** The state, the plain reason, the time of the last check and the way to check again. */
export function RepoAccessSummary({
  project,
  compact = false,
}: {
  project: Project;
  /** Without the administrator's token lines and expiry warning (inside the start dialog). */
  compact?: boolean;
}) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const access = project.repo_access;
  if (!access) return null;
  const admin = access.admin;
  return (
    <div className="flex flex-col gap-3" data-testid="repo-access">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={accessTone(access.state)} data-testid="repo-access-state">
          {t(stateLabelKey(access.state))}
        </Badge>
        <span className="text-[0.8125rem] text-muted-foreground">
          {access.checked_at ? (
            <time dateTime={access.checked_at} title={formatDateTime(access.checked_at)}>
              {t("access.checked", { when: formatRelative(access.checked_at) })}
            </time>
          ) : (
            t("access.never_checked")
          )}
        </span>
      </div>
      <p className="text-sm text-foreground/90">{t(accessTextKey(access))}</p>
      {admin && !compact ? (
        <p className="text-xs text-subtle-foreground">
          {t("access.admin_token", { name: admin.credential.name })}
          {admin.http_status !== null
            ? ` · ${t("access.admin_http", { status: admin.http_status })}`
            : ""}
        </p>
      ) : null}
      {!compact && admin?.expiry_warning && admin.token_expires_at ? (
        <Alert tone="warn">
          {t("access.expiry_warning", { when: formatRelative(admin.token_expires_at) })}
        </Alert>
      ) : null}
      <RepoAccessCheck project={project} />
    </div>
  );
}

/** Overview card; nothing for a project without a credential (a public repository needs none). */
export function RepoAccessCard({ project }: { project: Project }) {
  const { t } = useI18n();
  if (!project.repo_access) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("access.title")}</CardTitle>
          <CardDescription>{t("access.hint")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <RepoAccessSummary project={project} />
      </CardContent>
    </Card>
  );
}
