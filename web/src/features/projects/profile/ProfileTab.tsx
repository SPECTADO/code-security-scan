import { useQueryClient } from "@tanstack/react-query";
import { CompassIcon, HourglassIcon, RefreshCwIcon, XIcon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { rpcKey, useRpc, useRpcMutation } from "@/api/queries";
import type { Project } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { NativeSelect } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { useTopic } from "@/features/admin/hooks";
import { shortSha } from "@/features/scans/logic";
import { type MessageKey, useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { ArchitectureMapCard } from "./ArchitectureMap";
import { canRefreshWithModel, isModelRunActive } from "./logic";
import {
  CostCard,
  FocusAreasCard,
  ModelStateNotice,
  StatsCard,
  SummaryCard,
  TechnologiesCard,
} from "./parts";

function ProfileSkeleton() {
  return (
    <div className="flex flex-col gap-4" aria-hidden="true">
      <div className="grid gap-4 lg:grid-cols-3">
        <Skeleton className="h-44 rounded-xl lg:col-span-2" />
        <Skeleton className="h-44 rounded-xl" />
      </div>
      <Skeleton className="h-56 rounded-xl" />
      <Skeleton className="h-96 rounded-xl" />
    </div>
  );
}

/** Project › Profile (docs/design/stage2.md § 31.13): what the project is made of, and where to look. */
export function ProfileTab({ project }: { project: Project }) {
  const { t, formatRelative } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  useTopic(`project:${project.id}`);
  const [versionId, setVersionId] = useState<string | null>(null);
  const res = useRpc(
    "projects.profile.get",
    { project_id: project.id, ...(versionId ? { version_id: versionId } : {}) },
    {
      refetchInterval: (q) => {
        const s = q.state.data?.profile?.model_status;
        return s && isModelRunActive(s) ? 2000 : false;
      },
    },
  );
  const versions = useRpc("projects.profile.versions", { project_id: project.id });
  const isAdmin = project.my_access === "admin";
  const done = () => void qc.invalidateQueries({ queryKey: ["projects.profile.get"] });
  const refresh = useRpcMutation("projects.profile.refresh", {
    onSuccess: () => {
      toast(t("profile.refresh_started"));
      done();
      void qc.invalidateQueries({
        queryKey: rpcKey("projects.profile.versions", { project_id: project.id }),
      });
    },
  });
  const cancel = useRpcMutation("projects.profile.cancel", {
    onSuccess: () => {
      toast(t("profile.cancelled"));
      done();
    },
  });

  if (res.isPending) return <ProfileSkeleton />;
  if (res.isError)
    return (
      <Card>
        <ErrorState
          title={t("profile.load_error")}
          error={res.error}
          onRetry={() => void res.refetch()}
        />
      </Card>
    );

  const { profile, waiting_for } = res.data;
  if (!profile) {
    const key = waiting_for ?? "first_scan";
    return (
      <Card data-testid="profile-waiting">
        <EmptyState
          icon={key === "first_scan" ? HourglassIcon : CompassIcon}
          title={t(`profile.waiting_${key}_title` as MessageKey)}
          text={t(`profile.waiting_${key}_text` as MessageKey)}
          action={
            key === "no_scan" ? (
              <Button asChild variant="secondary">
                <Link to={`/projects/${project.id}/scans`}>{t("profile.waiting_open_scans")}</Link>
              </Button>
            ) : undefined
          }
        />
      </Card>
    );
  }

  const running = isModelRunActive(profile.model_status);
  const latest = versions.data?.[0]?.id === profile.id || !versionId;
  return (
    <div className="flex flex-col gap-5" data-testid="profile-tab">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div className="min-w-0">
          <h2 className="text-base font-semibold">{t("profile.title")}</h2>
          <p className="mt-0.5 max-w-[68ch] text-[0.8125rem] leading-5 text-muted-foreground text-pretty">
            {t("profile.subtitle")}
          </p>
          <p className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-muted-foreground">
            <Badge tone="outline">{t("profile.version_n", { n: profile.version_no })}</Badge>
            <span>{t("profile.built", { when: formatRelative(profile.created_at) })}</span>
            <span className="font-mono">
              {t("profile.commit", { sha: shortSha(profile.commit_sha) })}
            </span>
          </p>
        </div>
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center lg:justify-end">
          {(versions.data?.length ?? 0) > 1 ? (
            <NativeSelect
              aria-label={t("profile.version_label")}
              value={versionId ?? profile.id}
              onChange={(e) =>
                setVersionId(e.target.value === versions.data?.[0]?.id ? null : e.target.value)
              }
              className="sm:w-64"
            >
              {versions.data?.map((v) => (
                <option key={v.id} value={v.id}>
                  {t("profile.version_option", {
                    n: v.version_no,
                    when: formatRelative(v.created_at),
                    commit: shortSha(v.commit_sha),
                  })}
                </option>
              ))}
            </NativeSelect>
          ) : null}
          {isAdmin && latest ? (
            <>
              {running ? (
                <Button
                  variant="secondary"
                  onClick={() => cancel.mutate({ project_id: project.id })}
                  disabled={cancel.isPending}
                >
                  <XIcon /> {t("profile.cancel")}
                </Button>
              ) : null}
              {canRefreshWithModel(profile.model_status) ||
              profile.model_status === "deferred_daily_limit" ? (
                <Button
                  variant="secondary"
                  onClick={() => refresh.mutate({ project_id: project.id, model_layer: true })}
                  disabled={refresh.isPending || running}
                >
                  {refresh.isPending ? <Spinner className="size-4" /> : <RefreshCwIcon />}
                  {refresh.isPending ? t("profile.refreshing") : t("profile.refresh")}
                </Button>
              ) : null}
              <Button
                variant="ghost"
                onClick={() => refresh.mutate({ project_id: project.id, model_layer: false })}
                disabled={refresh.isPending || running}
              >
                {t("profile.refresh_without_model")}
              </Button>
            </>
          ) : null}
        </div>
      </div>
      {refresh.isError ? (
        <p className="text-[0.8125rem] text-destructive" role="alert">
          {t("profile.refresh_failed")} {errorText(t, refresh.error)}
        </p>
      ) : null}

      <ModelStateNotice status={profile.model_status} profile={profile} canConfigure={isAdmin} />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <SummaryCard layer={profile.model_layer} />
        </div>
        <CostCard profile={profile} />
      </div>

      <StatsCard stats={profile.stats} />
      <TechnologiesCard techs={profile.technologies} />
      <ArchitectureMapCard
        map={profile.architecture_map}
        layer={profile.model_layer}
        repoUrl={project.repo_url}
        commit={profile.commit_sha}
      />
      <FocusAreasCard layer={profile.model_layer} nodes={profile.architecture_map.nodes} />
      <p className="text-xs text-subtle-foreground">{t("profile.not_a_scan")}</p>
    </div>
  );
}
