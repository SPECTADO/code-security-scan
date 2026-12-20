import { useQueryClient } from "@tanstack/react-query";
import {
  CalendarClockIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  Trash2Icon,
} from "lucide-react";
import { type FormEvent, useEffect, useMemo, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, PutScheduleParams, ScanSchedule } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { describedBy, Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch, SwitchField } from "@/components/ui/switch";
import { useTopic } from "@/features/admin/hooks";
import { fieldReason, serverFieldErrors } from "@/features/admin/scan-settings/reasons";
import { FormError } from "@/features/auth/shared";
import { useScanAvailability } from "@/features/scans/availability";
import { blocksSchedule, type ChoosableKind, isChoosableKind } from "@/features/scans/logic";
import { ScanKindChoice } from "@/features/scans/parts";
import { type MessageKey, useI18n } from "@/i18n";
import { CRON_PRESETS, describeCron, isValidTimeZone, minGapMinutes, nextRuns } from "./cron";
import { ProjectSettingsNav } from "./SettingsNav";
import { useCronText } from "./useCronText";

function RunList({ runs, tz }: { runs: string[]; tz: string }) {
  const { locale } = useI18n();
  const fmt = useMemo(
    () =>
      new Intl.DateTimeFormat(locale === "cs" ? "cs-CZ" : "en-GB", {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone: isValidTimeZone(tz) ? tz : "UTC",
      }),
    [locale, tz],
  );
  return (
    <ol className="flex flex-col gap-0.5 text-[0.8125rem] text-muted-foreground tabular-nums">
      {runs.map((r) => (
        <li key={r}>
          <time dateTime={r}>{fmt.format(new Date(r))}</time>
        </li>
      ))}
    </ol>
  );
}

function ScheduleDialog({
  project,
  open,
  schedule,
  onClose,
}: {
  project: Project;
  open: boolean;
  schedule: ScanSchedule | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const cronText = useCronText();
  const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  const [cron, setCron] = useState("0 2 * * *");
  const [tz, setTz] = useState("UTC");
  const [branch, setBranch] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [kind, setKind] = useState<ChoosableKind>("full");
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (!open) return;
    setCron(schedule?.cron ?? "0 2 * * *");
    setTz(schedule?.time_zone ?? "UTC");
    setBranch(schedule?.branch ?? "");
    setEnabled(schedule?.enabled ?? true);
    setKind(isChoosableKind(schedule?.kind) ? schedule.kind : "full");
    setTouched(false);
  }, [open, schedule]);

  // A schedule is checked when it fires: only the missing models make a type unusable here.
  const availability = useScanAvailability(project.id, open);
  const put = useRpcMutation("projects.schedules.put", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects.schedules.list"] });
      toast(t("scan_settings.schedule_saved"));
      onClose();
    },
  });
  const server = serverFieldErrors(t, put.error);
  const text = cron.trim();
  const description = describeCron(text);
  const tzOk = isValidTimeZone(tz.trim());
  const runs = useMemo(() => (tzOk ? nextRuns(text, tz.trim(), 3) : []), [text, tz, tzOk]);
  const gap = useMemo(() => (tzOk ? minGapMinutes(text, tz.trim()) : Infinity), [text, tz, tzOk]);
  const cronError =
    description.kind === "invalid" ? "invalid_cron" : gap < 15 ? "too_frequent" : null;
  const errors = {
    cron: touched && cronError ? fieldReason(t, cronError) : server.cron,
    time_zone: touched && !tzOk ? fieldReason(t, "invalid_time_zone") : server.time_zone,
  };
  const zones = useMemo(() => {
    try {
      return (
        (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.(
          "timeZone",
        ) ?? []
      );
    } catch {
      return [];
    }
  }, []);
  const close = (o: boolean) => {
    if (o) return;
    put.reset();
    onClose();
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (cronError || !tzOk) return;
    const p: PutScheduleParams = {
      project_id: project.id,
      id: schedule?.id ?? null,
      cron: text,
      time_zone: tz.trim() || "UTC",
      branch: branch.trim() || null,
      enabled,
      kind,
    };
    put.mutate(p);
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>
              {schedule
                ? t("scan_settings.schedule_edit_title")
                : t("scan_settings.schedule_new_title")}
            </DialogTitle>
            <DialogDescription>{t("scan_settings.schedule_form_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {put.error && Object.keys(server).length === 0 ? <FormError error={put.error} /> : null}
            <Field
              id="sch-cron"
              label={t("scan_settings.cron")}
              help={t("scan_settings.cron_help")}
              error={errors.cron}
            >
              <Input
                id="sch-cron"
                name="cron"
                required
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={cron}
                onChange={(e) => setCron(e.target.value)}
                aria-invalid={Boolean(errors.cron) || undefined}
                aria-describedby={describedBy("sch-cron", errors.cron, true)}
              />
            </Field>
            <fieldset className="flex min-w-0 flex-wrap gap-1.5">
              <legend className="sr-only">{t("scan_settings.cron_presets")}</legend>
              {CRON_PRESETS.map((p) => (
                <Button key={p.id} variant="secondary" size="sm" onClick={() => setCron(p.cron)}>
                  {t(`scan_settings.preset_${p.id}` as MessageKey)}
                </Button>
              ))}
            </fieldset>
            <div
              className="rounded-lg border border-border bg-muted/40 p-3"
              aria-live="polite"
              data-testid="cron-preview"
            >
              <p className="text-sm font-medium">{cronText(text)}</p>
              {runs.length > 0 ? (
                <>
                  <p className="mt-2 mb-1 text-xs text-subtle-foreground">
                    {t("scan_settings.next_runs_preview", { tz: tz.trim() || "UTC" })}
                  </p>
                  <RunList runs={runs} tz={tz.trim()} />
                </>
              ) : null}
            </div>
            <Field
              id="sch-tz"
              label={t("scan_settings.time_zone")}
              help={t("scan_settings.time_zone_help")}
              error={errors.time_zone}
              trailing={
                tz !== browserTz && isValidTimeZone(browserTz) ? (
                  <button
                    type="button"
                    className="text-[0.8125rem] text-link hover:underline"
                    onClick={() => setTz(browserTz)}
                  >
                    {t("scan_settings.use_browser_tz", { tz: browserTz })}
                  </button>
                ) : null
              }
            >
              <Input
                id="sch-tz"
                name="time_zone"
                list="sch-tz-list"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                value={tz}
                onChange={(e) => setTz(e.target.value)}
                aria-invalid={Boolean(errors.time_zone) || undefined}
              />
              <datalist id="sch-tz-list">
                {zones.map((z) => (
                  <option key={z} value={z} />
                ))}
              </datalist>
            </Field>
            <ScanKindChoice
              name="schedule-kind"
              value={kind}
              onChange={setKind}
              project={project}
              availability={availability.data?.kinds}
              loading={availability.isPending}
              failed={availability.isError}
              blocks={blocksSchedule}
            />
            <Field
              id="sch-branch"
              label={t("scan_settings.schedule_branch")}
              optionalLabel={t("common.optional")}
              help={t("scan_settings.schedule_branch_help", { branch: project.default_branch })}
              error={server.branch}
            >
              <Input
                id="sch-branch"
                name="branch"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                placeholder={project.default_branch}
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
              />
            </Field>
            <SwitchField
              id="sch-enabled"
              label={t("scan_settings.schedule_enabled")}
              help={t("scan_settings.schedule_enabled_help")}
              checked={enabled}
              onCheckedChange={setEnabled}
            />
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={put.isPending} aria-busy={put.isPending}>
              {put.isPending ? <Spinner /> : null}
              {t("common.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function ScheduleCard({
  s,
  onEdit,
  onDelete,
  onToggle,
  toggling,
}: {
  s: ScanSchedule;
  onEdit: () => void;
  onDelete: () => void;
  onToggle: (v: boolean) => void;
  toggling: boolean;
}) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const cronText = useCronText();
  const toggleId = `sched-toggle-${s.id}`;
  return (
    <li className="flex flex-col gap-3 px-4 py-4 sm:px-5">
      <div className="flex items-start gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-foreground/80">
          <CalendarClockIcon className="size-4" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h3 className="text-sm font-semibold">{cronText(s.cron)}</h3>
            <Badge tone={s.kind === "full" ? "outline" : "accent"}>
              {t(`scans.kind.${s.kind}`)}
            </Badge>
            {!s.enabled ? <Badge tone="neutral">{t("scan_settings.schedule_paused")}</Badge> : null}
          </div>
          <p className="mt-0.5 truncate font-mono text-xs text-muted-foreground">
            {s.cron} · {s.time_zone}
            {s.branch ? ` · ${s.branch}` : ""}
          </p>
        </div>
        <label htmlFor={toggleId} className="sr-only">
          {t("scan_settings.schedule_enabled")}
        </label>
        <Switch
          id={toggleId}
          checked={s.enabled}
          disabled={toggling}
          onCheckedChange={onToggle}
          className="mt-1"
        />
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              className="-mr-1 sm:size-8"
              aria-label={t("scan_settings.schedule_actions", { cron: s.cron })}
            >
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={onEdit}>
              <PencilIcon /> {t("scan_settings.edit")}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={onDelete}>
              <Trash2Icon /> {t("common.delete")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <dl className="grid gap-x-6 gap-y-2 text-[0.8125rem] sm:grid-cols-2 sm:pl-12">
        <div>
          <dt className="text-xs text-subtle-foreground">{t("scan_settings.next_runs")}</dt>
          <dd className="mt-0.5">
            {s.enabled && s.next_runs.length > 0 ? (
              <RunList runs={s.next_runs} tz={s.time_zone} />
            ) : (
              <span className="text-subtle-foreground">{t("scan_settings.no_next_runs")}</span>
            )}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-subtle-foreground">{t("scan_settings.last_run")}</dt>
          <dd className="mt-0.5 text-muted-foreground">
            {s.last_run_at ? (
              <time dateTime={s.last_run_at} title={formatDateTime(s.last_run_at)}>
                {formatRelative(s.last_run_at)}
              </time>
            ) : (
              <span className="text-subtle-foreground">{t("scan_settings.never_run")}</span>
            )}
          </dd>
        </div>
      </dl>
    </li>
  );
}

/** Project › Schedules (project admins). */
export function SchedulesSettings({ project }: { project: Project }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const list = useRpc("projects.schedules.list", { project_id: project.id });
  useTopic(`project:${project.id}`);
  const [dialog, setDialog] = useState<{ open: boolean; schedule: ScanSchedule | null }>({
    open: false,
    schedule: null,
  });
  const [deleting, setDeleting] = useState<ScanSchedule | null>(null);
  const [toggling, setToggling] = useState<string | null>(null);
  const toggle = useRpcMutation("projects.schedules.put", {
    onSettled: () => setToggling(null),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["projects.schedules.list"] }),
  });
  const remove = useRpcMutation("projects.schedules.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects.schedules.list"] });
      toast(t("scan_settings.schedule_deleted"));
      setDeleting(null);
    },
  });
  const items = list.data ?? [];
  const openNew = () => setDialog({ open: true, schedule: null });

  return (
    <section aria-labelledby="schedules-title">
      <h2 id="schedules-title" className="sr-only">
        {t("scan_settings.project_schedules_title")}
      </h2>
      <ProjectSettingsNav project={project} />
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-xl text-sm text-muted-foreground">
          {t("scan_settings.schedules_text")}
        </p>
        <Button onClick={openNew}>
          <PlusIcon /> {t("scan_settings.schedule_add")}
        </Button>
      </div>
      {toggle.error ? (
        <Alert tone="error" className="mb-4">
          {t("errors.internal")}
        </Alert>
      ) : null}
      <Card className="overflow-hidden">
        {list.isPending ? (
          <div className="p-5" aria-hidden="true">
            <Skeleton className="h-24" />
          </div>
        ) : list.isError ? (
          <ErrorState
            title={t("scan_settings.schedules_load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : items.length === 0 ? (
          <EmptyState
            icon={CalendarClockIcon}
            title={t("scan_settings.schedules_empty_title")}
            text={t("scan_settings.schedules_empty_text")}
            action={
              <Button onClick={openNew}>
                <PlusIcon /> {t("scan_settings.schedule_add")}
              </Button>
            }
          />
        ) : (
          <ul
            className="divide-y divide-border"
            aria-label={t("scan_settings.project_schedules_title")}
          >
            {items.map((s) => (
              <ScheduleCard
                key={s.id}
                s={s}
                toggling={toggling === s.id}
                onEdit={() => setDialog({ open: true, schedule: s })}
                onDelete={() => setDeleting(s)}
                onToggle={(v) => {
                  setToggling(s.id);
                  toggle.mutate({
                    project_id: project.id,
                    id: s.id,
                    cron: s.cron,
                    time_zone: s.time_zone,
                    branch: s.branch,
                    enabled: v,
                  });
                }}
              />
            ))}
          </ul>
        )}
      </Card>
      <ScheduleDialog
        project={project}
        open={dialog.open}
        schedule={dialog.schedule}
        onClose={() => setDialog((d) => ({ ...d, open: false }))}
      />
      <ConfirmDialog
        destructive
        open={deleting !== null}
        onOpenChange={(o) => {
          if (o) return;
          remove.reset();
          setDeleting(null);
        }}
        title={t("scan_settings.schedule_delete_title")}
        text={t("scan_settings.schedule_delete_text")}
        confirmLabel={t("common.delete")}
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      />
    </section>
  );
}
