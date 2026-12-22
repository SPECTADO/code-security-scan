import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type {
  CommandMode,
  Project,
  ProjectDecisionMode,
  ProjectScanConfig,
  SubmoduleMode,
} from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { describedBy, Field } from "@/components/ui/field";
import { Input, Textarea } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { SwitchField } from "@/components/ui/switch";
import { useTopic } from "@/features/admin/hooks";
import { formatUsd } from "@/features/admin/scan-settings/money";
import { fieldReason, serverFieldErrors } from "@/features/admin/scan-settings/reasons";
import { Segmented } from "@/features/admin/shared";
import { FormError } from "@/features/auth/shared";
import { type MessageKey, useI18n } from "@/i18n";
import {
  buildConfigPatch,
  type ConfigField,
  configForm,
  looksLikeCredential,
  type ScanConfigForm,
  sendsCustomCommand,
  type TriState,
  validateConfig,
} from "./logic";
import { ModelOverrides } from "./ModelOverrides";
import { RegistriesCard } from "./RegistriesCard";
import { ProjectSettingsNav } from "./SettingsNav";

function Section({ title, text, children }: { title: string; text?: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>{title}</CardTitle>
          {text ? <CardDescription>{text}</CardDescription> : null}
        </div>
      </CardHeader>
      <div className="flex flex-col gap-4 px-5 pb-5">{children}</div>
    </Card>
  );
}

function ReadOnlySummary({ config }: { config: ProjectScanConfig }) {
  const { t, locale, formatNumber } = useI18n();
  const e = config.effective;
  const rows: [string, string][] = [
    [t("scan_settings.branch"), e.branch],
    [t("scan_settings.cost_ceiling"), formatUsd(e.cost_ceiling_micros, locale)],
    [t("scan_settings.targeted_cost_ceiling"), formatUsd(e.targeted_cost_ceiling_micros, locale)],
    [
      t("scan_settings.token_ceiling"),
      e.token_ceiling === null ? t("scan_settings.no_limit") : formatNumber(e.token_ceiling),
    ],
    [
      t("scan_settings.wall_clock"),
      t("scan_settings.minutes", { count: Math.round(e.wall_clock_limit_secs / 60) }),
    ],
    [
      t("scan_settings.isolated_tests"),
      e.isolated_tests ? t("scan_settings.on") : t("scan_settings.off"),
    ],
    [
      t("scan_settings.decision_mode"),
      t(`scan_settings.decision_${e.decision_mode}` as MessageKey),
    ],
    [t("scan_settings.manual_per_day"), formatNumber(e.manual_scans_per_day)],
    [t("scan_settings.tools_only_per_day"), formatNumber(e.tools_only_scans_per_day)],
    [t("scan_settings.reverify_per_day"), formatNumber(e.reverify_per_day)],
    [
      t("scan_settings.submodules"),
      config.submodules === "fetch_github"
        ? t("scan_settings.submodules_fetch")
        : t("scan_settings.submodules_list"),
    ],
  ];
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>{t("scan_settings.summary_title")}</CardTitle>
          <CardDescription>{t("scan_settings.summary_text")}</CardDescription>
        </div>
      </CardHeader>
      <dl className="divide-y divide-border border-t border-border px-5">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-start justify-between gap-4 py-2.5 text-sm">
            <dt className="shrink-0 text-muted-foreground">{label}</dt>
            <dd className="min-w-0 text-right break-words">{value}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

function inheritedHint(t: ReturnType<typeof useI18n>["t"], value: string): string {
  return t("scan_settings.inherited", { value });
}

function ConfigForm({ project, config }: { project: Project; config: ProjectScanConfig }) {
  const { t, locale, formatNumber } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [form, setForm] = useState<ScanConfigForm>(() => configForm(config));
  const [touched, setTouched] = useState(false);
  const [base, setBase] = useState(config);
  const [confirmCustom, setConfirmCustom] = useState(false);
  if (config !== base) {
    if (JSON.stringify(form) === JSON.stringify(configForm(base))) setForm(configForm(config));
    setBase(config);
  }

  const save = useRpcMutation("projects.scan_config.put", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects.scan_config.get"] });
      toast(t("scan_settings.saved"));
      setTouched(false);
      setConfirmCustom(false);
    },
  });
  const server = serverFieldErrors(t, save.error);
  const local = validateConfig(form);
  const patch = buildConfigPatch(base, form);
  const dirty = Object.keys(patch).length > 0;
  const set = <K extends keyof ScanConfigForm>(k: K, v: ScanConfigForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const err = (k: ConfigField): string | undefined =>
    touched && local[k] ? fieldReason(t, local[k] as string) : server[k];
  const e = base.effective;

  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    setTouched(true);
    if (Object.keys(local).length > 0 || !dirty) return;
    if (sendsCustomCommand(base, form) && !confirmCustom) {
      setConfirmCustom(true);
      return;
    }
    save.mutate({ project_id: project.id, patch });
  };

  const num = (k: ConfigField, label: MessageKey, inherited: string, help?: MessageKey) => (
    <Field
      id={`sc-${k}`}
      label={t(label)}
      help={help ? `${t(help)} ${inheritedHint(t, inherited)}` : inheritedHint(t, inherited)}
      error={err(k)}
    >
      <Input
        id={`sc-${k}`}
        name={k}
        inputMode="decimal"
        autoComplete="off"
        placeholder={inherited}
        value={form[k as keyof ScanConfigForm] as string}
        onChange={(ev) => set(k as keyof ScanConfigForm, ev.target.value as never)}
        aria-invalid={Boolean(err(k)) || undefined}
        aria-describedby={describedBy(`sc-${k}`, err(k), true)}
      />
    </Field>
  );
  const modes = (kind: "install" | "build") => {
    const key = `${kind}_mode` as const;
    const cmd = `${kind}_command` as const;
    const cmdErr = err(cmd);
    return (
      <div className="flex flex-col gap-3">
        <Segmented<CommandMode>
          label={t(`scan_settings.${kind}_mode` as MessageKey)}
          value={form[key]}
          onChange={(v) => set(key, v)}
          options={(["auto", "skip", "custom"] as const).map((m) => ({
            value: m,
            label: t(`scan_settings.mode_${m}` as MessageKey),
          }))}
        />
        <p className="text-[0.8125rem] text-muted-foreground">
          {t(`scan_settings.${kind}_mode_${form[key]}_help` as MessageKey)}
        </p>
        {form[key] === "custom" ? (
          <Field
            id={`sc-${cmd}`}
            label={t(`scan_settings.${kind}_command` as MessageKey)}
            error={cmdErr}
          >
            <Textarea
              id={`sc-${cmd}`}
              name={cmd}
              rows={2}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              className="font-mono text-[0.8125rem]"
              value={form[cmd]}
              onChange={(ev) => set(cmd, ev.target.value)}
              aria-invalid={Boolean(cmdErr) || undefined}
            />
          </Field>
        ) : null}
        {form[key] === "custom" && looksLikeCredential(form[cmd]) ? (
          <Alert tone="error">{t("scan_settings.command_credential_warning")}</Alert>
        ) : null}
      </div>
    );
  };
  const isAdmin = config.admin !== null;
  const decisionOptions: ProjectDecisionMode[] = ["inherit", "off", "shadow", "active"];
  const tris: TriState[] = ["inherit", "on", "off"];

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4">
      {save.error && Object.keys(server).length === 0 ? <FormError error={save.error} /> : null}

      <Section title={t("scan_settings.sec_source")} text={t("scan_settings.sec_source_text")}>
        <Field
          id="sc-branch"
          label={t("scan_settings.branch")}
          help={t("scan_settings.branch_help", { branch: project.default_branch })}
          error={err("branch")}
        >
          <Input
            id="sc-branch"
            name="branch"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            className="font-mono"
            placeholder={project.default_branch}
            value={form.branch}
            onChange={(ev) => set("branch", ev.target.value)}
          />
        </Field>
        <div className="flex flex-col gap-2">
          <p className="text-sm font-medium" id="sc-submodules-label">
            {t("scan_settings.submodules")}
          </p>
          <Segmented<SubmoduleMode>
            label={t("scan_settings.submodules")}
            value={form.submodules}
            onChange={(v) => set("submodules", v)}
            options={[
              { value: "list", label: t("scan_settings.submodules_list") },
              { value: "fetch_github", label: t("scan_settings.submodules_fetch") },
            ]}
          />
          <p className="text-[0.8125rem] text-muted-foreground">
            {form.submodules === "list"
              ? t("scan_settings.submodules_list_help")
              : t("scan_settings.submodules_fetch_help")}
          </p>
        </div>
      </Section>

      <Section title={t("scan_settings.sec_limits")} text={t("scan_settings.sec_limits_text")}>
        <div className="grid gap-4 sm:grid-cols-2">
          {num(
            "cost_ceiling",
            "scan_settings.cost_ceiling",
            formatUsd(e.cost_ceiling_micros, locale),
          )}
          {num(
            "targeted_cost_ceiling",
            "scan_settings.targeted_cost_ceiling",
            formatUsd(e.targeted_cost_ceiling_micros, locale),
            "scan_settings.targeted_cost_ceiling_project_help",
          )}
          {num(
            "token_ceiling",
            "scan_settings.token_ceiling",
            e.token_ceiling === null ? t("scan_settings.no_limit") : formatNumber(e.token_ceiling),
          )}
          {num(
            "wall_clock_minutes",
            "scan_settings.wall_clock",
            t("scan_settings.minutes", { count: Math.round(e.wall_clock_limit_secs / 60) }),
          )}
          {num(
            "manual_scans_per_day",
            "scan_settings.manual_per_day",
            formatNumber(e.manual_scans_per_day),
          )}
          {num(
            "tools_only_scans_per_day",
            "scan_settings.tools_only_per_day",
            formatNumber(e.tools_only_scans_per_day),
          )}
          {num(
            "reverify_per_day",
            "scan_settings.reverify_per_day",
            formatNumber(e.reverify_per_day),
          )}
        </div>
      </Section>

      <Section
        title={t("scan_settings.sec_verification")}
        text={t("scan_settings.sec_verification_text")}
      >
        <div className="flex flex-col gap-2">
          <p className="text-sm font-medium">{t("scan_settings.isolated_tests")}</p>
          <Segmented<TriState>
            label={t("scan_settings.isolated_tests")}
            value={form.isolated_tests}
            onChange={(v) => set("isolated_tests", v)}
            options={tris.map((v) => ({
              value: v,
              label:
                v === "inherit"
                  ? t("scan_settings.inherit")
                  : v === "on"
                    ? t("scan_settings.on")
                    : t("scan_settings.off"),
            }))}
          />
          <p className="text-[0.8125rem] text-muted-foreground">
            {t("scan_settings.isolated_tests_help")}{" "}
            {inheritedHint(t, e.isolated_tests ? t("scan_settings.on") : t("scan_settings.off"))}
          </p>
        </div>
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-sm font-medium">{t("scan_settings.decision_mode")}</p>
            <Badge tone={config.decision_gate_passed ? "ok" : "neutral"}>
              {config.decision_gate_passed
                ? t("scan_settings.gate_passed")
                : t("scan_settings.gate_not_passed")}
            </Badge>
          </div>
          <Segmented<ProjectDecisionMode>
            label={t("scan_settings.decision_mode")}
            value={form.decision_mode}
            onChange={(v) => set("decision_mode", v)}
            options={decisionOptions.map((m) => ({
              value: m,
              label: t(
                (m === "inherit"
                  ? "scan_settings.inherit"
                  : `scan_settings.decision_${m}`) as MessageKey,
              ),
            }))}
          />
          <p className="text-[0.8125rem] text-muted-foreground">
            {t("scan_settings.decision_gate_help")}{" "}
            {inheritedHint(t, t(`scan_settings.decision_${e.decision_mode}` as MessageKey))}
          </p>
          {form.decision_mode === "active" && !config.decision_gate_passed ? (
            <Alert tone="warn">{t("scan_settings.decision_gate_warning")}</Alert>
          ) : null}
          {server.decision_mode ? (
            <p className="text-[0.8125rem] text-destructive" role="alert">
              {server.decision_mode}
            </p>
          ) : null}
        </div>
      </Section>

      {isAdmin ? (
        <Section title={t("scan_settings.sec_install")} text={t("scan_settings.sec_install_text")}>
          {modes("install")}
          {modes("build")}
          <SwitchField
            id="sc-ignore-scripts"
            label={t("scan_settings.ignore_scripts")}
            help={t("scan_settings.ignore_scripts_help")}
            checked={form.ignore_install_scripts}
            onCheckedChange={(v) => set("ignore_install_scripts", v)}
          />
          <Field
            id="sc-egress"
            label={t("scan_settings.extra_egress")}
            help={t("scan_settings.extra_egress_help")}
            error={server.extra_egress_hosts}
          >
            <Textarea
              id="sc-egress"
              name="extra_egress_hosts"
              rows={3}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              className="font-mono text-[0.8125rem]"
              value={form.extra_egress_hosts}
              onChange={(ev) => set("extra_egress_hosts", ev.target.value)}
            />
          </Field>
          <Alert tone="info">{t("scan_settings.no_credentials_in_commands")}</Alert>
        </Section>
      ) : null}

      <Section title={t("scan_settings.sec_priority")} text={t("scan_settings.sec_priority_text")}>
        <Field
          id="sc-depri"
          label={t("scan_settings.deprioritised")}
          help={t("scan_settings.deprioritised_help")}
          error={server.deprioritised_paths}
        >
          <Textarea
            id="sc-depri"
            name="deprioritised_paths"
            rows={3}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            className="font-mono text-[0.8125rem]"
            placeholder={"docs/**\nexamples/**"}
            value={form.deprioritised_paths}
            onChange={(ev) => set("deprioritised_paths", ev.target.value)}
          />
        </Field>
      </Section>

      <div className="flex items-center justify-end gap-2">
        {dirty ? (
          <Button variant="ghost" onClick={() => setForm(configForm(base))}>
            {t("scan_settings.discard")}
          </Button>
        ) : null}
        <Button type="submit" disabled={!dirty || save.isPending} aria-busy={save.isPending}>
          {save.isPending ? <Spinner /> : null}
          {t("common.save")}
        </Button>
      </div>

      <ConfirmDialog
        open={confirmCustom}
        onOpenChange={(o) => {
          if (!o) {
            save.reset();
            setConfirmCustom(false);
          }
        }}
        title={t("scan_settings.custom_confirm_title")}
        text={t("scan_settings.custom_confirm_text")}
        confirmLabel={t("scan_settings.custom_confirm_action")}
        busy={save.isPending}
        error={save.error}
        onConfirm={() => save.mutate({ project_id: project.id, patch })}
      />
    </form>
  );
}

function VerdictCacheCard({ project }: { project: Project }) {
  const { t } = useI18n();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const invalidate = useRpcMutation("verdict_cache.invalidate", {
    onSuccess: (r) => {
      toast(t("scan_settings.cache_cleared", { count: r.deleted }));
      setOpen(false);
    },
  });
  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div className="min-w-0">
          <CardTitle>{t("scan_settings.cache_title")}</CardTitle>
          <CardDescription>{t("scan_settings.cache_text")}</CardDescription>
        </div>
        <Button variant="destructive-outline" size="sm" onClick={() => setOpen(true)}>
          {t("scan_settings.cache_action")}
        </Button>
      </CardHeader>
      <ConfirmDialog
        destructive
        open={open}
        onOpenChange={(o) => {
          if (!o) invalidate.reset();
          setOpen(o);
        }}
        title={t("scan_settings.cache_confirm_title")}
        text={t("scan_settings.cache_confirm_text")}
        confirmLabel={t("scan_settings.cache_action")}
        busy={invalidate.isPending}
        error={invalidate.error}
        onConfirm={() => invalidate.mutate({ project_id: project.id })}
      />
    </Card>
  );
}

/** Project › Scanning: admins edit, everyone else sees the effective values read-only. */
export function ScanningSettings({ project }: { project: Project }) {
  const { t } = useI18n();
  const config = useRpc("projects.scan_config.get", { project_id: project.id });
  const isAdmin = project.my_access === "admin";
  useTopic(`project:${project.id}`);
  return (
    <section aria-labelledby="scanning-title">
      <h2 id="scanning-title" className="sr-only">
        {t("scan_settings.project_scanning_title")}
      </h2>
      <ProjectSettingsNav project={project} />
      {config.isPending ? (
        <div className="flex flex-col gap-4" aria-hidden="true">
          <Skeleton className="h-40 rounded-xl" />
          <Skeleton className="h-56 rounded-xl" />
        </div>
      ) : config.isError ? (
        <Card>
          <ErrorState
            title={t("scan_settings.load_error")}
            error={config.error}
            onRetry={() => void config.refetch()}
          />
        </Card>
      ) : isAdmin ? (
        <div className="flex flex-col gap-4">
          <ConfigForm project={project} config={config.data} />
          <ModelOverrides project={project} />
          <RegistriesCard project={project} />
          <VerdictCacheCard project={project} />
        </div>
      ) : (
        <ReadOnlySummary config={config.data} />
      )}
    </section>
  );
}
