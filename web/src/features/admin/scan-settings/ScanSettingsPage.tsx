import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { DecisionMode, ScanSettings } from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { describedBy, Field } from "@/components/ui/field";
import { Input, Textarea } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { SwitchField } from "@/components/ui/switch";
import { FormError } from "@/features/auth/shared";
import { PageHeader } from "@/features/projects/parts";
import { type MessageKey, useI18n } from "@/i18n";
import { useTopic } from "../hooks";
import { Segmented } from "../shared";
import {
  buildSettingsPatch,
  type ScanSettingsForm,
  type SettingsField,
  settingsForm,
  suspiciousHosts,
  validateSettings,
} from "./logic";
import { parseLines } from "./money";
import { serverFieldErrors } from "./reasons";

function Section({
  title,
  hint,
  children,
}: {
  title: string;
  hint: string;
  children: React.ReactNode;
}) {
  return (
    <div className="grid gap-4 py-6 first:pt-0 last:pb-0 lg:grid-cols-[16rem_1fr] lg:gap-10">
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        <p className="mt-1 text-[0.8125rem] text-muted-foreground">{hint}</p>
      </div>
      <div className="flex min-w-0 flex-col gap-4">{children}</div>
    </div>
  );
}

function SettingsForm({ settings }: { settings: ScanSettings }) {
  const { t, formatDateTime } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [form, setForm] = useState<ScanSettingsForm>(() => settingsForm(settings));
  const [touched, setTouched] = useState(false);
  const [base, setBase] = useState(settings);
  // Another admin's change (event -> refetch) replaces the form only when nothing was edited here.
  if (settings !== base) {
    if (JSON.stringify(form) === JSON.stringify(settingsForm(base)))
      setForm(settingsForm(settings));
    setBase(settings);
  }

  const save = useRpcMutation("scan_settings.put", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["scan_settings.get"] });
      toast(t("scan_settings.saved"));
      setTouched(false);
    },
  });
  const server = serverFieldErrors(t, save.error);
  const local = validateSettings(form);
  const set = <K extends keyof ScanSettingsForm>(k: K, v: ScanSettingsForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const err = (k: SettingsField): string | undefined => {
    const reason = touched ? local[k] : undefined;
    if (reason === "required") return t("reasons.required");
    if (reason === "invalid_format") return t("reasons.invalid_format");
    if (reason) return t("reasons2.out_of_range");
    return server[k];
  };
  const hosts = parseLines(form.egress_hosts, true);
  const odd = suspiciousHosts(hosts);
  const patch = buildSettingsPatch(base, form);
  const dirty = Object.keys(patch).length > 0;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(local).length > 0 || !dirty) return;
    save.mutate(patch);
  };
  const num = (id: SettingsField, label: MessageKey, help?: MessageKey, extra?: string) => (
    <Field id={`ss-${id}`} label={t(label)} help={help ? t(help) : undefined} error={err(id)}>
      <Input
        id={`ss-${id}`}
        name={id}
        inputMode="decimal"
        autoComplete="off"
        value={form[id as keyof ScanSettingsForm] as string}
        onChange={(e) => set(id as keyof ScanSettingsForm, e.target.value as never)}
        aria-invalid={Boolean(err(id)) || undefined}
        aria-describedby={describedBy(`ss-${id}`, err(id), help)}
        className={extra}
      />
    </Field>
  );
  const modes: DecisionMode[] = ["off", "shadow", "active"];

  return (
    <form onSubmit={submit} noValidate>
      <Card className="divide-y divide-border px-5 py-6 sm:px-6">
        {save.error && Object.keys(server).length === 0 ? <FormError error={save.error} /> : null}
        <Section title={t("scan_settings.sec_budget")} hint={t("scan_settings.sec_budget_hint")}>
          <div className="grid gap-4 sm:grid-cols-2">
            {num("cost_ceiling", "scan_settings.cost_ceiling", "scan_settings.cost_ceiling_help")}
            {num(
              "targeted_cost_ceiling",
              "scan_settings.targeted_cost_ceiling",
              "scan_settings.targeted_cost_ceiling_help",
            )}
            {num(
              "token_ceiling",
              "scan_settings.token_ceiling",
              "scan_settings.token_ceiling_help",
            )}
            {num("wall_clock_minutes", "scan_settings.wall_clock", "scan_settings.wall_clock_help")}
            {num(
              "critic_reserve_pct",
              "scan_settings.critic_reserve",
              "scan_settings.critic_reserve_help",
            )}
            {num(
              "reverify_ceiling",
              "scan_settings.reverify_ceiling",
              "scan_settings.reverify_ceiling_help",
            )}
          </div>
          <SwitchField
            id="ss-carry"
            label={t("scan_settings.carry_over")}
            help={t("scan_settings.carry_over_help")}
            checked={form.carry_over_first}
            onCheckedChange={(v) => set("carry_over_first", v)}
          />
        </Section>
        <Section title={t("scan_settings.sec_daily")} hint={t("scan_settings.sec_daily_hint")}>
          <div className="grid gap-4 sm:grid-cols-2">
            {num(
              "manual_scans_per_day",
              "scan_settings.manual_per_day",
              "scan_settings.manual_per_day_help",
            )}
            {num(
              "tools_only_scans_per_day",
              "scan_settings.tools_only_per_day",
              "scan_settings.tools_only_per_day_help",
            )}
            {num(
              "reverify_per_day",
              "scan_settings.reverify_per_day",
              "scan_settings.reverify_per_day_help",
            )}
          </div>
        </Section>
        <Section title={t("scan_settings.sec_sandbox")} hint={t("scan_settings.sec_sandbox_hint")}>
          <SwitchField
            id="ss-isotests"
            label={t("scan_settings.isolated_tests")}
            help={t("scan_settings.isolated_tests_help")}
            checked={form.isolated_tests_default}
            onCheckedChange={(v) => set("isolated_tests_default", v)}
          />
          <Field
            id="ss-egress"
            label={t("scan_settings.egress_hosts")}
            help={t("scan_settings.egress_hosts_help")}
            error={server.egress_hosts}
          >
            <Textarea
              id="ss-egress"
              name="egress_hosts"
              rows={5}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              className="font-mono text-[0.8125rem]"
              value={form.egress_hosts}
              onChange={(e) => set("egress_hosts", e.target.value)}
            />
          </Field>
          {odd.length > 0 ? (
            <Alert tone="warn">
              {t("scan_settings.egress_hosts_odd", { hosts: odd.join(", ") })}
            </Alert>
          ) : null}
          <Alert tone="info">{t("scan_settings.egress_note")}</Alert>
        </Section>
        <Section
          title={t("scan_settings.sec_decision")}
          hint={t("scan_settings.sec_decision_hint")}
        >
          <Segmented<DecisionMode>
            label={t("scan_settings.decision_mode")}
            value={form.decision_mode_default}
            onChange={(v) => set("decision_mode_default", v)}
            options={modes.map((m) => ({
              value: m,
              label: t(`scan_settings.decision_${m}` as MessageKey),
            }))}
          />
          <p className="text-[0.8125rem] text-muted-foreground">
            {t(`scan_settings.decision_${form.decision_mode_default}_help` as MessageKey)}
          </p>
          {server.decision_mode_default ? (
            <p className="text-[0.8125rem] text-destructive" role="alert">
              {server.decision_mode_default}
            </p>
          ) : null}
        </Section>
        <Section title={t("scan_settings.sec_privacy")} hint={t("scan_settings.sec_privacy_hint")}>
          {num("llm_debug_log_days", "scan_settings.debug_days", "scan_settings.debug_days_help")}
          {form.llm_debug_log_days.trim() !== "" && form.llm_debug_log_days !== "0" ? (
            <Alert tone="warn">{t("scan_settings.debug_warning")}</Alert>
          ) : null}
        </Section>
      </Card>
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-subtle-foreground">
          {settings.updated_by
            ? t("scan_settings.updated_by", {
                name: settings.updated_by.display_name,
                when: formatDateTime(settings.updated_at),
              })
            : null}
        </p>
        <Button type="submit" disabled={!dirty || save.isPending} aria-busy={save.isPending}>
          {save.isPending ? <Spinner /> : null}
          {t("common.save")}
        </Button>
      </div>
    </form>
  );
}

export function ScanSettingsPage() {
  const { t } = useI18n();
  const settings = useRpc("scan_settings.get");
  useTopic("admin");
  return (
    <>
      <PageHeader title={t("scan_settings.title")} subtitle={t("scan_settings.subtitle")} />
      {settings.isPending ? (
        <Skeleton className="h-96 rounded-xl" aria-hidden="true" />
      ) : settings.isError ? (
        <Card>
          <ErrorState
            title={t("scan_settings.load_error")}
            error={settings.error}
            onRetry={() => void settings.refetch()}
          />
        </Card>
      ) : (
        <SettingsForm settings={settings.data} />
      )}
    </>
  );
}
