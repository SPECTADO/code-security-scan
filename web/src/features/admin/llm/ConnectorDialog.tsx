import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmConnectorKind } from "@/api/types";
import { usePublicConfig } from "@/app/session";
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
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { SwitchField } from "@/components/ui/switch";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { serverFieldErrors } from "../scan-settings/reasons";
import {
  buildConnectorCreate,
  buildConnectorPatch,
  type ConnectorForm,
  connectorForm,
  defaultMaxModels,
  isLoopbackUrl,
  keyWillBeCleared,
  SYSTEMONE_PATHS,
  servesDecisionModels,
  validateConnector,
} from "./logic";

const KINDS: LlmConnectorKind[] = ["openai_compat", "anthropic", "ollama", "systemone"];

/** Create (no `connector`) or edit one connector. The key field is write-only. */
export function ConnectorDialog({
  open,
  connector,
  onClose,
  onCreated,
  disableImpact = null,
}: {
  open: boolean;
  connector: LlmConnector | null;
  onClose: () => void;
  /** Places of the assignment this provider holds; the dialog warns when it is switched off. */
  disableImpact?: number | null;
  /** A new connector was saved (the settings page then offers its model list). */
  onCreated?: (c: LlmConnector) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const publicConfig = usePublicConfig();
  const editing = connector !== null;
  const [form, setForm] = useState<ConnectorForm>(() => connectorForm(connector ?? undefined));
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (open) {
      setForm(connectorForm(connector ?? undefined));
      setTouched(false);
    }
  }, [open, connector]);

  const refresh = () => void qc.invalidateQueries({ queryKey: ["llm_connectors.list"] });
  // `gcTime: 0`: the key (mutation variables) leaves the query cache when the dialog closes.
  const create = useRpcMutation("llm_connectors.create", {
    gcTime: 0,
    onSuccess: (c) => {
      refresh();
      toast(t("llm.connector_created", { name: c.name }));
      onClose();
      onCreated?.(c);
    },
  });
  const update = useRpcMutation("llm_connectors.update", {
    gcTime: 0,
    onSuccess: (c) => {
      refresh();
      void qc.invalidateQueries({ queryKey: ["llm_connectors.get"] });
      toast(t("llm.connector_saved", { name: c.name }));
      onClose();
    },
  });
  const mutation = editing ? update : create;
  const serverErrors = serverFieldErrors(t, mutation.error);
  const local = validateConnector(form);
  const set = <K extends keyof ConnectorForm>(k: K, v: ConnectorForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const fe = (name: string): string | undefined => serverErrors[name];
  const rangeError = (k: "timeout_secs" | "max_concurrency" | "max_models") =>
    touched && local[k] ? t("llm.range_error") : undefined;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(local).length > 0) return;
    if (connector) {
      const patch = buildConnectorPatch(connector, form);
      if (Object.keys(patch).length === 0) {
        onClose();
        return;
      }
      update.mutate({ id: connector.id, patch });
    } else create.mutate(buildConnectorCreate(form));
  };
  const close = (o: boolean) => {
    if (o) return;
    mutation.reset();
    onClose();
  };
  const cleared = connector ? keyWillBeCleared(connector, form) : false;
  const privateAlert = form.allow_private_network;
  // ADR 0056: the worker sends loopback addresses to the machine that runs Docker.
  const dockerHost =
    (publicConfig?.llm_localhost_is_docker_host ?? false) && isLoopbackUrl(form.base_url);
  const hasErrors = Object.keys(serverErrors).length > 0;

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")} className="sm:max-w-xl">
        <form onSubmit={submit} className="flex min-h-0 flex-col" noValidate>
          <DialogHeader>
            <DialogTitle>
              {editing ? t("llm.edit_connector", { name: connector.name }) : t("llm.new_connector")}
            </DialogTitle>
            <DialogDescription>{t("llm.connector_form_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {mutation.error && !hasErrors ? <FormError error={mutation.error} /> : null}
            <Field id="lc-name" label={t("llm.name")} error={fe("name")}>
              <Input
                id="lc-name"
                name="name"
                required
                maxLength={128}
                autoComplete="off"
                value={form.name}
                onChange={(e) => set("name", e.target.value)}
                placeholder="openrouter"
              />
            </Field>
            <Field id="lc-kind" label={t("llm.kind")} help={t(`llm.kind_help_${form.kind}`)}>
              <NativeSelect
                id="lc-kind"
                name="kind"
                value={form.kind}
                onChange={(e) => {
                  const kind = e.target.value as LlmConnectorKind;
                  // A new provider follows the default of its kind; a saved limit stays.
                  setForm((f) => ({
                    ...f,
                    kind,
                    ...(connector ? {} : { max_models: defaultMaxModels(kind) }),
                  }));
                }}
              >
                {KINDS.map((k) => (
                  <option key={k} value={k}>
                    {t(`llm.kind_${k}`)}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field
              id="lc-url"
              label={t("llm.base_url")}
              help={t("llm.base_url_help")}
              error={fe("base_url")}
            >
              <Input
                id="lc-url"
                name="base_url"
                required
                inputMode="url"
                maxLength={2048}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.base_url}
                onChange={(e) => set("base_url", e.target.value)}
                placeholder="https://api.example.com/v1"
                aria-invalid={Boolean(fe("base_url")) || undefined}
                aria-describedby={
                  [describedBy("lc-url", fe("base_url"), true), dockerHost ? "lc-url-docker" : ""]
                    .filter(Boolean)
                    .join(" ") || undefined
                }
              />
              {dockerHost ? (
                <p
                  id="lc-url-docker"
                  data-testid="lc-url-docker-host"
                  className="text-[0.8125rem] text-muted-foreground"
                >
                  {t("llm.base_url_docker_host")}
                </p>
              ) : null}
            </Field>
            <Field
              id="lc-key"
              label={t("llm.key")}
              optionalLabel={t("common.optional")}
              help={
                connector?.key_hint
                  ? t("llm.key_help_stored", { hint: connector.key_hint })
                  : t("llm.key_help")
              }
              error={fe("key")}
            >
              {/* Write-only: never prefilled, never echoed. autocomplete="off": not a login. */}
              <PasswordInput
                id="lc-key"
                name="api-key"
                maxLength={4096}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.key}
                onChange={(e) => set("key", e.target.value)}
                disabled={form.remove_key}
                placeholder={connector?.key_hint ? `••••${connector.key_hint}` : ""}
                showLabel={t("llm.show_key")}
                hideLabel={t("llm.hide_key")}
                aria-invalid={Boolean(fe("key")) || undefined}
                aria-describedby={describedBy("lc-key", fe("key"), true)}
              />
            </Field>
            {connector?.key_hint ? (
              <label className="-mt-2 flex items-center gap-2 text-[0.8125rem] text-muted-foreground">
                <input
                  type="checkbox"
                  className="size-4 accent-[var(--primary)]"
                  checked={form.remove_key}
                  onChange={(e) => {
                    set("remove_key", e.target.checked);
                    if (e.target.checked) set("key", "");
                  }}
                />
                {t("llm.remove_key")}
              </label>
            ) : null}
            {cleared ? <Alert tone="warn">{t("llm.key_cleared_warning")}</Alert> : null}
            {form.kind === "systemone" ? (
              <Field id="lc-s1path" label={t("llm.systemone_path")} help={t("llm.systemone_help")}>
                <NativeSelect
                  id="lc-s1path"
                  name="systemone_path"
                  value={form.systemone_path}
                  onChange={(e) => set("systemone_path", e.target.value)}
                >
                  {SYSTEMONE_PATHS.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
            ) : null}
            {form.kind === "anthropic" ? (
              <Field
                id="lc-av"
                label={t("llm.anthropic_version")}
                optionalLabel={t("common.optional")}
                help={t("llm.anthropic_version_help")}
                error={fe("anthropic_version")}
              >
                <Input
                  id="lc-av"
                  name="anthropic_version"
                  autoComplete="off"
                  maxLength={10}
                  className="font-mono"
                  placeholder="2023-06-01"
                  value={form.anthropic_version}
                  onChange={(e) => set("anthropic_version", e.target.value)}
                />
              </Field>
            ) : null}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field
                id="lc-timeout"
                label={t("llm.timeout")}
                help={t("llm.timeout_help")}
                error={rangeError("timeout_secs") ?? fe("timeout_secs")}
              >
                <Input
                  id="lc-timeout"
                  name="timeout_secs"
                  inputMode="numeric"
                  autoComplete="off"
                  value={form.timeout_secs}
                  onChange={(e) => set("timeout_secs", e.target.value)}
                />
              </Field>
              <Field
                id="lc-conc"
                label={t("llm.max_concurrency")}
                help={t("llm.max_concurrency_help")}
                error={rangeError("max_concurrency") ?? fe("max_concurrency")}
              >
                <Input
                  id="lc-conc"
                  name="max_concurrency"
                  inputMode="numeric"
                  autoComplete="off"
                  value={form.max_concurrency}
                  onChange={(e) => set("max_concurrency", e.target.value)}
                />
              </Field>
              <Field
                id="lc-models"
                label={t("llm.max_models")}
                help={t("llm.max_models_help")}
                error={rangeError("max_models") ?? fe("max_models")}
                className="sm:col-span-2"
              >
                <Input
                  id="lc-models"
                  name="max_models"
                  inputMode="numeric"
                  autoComplete="off"
                  placeholder={t("llm.max_models_none")}
                  value={form.max_models}
                  onChange={(e) => set("max_models", e.target.value)}
                />
              </Field>
            </div>
            <div className="flex flex-col gap-3 rounded-lg border border-border p-3">
              <SwitchField
                id="lc-private"
                label={t("llm.allow_private")}
                help={t("llm.allow_private_help")}
                checked={form.allow_private_network}
                onCheckedChange={(v) => set("allow_private_network", v)}
              />
              {privateAlert ? <Alert tone="warn">{t("llm.allow_private_warning")}</Alert> : null}
            </div>
            <SwitchField
              id="lc-enabled"
              label={t("llm.enabled")}
              help={t("llm.enabled_help")}
              checked={form.enabled}
              onCheckedChange={(v) => set("enabled", v)}
            />
            {editing && connector?.enabled && !form.enabled && disableImpact !== null ? (
              <Alert tone="warn">{t("llmx.im_inline", { n: disableImpact })}</Alert>
            ) : null}
            {servesDecisionModels(form.kind) ? (
              <Alert tone="info">{t("llm.decision_licence_notice")}</Alert>
            ) : null}
            <p className="text-xs text-subtle-foreground">{t("llm.reauth_note")}</p>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={mutation.isPending} aria-busy={mutation.isPending}>
              {mutation.isPending ? <Spinner /> : null}
              {editing ? t("common.save") : t("llm.create_connector")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
