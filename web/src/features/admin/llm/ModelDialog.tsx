import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmModel } from "@/api/types";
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
import { describedBy, Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { SwitchField } from "@/components/ui/switch";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { serverFieldErrors } from "../scan-settings/reasons";
import {
  buildModelCreate,
  buildModelPatch,
  type ModelForm,
  modelForm,
  servesDecisionModels,
  validateModel,
} from "./logic";

const PRICE_FIELDS = [
  ["price_input", "llm.price_input"],
  ["price_output", "llm.price_output"],
  ["price_cache_read", "llm.price_cache_read"],
  ["price_cache_write", "llm.price_cache_write"],
] as const;

/** Create (no `model`) or edit one model of a connector. Prices are USD per million tokens. */
export function ModelDialog({
  open,
  connector,
  model,
  onClose,
}: {
  open: boolean;
  connector: LlmConnector;
  model: LlmModel | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const editing = model !== null;
  const [form, setForm] = useState<ModelForm>(() => modelForm(model ?? undefined));
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (open) {
      setForm(modelForm(model ?? undefined));
      setTouched(false);
    }
  }, [open, model]);

  const done = (name: string) => {
    void qc.invalidateQueries({ queryKey: ["llm_models.list"] });
    void qc.invalidateQueries({ queryKey: ["llm_connectors.list"] });
    void qc.invalidateQueries({ queryKey: ["agent_configs.get"] });
    toast(name);
    onClose();
  };
  const create = useRpcMutation("llm_models.create", {
    onSuccess: (m) => done(t("llm.model_created", { name: m.display_name })),
  });
  const update = useRpcMutation("llm_models.update", {
    onSuccess: (m) => done(t("llm.model_saved", { name: m.display_name })),
  });
  const mutation = editing ? update : create;
  const server = serverFieldErrors(t, mutation.error);
  const local = validateModel(form, !editing);
  const set = <K extends keyof ModelForm>(k: K, v: ModelForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const err = (k: keyof typeof local | string): string | undefined => {
    if (touched && (local as Record<string, string>)[k])
      return t((k === "model_name" ? "reasons.required" : "reasons.invalid_format") as never);
    return server[k];
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(local).length > 0) return;
    if (model) {
      const patch = buildModelPatch(model, form);
      if (Object.keys(patch).length === 0) return onClose();
      update.mutate({ id: model.id, patch });
    } else create.mutate(buildModelCreate(connector.id, form));
  };
  const close = (o: boolean) => {
    if (o) return;
    mutation.reset();
    onClose();
  };
  const unpriced = !form.price_input.trim() || !form.price_output.trim();

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")} className="sm:max-w-xl">
        <form onSubmit={submit} className="flex min-h-0 flex-col" noValidate>
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("llm.edit_model", { name: model.display_name })
                : t("llm.new_model", { connector: connector.name })}
            </DialogTitle>
            <DialogDescription>{t("llm.model_form_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {mutation.error && Object.keys(server).length === 0 ? (
              <FormError error={mutation.error} />
            ) : null}
            <Field
              id="lm-name"
              label={t("llm.model_name")}
              help={editing ? t("llm.model_name_fixed") : t("llm.model_name_help")}
              error={err("model_name")}
            >
              <Input
                id="lm-name"
                name="model_name"
                required
                readOnly={editing}
                maxLength={200}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.model_name}
                onChange={(e) => set("model_name", e.target.value)}
                aria-invalid={Boolean(err("model_name")) || undefined}
                aria-describedby={describedBy("lm-name", err("model_name"), true)}
              />
            </Field>
            <Field
              id="lm-display"
              label={t("llm.display_name")}
              optionalLabel={t("common.optional")}
              error={server.display_name}
            >
              <Input
                id="lm-display"
                name="display_name"
                maxLength={128}
                autoComplete="off"
                value={form.display_name}
                onChange={(e) => set("display_name", e.target.value)}
              />
            </Field>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="lm-ctx" label={t("llm.context_tokens")} error={err("context_tokens")}>
                <Input
                  id="lm-ctx"
                  name="context_tokens"
                  inputMode="numeric"
                  autoComplete="off"
                  value={form.context_tokens}
                  onChange={(e) => set("context_tokens", e.target.value)}
                />
              </Field>
              <Field
                id="lm-out"
                label={t("llm.max_output_tokens")}
                error={err("max_output_tokens")}
              >
                <Input
                  id="lm-out"
                  name="max_output_tokens"
                  inputMode="numeric"
                  autoComplete="off"
                  value={form.max_output_tokens}
                  onChange={(e) => set("max_output_tokens", e.target.value)}
                />
              </Field>
            </div>
            <fieldset className="flex flex-col gap-3 rounded-lg border border-border p-3">
              <legend className="px-1 text-xs font-medium text-muted-foreground">
                {t("llm.capabilities")}
              </legend>
              <SwitchField
                id="lm-tools"
                label={t("llm.cap_tools")}
                help={t("llm.cap_tools_help")}
                checked={form.supports_tools}
                onCheckedChange={(v) => set("supports_tools", v)}
              />
              <SwitchField
                id="lm-schema"
                label={t("llm.cap_json_schema")}
                help={t("llm.cap_json_schema_help")}
                checked={form.supports_json_schema}
                onCheckedChange={(v) => set("supports_json_schema", v)}
              />
              <SwitchField
                id="lm-sampling"
                label={t("llm.cap_sampling")}
                help={t("llm.cap_sampling_help")}
                checked={form.supports_sampling_params}
                onCheckedChange={(v) => set("supports_sampling_params", v)}
              />
              <SwitchField
                id="lm-seed"
                label={t("llm.cap_seed")}
                checked={form.supports_seed}
                onCheckedChange={(v) => set("supports_seed", v)}
              />
            </fieldset>
            <fieldset className="flex flex-col gap-3 rounded-lg border border-border p-3">
              <legend className="px-1 text-xs font-medium text-muted-foreground">
                {t("llm.prices")}
              </legend>
              <p className="text-[0.8125rem] text-muted-foreground">{t("llm.prices_help")}</p>
              <div className="grid gap-4 sm:grid-cols-2">
                {PRICE_FIELDS.map(([k, label]) => (
                  <Field key={k} id={`lm-${k}`} label={t(label)} error={err(k)}>
                    <Input
                      id={`lm-${k}`}
                      name={k}
                      inputMode="decimal"
                      autoComplete="off"
                      placeholder="0.00"
                      value={form[k]}
                      onChange={(e) => set(k, e.target.value)}
                    />
                  </Field>
                ))}
              </div>
              {unpriced ? <Alert tone="warn">{t("llm.unpriced_warning")}</Alert> : null}
            </fieldset>
            {servesDecisionModels(connector.kind) ? (
              <>
                <Field
                  id="lm-digest"
                  label={t("llm.weights_digest")}
                  optionalLabel={t("common.optional")}
                  help={t("llm.weights_digest_help")}
                  error={server.weights_digest}
                >
                  <Input
                    id="lm-digest"
                    name="weights_digest"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={200}
                    className="font-mono"
                    value={form.weights_digest}
                    onChange={(e) => set("weights_digest", e.target.value)}
                  />
                </Field>
                <Alert tone="info">{t("llm.decision_licence_notice")}</Alert>
              </>
            ) : null}
            <SwitchField
              id="lm-enabled"
              label={t("llm.enabled")}
              checked={form.enabled}
              onCheckedChange={(v) => set("enabled", v)}
            />
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={mutation.isPending} aria-busy={mutation.isPending}>
              {mutation.isPending ? <Spinner /> : null}
              {editing ? t("common.save") : t("llm.create_model")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
