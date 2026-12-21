import { useQueryClient } from "@tanstack/react-query";
import { CheckIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmModel, LlmSettings, ProviderModel } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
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
import { Field } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { SwitchField } from "@/components/ui/switch";
import { FormError } from "@/features/auth/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { useDebounced } from "../../hooks";
import { formatUsd } from "../../scan-settings/money";
import { serverFieldErrors } from "../../scan-settings/reasons";
import { formatContext, parsePrice } from "./logic";

const PAGE = 50;

/** Providers a model can be added from: enabled, and not System One (no model list). */
const listable = (c: LlmConnector) => c.enabled && c.kind !== "systemone";

export function AddModelDialog({
  open,
  initialConnectorId,
  onOpenChange,
  connectors,
  models,
  settings,
  onManual,
}: {
  open: boolean;
  initialConnectorId: string;
  onOpenChange: (open: boolean) => void;
  connectors: readonly LlmConnector[];
  models: readonly LlmModel[];
  settings: LlmSettings | undefined;
  /** "Not listed? Enter it by hand": the page opens the model form of this provider. */
  onManual: (c: LlmConnector) => void;
}) {
  const { t, locale, formatDate } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const options = connectors.filter(listable);
  const [connectorId, setConnectorId] = useState("");
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<ProviderModel | null>(null);
  const [zeroPrice, setZeroPrice] = useState(true);
  const search = useDebounced(query.trim(), 300);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setPicked(null);
    setZeroPrice(true);
    setConnectorId("");
  }, [open]);
  // The new provider shows up in the list a moment after it was saved: pick it when it does.
  const optionIds = options.map((c) => c.id).join(",");
  // biome-ignore lint/correctness/useExhaustiveDependencies: `optionIds` stands for `options`
  useEffect(() => {
    if (!open) return;
    setConnectorId((cur) =>
      options.some((c) => c.id === cur)
        ? cur
        : (options.find((c) => c.id === initialConnectorId)?.id ?? options[0]?.id ?? ""),
    );
  }, [open, optionIds, initialConnectorId]);

  const connector = options.find((c) => c.id === connectorId) ?? null;
  const list = useRpc(
    "llm_connectors.provider_models",
    { connector_id: connectorId, search: search || null, limit: PAGE },
    {
      enabled: open && connector !== null,
      // The list is loaded by a job after the provider was added; look again until it is there.
      refetchInterval: (q) => (q.state.data?.status === "never" ? 2500 : false),
    },
  );
  const reload = useRpcMutation("llm_connectors.list_models", {
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["llm_connectors.provider_models"] }),
  });
  const add = useRpcMutation("llm_models.import", {
    onSuccess: (r) => {
      for (const k of ["llm_models.list", "llm_settings.get", "llm_connectors.list"])
        void qc.invalidateQueries({ queryKey: [k] });
      if (r.imported.length === 0) return;
      toast(
        r.evaluation_queued > 0
          ? t("llmx.add_done_eval", { name: picked?.model_name ?? "" })
          : t("llmx.add_done", { name: picked?.model_name ?? "" }),
      );
      onOpenChange(false);
    },
  });

  const added = new Set(
    models.filter((m) => m.connector_id === connectorId).map((m) => m.model_name),
  );
  const rows = list.data?.models ?? [];
  const status = list.data?.status;
  const selfHosted = connector?.kind === "ollama";
  const free = picked !== null && selfHosted && zeroPrice;
  const eff = picked?.effective_prices ?? null;
  const noPrice =
    picked !== null && !free && (eff === null || eff.input === null || eff.output === null);
  const skipped = add.data && add.data.imported.length === 0 ? add.data.skipped[0] : undefined;
  const fieldErrors = serverFieldErrors(t, add.error);
  const auto = settings?.auto_evaluate ?? false;
  const amount = formatUsd(settings?.evaluation_ceiling_micros ?? 0, locale);

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!picked || !connector) return;
    add.mutate({
      connector_id: connector.id,
      models: [{ model_name: picked.model_name }],
      ...(selfHosted ? { self_hosted_zero_price: zeroPrice } : {}),
    });
  }
  const close = (o: boolean) => {
    if (!o) add.reset();
    onOpenChange(o);
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("llmx.close")} className="sm:max-w-xl">
        <form onSubmit={submit} className="flex min-h-0 flex-col" data-testid="llmx-add-model">
          <DialogHeader>
            <DialogTitle>{t("llmx.add_title")}</DialogTitle>
            <DialogDescription>{t("llmx.add_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {add.error && Object.keys(fieldErrors).length === 0 ? (
              <FormError error={add.error} />
            ) : null}
            {skipped ? (
              <Alert tone="warn">
                {t(`llmx.skip_${skipped.reason}`, { name: skipped.model_name })}
              </Alert>
            ) : null}
            {fieldErrors.models ||
            fieldErrors.connector_id ||
            fieldErrors.self_hosted_zero_price ? (
              <Alert tone="error">
                {fieldErrors.models ??
                  fieldErrors.connector_id ??
                  fieldErrors.self_hosted_zero_price}
              </Alert>
            ) : null}
            <Field id="llmx-add-provider" label={t("llmx.add_provider")}>
              <NativeSelect
                id="llmx-add-provider"
                value={connectorId}
                onChange={(e) => {
                  setConnectorId(e.target.value);
                  setPicked(null);
                }}
              >
                {options.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field id="llmx-add-search" label={t("llmx.add_search")}>
              <div className="relative">
                <SearchIcon
                  aria-hidden="true"
                  className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
                />
                <Input
                  id="llmx-add-search"
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t("llmx.add_search_ph")}
                  className="pl-9"
                />
              </div>
            </Field>
            {list.isPending && connector ? (
              <p
                className="flex items-center gap-2 text-[0.8125rem] text-muted-foreground"
                role="status"
              >
                <Spinner /> {t("llmx.add_loading")}
              </p>
            ) : list.isError ? (
              <Alert tone="error">{t("llmx.add_load_error")}</Alert>
            ) : status === "never" ? (
              <Alert tone="info">
                <span className="flex flex-wrap items-center gap-3">
                  <Spinner /> {t("llmx.add_listing")}
                </span>
              </Alert>
            ) : status === "failed" ? (
              <Alert tone="error">
                <span className="flex flex-wrap items-center gap-3">
                  {t("llmx.add_list_failed", {
                    reason: list.data?.error
                      ? t(`llmx.list_err_${list.data.error}` as MessageKey)
                      : t("llmx.list_err_error"),
                  })}
                  <Button
                    variant="secondary"
                    size="sm"
                    type="button"
                    disabled={reload.isPending}
                    onClick={() => connector && reload.mutate({ id: connector.id })}
                  >
                    <RefreshCwIcon aria-hidden="true" /> {t("llmx.add_list_again")}
                  </Button>
                </span>
              </Alert>
            ) : (
              <>
                <ul
                  aria-label={t("llmx.add_list")}
                  className="max-h-56 divide-y divide-border overflow-y-auto rounded-lg border border-border"
                >
                  {rows.length === 0 ? (
                    <li className="px-3 py-3 text-[0.8125rem] text-muted-foreground">
                      {t("llmx.add_none")}
                    </li>
                  ) : (
                    rows.map((a) => {
                      const isAdded = added.has(a.model_name) || a.imported_model_id !== null;
                      const on = picked?.model_name === a.model_name;
                      return (
                        <li key={a.model_name}>
                          <button
                            type="button"
                            disabled={isAdded}
                            aria-pressed={on}
                            onClick={() => setPicked(a)}
                            className={cn(
                              "flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-[0.8125rem] hover:bg-accent disabled:opacity-60 disabled:hover:bg-transparent",
                              on && "bg-primary/8",
                            )}
                          >
                            <span className="min-w-0 font-mono font-medium break-all">
                              {a.model_name}
                            </span>
                            {isAdded ? (
                              <Badge tone="neutral">{t("llmx.add_already")}</Badge>
                            ) : on ? (
                              <CheckIcon aria-hidden="true" className="size-4 shrink-0 text-link" />
                            ) : (
                              <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
                                {a.context_tokens ? formatContext(a.context_tokens) : ""}
                              </span>
                            )}
                          </button>
                        </li>
                      );
                    })
                  )}
                </ul>
                {list.data?.truncated || (list.data && list.data.total > rows.length) ? (
                  <p className="-mt-2 text-xs text-muted-foreground">
                    {t("llmx.add_more", { n: rows.length, total: list.data?.total ?? rows.length })}
                  </p>
                ) : null}
              </>
            )}
            {picked ? (
              <div className="flex flex-col gap-2" data-testid="llmx-add-summary">
                <p className="text-sm font-medium">
                  {t("llmx.add_picked", { name: picked.model_name })}
                  {picked.context_tokens ? (
                    <span className="ml-2 text-[0.8125rem] font-normal text-muted-foreground">
                      {t("llmx.add_context", { n: formatContext(picked.context_tokens) })}
                    </span>
                  ) : null}
                </p>
                {selfHosted ? (
                  <SwitchField
                    id="llmx-add-free"
                    label={t("llmx.add_free_switch")}
                    help={t("llmx.add_free_help")}
                    checked={zeroPrice}
                    onCheckedChange={setZeroPrice}
                  />
                ) : null}
                {free ? (
                  <Alert tone="ok">{t("llmx.add_price_free")}</Alert>
                ) : noPrice ? (
                  <Alert tone="warn">{t("llmx.add_price_missing")}</Alert>
                ) : (
                  <Alert tone="ok">
                    {t("llmx.add_price_loaded", {
                      in: formatUsd(eff?.input ?? 0, locale),
                      out: formatUsd(eff?.output ?? 0, locale),
                      source:
                        picked.price_source === "catalogue"
                          ? picked.price_as_of
                            ? t("llmx.src_catalogue_dated", {
                                date: formatDate(picked.price_as_of),
                              })
                            : t("llmx.src_catalogue")
                          : t("llmx.src_provider"),
                    })}
                  </Alert>
                )}
                <Alert tone="info">
                  {!auto
                    ? t("llmx.add_eval_note_off")
                    : noPrice
                      ? t("llmx.add_eval_note_wait")
                      : free
                        ? t("llmx.add_eval_note_free")
                        : t("llmx.add_eval_note", { amount })}
                </Alert>
              </div>
            ) : null}
            {connector ? (
              <p className="text-[0.8125rem] text-muted-foreground">
                {t("llmx.add_manual_lead")}{" "}
                <button
                  type="button"
                  className="font-medium text-link underline-offset-2 hover:underline"
                  onClick={() => onManual(connector)}
                >
                  {t("llmx.add_manual")}
                </button>
              </p>
            ) : null}
            {options.length === 0 ? <Alert tone="warn">{t("llmx.add_no_provider")}</Alert> : null}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={() => close(false)}>
              {t("llmx.cancel")}
            </Button>
            <Button type="submit" disabled={!picked || add.isPending} aria-busy={add.isPending}>
              {add.isPending ? <Spinner /> : null}
              {noPrice || !auto ? t("llmx.add_submit_plain") : t("llmx.add_submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function PriceDialog({
  model,
  onClose,
  onSaved,
}: {
  model: LlmModel | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [pin, setPin] = useState("");
  const [pout, setPout] = useState("");
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (model) {
      setPin("");
      setPout("");
      setTouched(false);
    }
  }, [model]);
  const save = useRpcMutation("llm_models.update", {
    onSuccess: () => {
      toast(t("llmx.price_saved", { name: model?.model_name ?? "" }));
      onSaved();
    },
  });
  const a = parsePrice(pin);
  const b = parsePrice(pout);
  const server = serverFieldErrors(t, save.error);
  const bad = (v: number | null, text: string) =>
    touched && v === null
      ? text.trim() === ""
        ? t("reasons.required")
        : t("llmx.price_invalid")
      : undefined;
  return (
    <Dialog
      open={model !== null}
      onOpenChange={(o) => {
        if (o) return;
        save.reset();
        onClose();
      }}
    >
      <DialogContent closeLabel={t("llmx.close")}>
        <form
          className="flex min-h-0 flex-col"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            setTouched(true);
            if (model && a !== null && b !== null)
              save.mutate({ id: model.id, patch: { price_input: a, price_output: b } });
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("llmx.price_title", { name: model?.model_name ?? "" })}</DialogTitle>
            <DialogDescription>{t("llmx.price_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {save.error && Object.keys(server).length === 0 ? (
              <FormError error={save.error} />
            ) : null}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field
                id="llmx-price-in"
                label={t("llmx.price_in")}
                error={bad(a, pin) ?? server.price_input}
              >
                <Input
                  id="llmx-price-in"
                  inputMode="decimal"
                  autoComplete="off"
                  value={pin}
                  onChange={(e) => setPin(e.target.value)}
                />
              </Field>
              <Field
                id="llmx-price-out"
                label={t("llmx.price_out")}
                error={bad(b, pout) ?? server.price_output}
              >
                <Input
                  id="llmx-price-out"
                  inputMode="decimal"
                  autoComplete="off"
                  value={pout}
                  onChange={(e) => setPout(e.target.value)}
                />
              </Field>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={onClose}>
              {t("llmx.cancel")}
            </Button>
            <Button type="submit" disabled={save.isPending} aria-busy={save.isPending}>
              {save.isPending ? <Spinner /> : null}
              {t("llmx.price_save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
