import { useQueryClient } from "@tanstack/react-query";
import {
  DownloadCloudIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  Trash2Icon,
} from "lucide-react";
import { useState } from "react";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmModel } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { formatUsd } from "../scan-settings/money";
import { isOpenRouter } from "./logic";
import { ModelDialog } from "./ModelDialog";

function Price({ label, micros }: { label: string; micros: number | null }) {
  const { locale } = useI18n();
  return (
    <span className="whitespace-nowrap">
      <span className="text-subtle-foreground">{label} </span>
      <span className="tabular-nums">{micros === null ? "—" : formatUsd(micros, locale)}</span>
    </span>
  );
}

function ModelRow({
  m,
  onEdit,
  onDelete,
}: {
  m: LlmModel;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const { t, formatNumber, formatRelative } = useI18n();
  const unpriced = m.price_input === null || m.price_output === null;
  const caps = [
    m.supports_tools && t("llm.cap_tools_short"),
    m.supports_json_schema && t("llm.cap_json_schema_short"),
    m.supports_sampling_params && t("llm.cap_sampling_short"),
    m.supports_seed && t("llm.cap_seed_short"),
  ].filter(Boolean) as string[];
  return (
    <li className="flex flex-col gap-2 px-4 py-3 sm:px-5">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h4 className="text-sm font-medium">{m.display_name}</h4>
            {!m.enabled ? <Badge tone="neutral">{t("llm.disabled")}</Badge> : null}
            {unpriced ? <Badge tone="warn">{t("llm.unpriced")}</Badge> : null}
            {m.weights_digest ? (
              <Badge tone="outline" title={m.weights_digest}>
                {t("llm.digest_recorded")}
              </Badge>
            ) : null}
          </div>
          <p className="truncate font-mono text-xs text-muted-foreground">{m.model_name}</p>
        </div>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              className="-mr-1 sm:size-8"
              aria-label={t("llm.model_actions", { name: m.display_name })}
            >
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={onEdit}>
              <PencilIcon /> {t("llm.edit")}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={onDelete}>
              <Trash2Icon /> {t("common.delete")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-[0.8125rem] text-muted-foreground lg:grid-cols-4">
        <div>
          <dt className="text-xs text-subtle-foreground">{t("llm.context")}</dt>
          <dd className="tabular-nums">
            {formatNumber(m.context_tokens)} / {formatNumber(m.max_output_tokens)}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-subtle-foreground">{t("llm.capabilities")}</dt>
          <dd>{caps.length ? caps.join(" · ") : t("common.none")}</dd>
        </div>
        <div className="col-span-2 min-w-0">
          <dt className="text-xs text-subtle-foreground">{t("llm.prices_per_million")}</dt>
          <dd className="flex flex-wrap gap-x-3 gap-y-0.5">
            <Price label={t("llm.price_in_short")} micros={m.price_input} />
            <Price label={t("llm.price_out_short")} micros={m.price_output} />
            <Price label={t("llm.price_cache_read_short")} micros={m.price_cache_read} />
            <Price label={t("llm.price_cache_write_short")} micros={m.price_cache_write} />
          </dd>
          <dd className="text-xs text-subtle-foreground">
            {t(`llm.price_source_${m.price_source}`)}
            {m.price_updated_at ? ` · ${formatRelative(m.price_updated_at)}` : ""}
          </dd>
        </div>
      </dl>
    </li>
  );
}

/** Models of one connector: list, add, edit, delete and (OpenRouter) price import. */
export function ModelsPanel({ connector }: { connector: LlmConnector }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const list = useRpc("llm_models.list", { connector_id: connector.id });
  const [editing, setEditing] = useState<LlmModel | null>(null);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<LlmModel | null>(null);

  const remove = useRpcMutation("llm_models.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["llm_models.list"] });
      void qc.invalidateQueries({ queryKey: ["llm_connectors.list"] });
      toast(t("llm.model_deleted", { name: deleting?.display_name ?? "" }));
      setDeleting(null);
    },
  });
  const importPrices = useRpcMutation("llm_models.import_prices", {
    onSuccess: () => toast(t("llm.import_started")),
  });
  const conflict = isApiError(remove.error) && remove.error.code === "conflict";
  const models = [...(list.data ?? [])].sort((a, b) =>
    a.display_name.localeCompare(b.display_name),
  );

  return (
    <div className="border-t border-border bg-muted/20">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 sm:px-5">
        <h3 className="text-sm font-semibold">{t("llm.models_title")}</h3>
        <div className="flex flex-wrap items-center gap-2">
          {isOpenRouter(connector) ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => importPrices.mutate({ connector_id: connector.id })}
              disabled={importPrices.isPending}
              aria-busy={importPrices.isPending}
            >
              {importPrices.isPending ? <Spinner /> : <DownloadCloudIcon />}
              {t("llm.import_prices")}
            </Button>
          ) : null}
          <Button size="sm" onClick={() => setCreating(true)}>
            <PlusIcon /> {t("llm.add_model")}
          </Button>
        </div>
      </div>
      {importPrices.error ? (
        <div className="px-4 pb-3 sm:px-5">
          <Alert tone="error">{t("llm.import_failed")}</Alert>
        </div>
      ) : null}
      {list.isPending ? (
        <div className="flex flex-col gap-2 px-5 pb-4" aria-hidden="true">
          <Skeleton className="h-14" />
          <Skeleton className="h-14" />
        </div>
      ) : list.isError ? (
        <ErrorState
          title={t("llm.models_load_error")}
          error={list.error}
          onRetry={() => void list.refetch()}
        />
      ) : models.length === 0 ? (
        <p className="px-5 pb-5 text-sm text-muted-foreground">{t("llm.models_empty")}</p>
      ) : (
        <ul className="divide-y divide-border border-t border-border">
          {models.map((m) => (
            <ModelRow
              key={m.id}
              m={m}
              onEdit={() => setEditing(m)}
              onDelete={() => setDeleting(m)}
            />
          ))}
        </ul>
      )}
      <ModelDialog
        open={creating || editing !== null}
        connector={connector}
        model={editing}
        onClose={() => {
          setCreating(false);
          setEditing(null);
        }}
      />
      <ConfirmDialog
        destructive
        open={deleting !== null}
        onOpenChange={(o) => {
          if (o) return;
          remove.reset();
          setDeleting(null);
        }}
        title={t("llm.delete_model_title", { name: deleting?.display_name ?? "" })}
        text={t("llm.delete_model_text")}
        confirmLabel={t("common.delete")}
        busy={remove.isPending}
        error={conflict ? null : remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      >
        {conflict ? <Alert tone="error">{t("llm.delete_model_conflict")}</Alert> : null}
      </ConfirmDialog>
    </div>
  );
}
