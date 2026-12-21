import { useQueryClient } from "@tanstack/react-query";
import {
  CircleDashedIcon,
  DownloadCloudIcon,
  ListRestartIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  RotateCcwIcon,
  Trash2Icon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { isApiError } from "@/api/errors";
import { useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmModel } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { ConnectorDialog } from "../ConnectorDialog";
import { hostOf, isOpenRouter } from "../logic";
import { TEST_TONE } from "./logic";
import { LastFailure, TestResult } from "./ProviderParts";
import { ErrorNote, HealthBadge, useHealthText } from "./parts";

function ProviderCard({
  c,
  models,
  testing,
  onTest,
  onEdit,
  onDelete,
  onPutBack,
  onList,
  onImportPrices,
  busy,
}: {
  c: LlmConnector;
  models: readonly LlmModel[];
  testing: boolean;
  onTest: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onPutBack: () => void;
  onList: () => void;
  onImportPrices: () => void;
  busy: boolean;
}) {
  const { t } = useI18n();
  const health = useHealthText();
  const h = c.health;
  const out = h.state !== "healthy";
  return (
    <Card data-testid={`provider-${c.id}`} className="flex flex-col gap-3 p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h4 className="truncate text-sm font-semibold">{c.name}</h4>
          <p className="truncate text-[0.8125rem] text-muted-foreground">
            {t(`llm.kind_${c.kind}`)} ·{" "}
            <span className="font-mono text-xs">{hostOf(c.base_url)}</span>
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <HealthBadge health={h} />
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon"
                className="size-8"
                aria-label={t("llm.connector_actions", { name: c.name })}
              >
                <MoreHorizontalIcon />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={onTest}>
                <PlayIcon /> {t("llm.test")}
              </DropdownMenuItem>
              {c.kind !== "systemone" ? (
                <DropdownMenuItem onSelect={onList}>
                  <ListRestartIcon /> {t("llmx.prov_list")}
                </DropdownMenuItem>
              ) : null}
              {isOpenRouter(c) ? (
                <DropdownMenuItem onSelect={onImportPrices}>
                  <DownloadCloudIcon /> {t("llm.import_prices")}
                </DropdownMenuItem>
              ) : null}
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
      </div>
      {out ? (
        <div
          className="flex min-w-0 max-w-full flex-col items-start gap-1.5"
          data-testid={`provider-out-${c.id}`}
        >
          <p className="text-[0.8125rem] text-state-error">{health.label(h)}</p>
          {h.reason_http_status !== null ? (
            <p className="text-xs text-muted-foreground">
              {t("llm.http_status", { status: h.reason_http_status })}
            </p>
          ) : null}
          {h.reason_message ? (
            <p className="font-mono text-xs break-words whitespace-pre-wrap text-muted-foreground">
              {h.reason_message}
            </p>
          ) : null}
          <Button
            variant="secondary"
            size="sm"
            onClick={onPutBack}
            disabled={busy}
            aria-busy={busy}
          >
            {busy ? <Spinner /> : <RotateCcwIcon aria-hidden="true" />}
            {t("llmx.act_put_back")}
          </Button>
        </div>
      ) : null}
      {!out && c.last_failure ? <LastFailure c={c} /> : null}
      <div className="mt-auto flex flex-wrap items-center gap-x-2 gap-y-1">
        <Badge tone={TEST_TONE[c.last_test_status]}>
          {t(`llm.test_status_${c.last_test_status}`)}
        </Badge>
        {!c.enabled ? <Badge tone="neutral">{t("llm.disabled")}</Badge> : null}
        <span className="text-[0.8125rem] text-muted-foreground">
          {t("llmx.prov_added", { n: models.length })}
        </span>
      </div>
      <TestResult c={c} testing={testing} />
    </Card>
  );
}

function Skeletons() {
  return (
    <div
      aria-hidden="true"
      className="grid grid-cols-[minmax(0,1fr)] gap-3 px-5 pb-5 sm:grid-cols-2 xl:grid-cols-3"
    >
      {[0, 1, 2].map((i) => (
        <Skeleton key={i} className="h-32" />
      ))}
    </div>
  );
}

/** Section 1: the providers (connectors) with their health, test, listing and put back. */
export function ProvidersSection({
  connectors,
  models,
  onCreated,
}: {
  connectors: {
    data: LlmConnector[] | undefined;
    isPending: boolean;
    isError: boolean;
    error: Error | null;
    refetch: () => unknown;
  };
  models: readonly LlmModel[];
  /** After a provider was added: the page offers its model list. */
  onCreated: (c: LlmConnector) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [dialog, setDialog] = useState<{ open: boolean; connector: LlmConnector | null }>({
    open: false,
    connector: null,
  });
  const [deleting, setDeleting] = useState<LlmConnector | null>(null);
  // connector id -> `last_tested_at` before the click: the test is over when it changes.
  const [testing, setTesting] = useState<Record<string, string>>({});
  const list = connectors.data ?? [];

  const test = useRpcMutation("llm_connectors.test");
  const startTest = (c: LlmConnector) => {
    setTesting((s) => ({ ...s, [c.id]: c.last_tested_at ?? "" }));
    test.mutate(
      { id: c.id },
      {
        onError: () =>
          setTesting((s) => {
            const { [c.id]: _gone, ...rest } = s;
            return rest;
          }),
      },
    );
  };
  useEffect(() => {
    if (Object.keys(testing).length === 0) return;
    const h = setTimeout(() => setTesting({}), 120_000);
    return () => clearTimeout(h);
  }, [testing]);
  useEffect(() => {
    setTesting((s) => {
      let changed = false;
      const next = { ...s };
      for (const c of connectors.data ?? []) {
        const before = s[c.id];
        if (before !== undefined && (c.last_tested_at ?? "") !== before) {
          delete next[c.id];
          changed = true;
        }
      }
      return changed ? next : s;
    });
  }, [connectors.data]);

  const putBack = useRpcMutation("llm_connectors.put_back", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["llm_connectors.list"] });
      void qc.invalidateQueries({ queryKey: ["llm_models.list"] });
      toast(t("llmx.put_back_done"));
    },
  });
  const listModels = useRpcMutation("llm_connectors.list_models", {
    onSuccess: () => toast(t("llmx.prov_list_started")),
  });
  const importPrices = useRpcMutation("llm_models.import_prices", {
    onSuccess: () => toast(t("llm.import_started")),
  });
  const remove = useRpcMutation("llm_connectors.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["llm_connectors.list"] });
      void qc.invalidateQueries({ queryKey: ["llm_models.list"] });
      setDeleting(null);
    },
  });
  const conflict = isApiError(remove.error) && remove.error.code === "conflict";
  const failed = putBack.error ?? listModels.error ?? importPrices.error ?? test.error;
  const openCreate = () => setDialog({ open: true, connector: null });

  return (
    <Card data-testid="llmx-providers">
      <CardHeader className="flex-col sm:flex-row sm:items-start">
        <div className="min-w-0">
          <CardTitle>{t("llmx.prov_title")}</CardTitle>
          <CardDescription>{t("llmx.prov_text")}</CardDescription>
        </div>
        <Button variant="secondary" onClick={openCreate}>
          <PlusIcon aria-hidden="true" />
          {t("llmx.prov_add")}
        </Button>
      </CardHeader>
      {failed ? (
        <div className="px-5 pb-3">
          <ErrorNote error={failed} />
        </div>
      ) : null}
      {connectors.isPending ? (
        <Skeletons />
      ) : connectors.isError ? (
        <ErrorState
          title={t("llm.load_error")}
          error={connectors.error}
          onRetry={() => void connectors.refetch()}
        />
      ) : list.length === 0 ? (
        <EmptyState
          icon={CircleDashedIcon}
          title={t("llmx.prov_empty_title")}
          text={t("llmx.prov_empty_text")}
          action={
            <Button onClick={openCreate}>
              <PlusIcon aria-hidden="true" /> {t("llmx.prov_add")}
            </Button>
          }
        />
      ) : (
        <ul
          aria-label={t("llmx.prov_title")}
          className="grid grid-cols-[minmax(0,1fr)] gap-3 px-5 pb-5 sm:grid-cols-2 xl:grid-cols-3"
        >
          {[...list]
            .sort((a, b) => a.name.localeCompare(b.name))
            .map((c) => (
              <li key={c.id} className="flex">
                <div className="flex min-w-0 flex-1 flex-col">
                  <ProviderCard
                    c={c}
                    models={models.filter((m) => m.connector_id === c.id)}
                    testing={testing[c.id] !== undefined}
                    onTest={() => startTest(c)}
                    onEdit={() => setDialog({ open: true, connector: c })}
                    onDelete={() => setDeleting(c)}
                    onPutBack={() => putBack.mutate({ id: c.id })}
                    onList={() => listModels.mutate({ id: c.id })}
                    onImportPrices={() => importPrices.mutate({ connector_id: c.id })}
                    busy={putBack.isPending && putBack.variables?.id === c.id}
                  />
                </div>
              </li>
            ))}
        </ul>
      )}
      <p className="px-5 pb-4 text-xs text-subtle-foreground">{t("llm.write_only_note")}</p>
      <ConnectorDialog
        open={dialog.open}
        connector={dialog.connector}
        onClose={() => setDialog({ open: false, connector: dialog.connector })}
        onCreated={onCreated}
      />
      <ConfirmDialog
        destructive
        open={deleting !== null}
        onOpenChange={(o) => {
          if (o) return;
          remove.reset();
          setDeleting(null);
        }}
        title={t("llm.delete_connector_title", { name: deleting?.name ?? "" })}
        text={t("llm.delete_connector_text")}
        confirmLabel={t("common.delete")}
        busy={remove.isPending}
        error={conflict ? null : remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      >
        {conflict ? <Alert tone="error">{t("llm.delete_connector_conflict")}</Alert> : null}
      </ConfirmDialog>
    </Card>
  );
}
