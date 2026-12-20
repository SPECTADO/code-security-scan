import { useQueryClient } from "@tanstack/react-query";
import {
  BotIcon,
  ChevronDownIcon,
  CircleDashedIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  Trash2Icon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { ConnectorTestStatus, LlmConnector } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { PageHeader } from "@/features/projects/parts";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { useTopic } from "../hooks";
import { ConnectorDialog } from "./ConnectorDialog";
import { LlmNav } from "./LlmNav";
import { hostOf, parseTestDetails } from "./logic";
import { ModelsPanel } from "./ModelsPanel";

const TEST_TONE: Record<ConnectorTestStatus, "neutral" | "ok" | "error"> = {
  untested: "neutral",
  ok: "ok",
  failed: "error",
};

/** A test is "running" from the click until `last_tested_at` changes (event or refetch). */
function TestResult({ c, testing }: { c: LlmConnector; testing: boolean }) {
  const { t, formatRelative, formatDateTime, formatNumber } = useI18n();
  const d = parseTestDetails(c.last_test_details);
  if (testing)
    return (
      <p className="flex items-center gap-2 text-[0.8125rem] text-muted-foreground" role="status">
        <Spinner /> {t("llm.testing")}
      </p>
    );
  if (c.last_test_status === "untested" || !c.last_tested_at)
    return <p className="text-[0.8125rem] text-subtle-foreground">{t("llm.never_tested")}</p>;
  return (
    <div className="text-[0.8125rem] text-muted-foreground" role="status">
      <p>
        <time dateTime={c.last_tested_at} title={formatDateTime(c.last_tested_at)}>
          {t("llm.tested_ago", { when: formatRelative(c.last_tested_at) })}
        </time>
        {d.latency_ms !== undefined
          ? ` · ${t("llm.latency", { ms: formatNumber(d.latency_ms) })}`
          : ""}
        {d.http_status !== undefined ? ` · HTTP ${d.http_status}` : ""}
        {d.error_class ? ` · ${t("llm.error_class", { name: d.error_class })}` : ""}
      </p>
      {c.last_test_status === "ok" && d.models.length > 0 ? (
        <details className="mt-1">
          <summary className="cursor-pointer text-link">
            {t("llm.test_models", { count: d.models.length })}
          </summary>
          <ul className="mt-1 flex flex-wrap gap-1">
            {d.models.map((m) => (
              <li key={m} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                {m}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

function ConnectorCard({
  c,
  testing,
  onTest,
  onEdit,
  onDelete,
}: {
  c: LlmConnector;
  testing: boolean;
  onTest: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const panelId = `models-${c.id}`;
  return (
    <li className="flex flex-col">
      <div className="flex flex-col gap-3 px-4 py-4 sm:px-5">
        <div className="flex items-start gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-foreground/80">
            <BotIcon className="size-4" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <h2 className="truncate text-sm font-semibold">{c.name}</h2>
              <Badge tone="outline">{t(`llm.kind_${c.kind}`)}</Badge>
              <Badge tone={TEST_TONE[c.last_test_status]}>
                {t(`llm.test_status_${c.last_test_status}`)}
              </Badge>
              {!c.enabled ? <Badge tone="neutral">{t("llm.disabled")}</Badge> : null}
              {c.allow_private_network ? (
                <Badge tone="warn">{t("llm.private_network_badge")}</Badge>
              ) : null}
            </div>
            <p className="mt-0.5 truncate font-mono text-xs text-muted-foreground">
              {hostOf(c.base_url)}
              {c.key_hint ? ` · ••••${c.key_hint}` : ` · ${t("llm.no_key")}`}
            </p>
          </div>
          <div className="hidden shrink-0 items-center gap-1 sm:flex">
            <Button
              variant="secondary"
              size="sm"
              onClick={onTest}
              disabled={testing}
              aria-busy={testing}
            >
              {testing ? <Spinner /> : <PlayIcon />} {t("llm.test")}
            </Button>
          </div>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon"
                className="-mr-1 sm:size-8"
                aria-label={t("llm.connector_actions", { name: c.name })}
              >
                <MoreHorizontalIcon />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={onTest} className="sm:hidden">
                <PlayIcon /> {t("llm.test")}
              </DropdownMenuItem>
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
        <div className="flex flex-wrap items-end justify-between gap-3 sm:pl-12">
          <TestResult c={c} testing={testing} />
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-controls={panelId}
            className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-[0.8125rem] font-medium text-muted-foreground hover:bg-accent hover:text-foreground"
          >
            {t("llm.models_count", { count: c.model_count })}
            <ChevronDownIcon
              className={cn("size-4 transition-transform", open && "rotate-180")}
              aria-hidden="true"
            />
          </button>
        </div>
      </div>
      {open ? (
        <div id={panelId}>
          <ModelsPanel connector={c} />
        </div>
      ) : null}
    </li>
  );
}

function ListSkeleton() {
  return (
    <ul aria-hidden="true" className="divide-y divide-border">
      {[0, 1].map((i) => (
        <li key={i} className="flex items-center gap-3 px-5 py-4">
          <Skeleton className="size-9 rounded-lg" />
          <div className="flex flex-1 flex-col gap-2">
            <Skeleton className="h-3.5 w-40" />
            <Skeleton className="h-3 w-56 max-w-full" />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function LlmConnectorsPage() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const list = useRpc("llm_connectors.list");
  const [dialog, setDialog] = useState<{ open: boolean; connector: LlmConnector | null }>({
    open: false,
    connector: null,
  });
  const [deleting, setDeleting] = useState<LlmConnector | null>(null);
  // connector id -> `last_tested_at` before the click ("" = never): the test is over when it changes.
  const [testing, setTesting] = useState<Record<string, string>>({});

  useTopic("admin");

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
  // The result arrives as `llm_connector.tested`; give up waiting after 2 minutes.
  useEffect(() => {
    if (Object.keys(testing).length === 0) return;
    const h = setTimeout(() => setTesting({}), 120_000);
    return () => clearTimeout(h);
  }, [testing]);
  useEffect(() => {
    if (!list.data) return;
    setTesting((s) => {
      let changed = false;
      const next = { ...s };
      for (const c of list.data) {
        const before = s[c.id];
        if (before !== undefined && (c.last_tested_at ?? "") !== before) {
          delete next[c.id];
          changed = true;
        }
      }
      return changed ? next : s;
    });
  }, [list.data]);

  const remove = useRpcMutation("llm_connectors.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["llm_connectors.list"] });
      setDeleting(null);
    },
  });
  const conflict = isApiError(remove.error) && remove.error.code === "conflict";
  const sorted = [...(list.data ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const openCreate = () => setDialog({ open: true, connector: null });

  return (
    <>
      <PageHeader
        title={t("llm.connectors_title")}
        subtitle={t("llm.connectors_subtitle")}
        actions={
          <Button onClick={openCreate}>
            <PlusIcon /> {t("llm.new_connector")}
          </Button>
        }
      />
      <LlmNav />
      {list.data && list.data.length > 0 && list.data.every((c) => c.model_count === 0) ? (
        <Alert tone="info" className="mb-4">
          {t("llm.no_models_hint")}
        </Alert>
      ) : null}
      {test.error ? (
        <Alert tone="error" className="mb-4">
          {t("llm.test_failed_to_start")}
        </Alert>
      ) : null}
      <Card className="overflow-hidden">
        {list.isPending ? (
          <ListSkeleton />
        ) : list.isError ? (
          <ErrorState
            title={t("llm.load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : sorted.length === 0 ? (
          <EmptyState
            icon={CircleDashedIcon}
            title={t("llm.empty_title")}
            text={t("llm.empty_text")}
            action={
              <Button onClick={openCreate}>
                <PlusIcon /> {t("llm.new_connector")}
              </Button>
            }
          />
        ) : (
          <ul className="divide-y divide-border" aria-label={t("llm.connectors_title")}>
            {sorted.map((c) => (
              <ConnectorCard
                key={c.id}
                c={c}
                testing={testing[c.id] !== undefined}
                onTest={() => startTest(c)}
                onEdit={() => setDialog({ open: true, connector: c })}
                onDelete={() => setDeleting(c)}
              />
            ))}
          </ul>
        )}
      </Card>
      <p className="mt-3 text-xs text-subtle-foreground">{t("llm.write_only_note")}</p>

      <ConnectorDialog
        open={dialog.open}
        connector={dialog.connector}
        onClose={() => setDialog({ open: false, connector: dialog.connector })}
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
    </>
  );
}
