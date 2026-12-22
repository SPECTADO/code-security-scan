// Scan detail › Not scanned (D1, docs/design/stage2.md § 6.6, § 9.6, § 22): the exact list of what
// the scan did not cover, with the reason of every gap: a coverage tree (directories, files,
// units), unverified candidates, analyser hits nobody reviewed, submodules, files that did not
// parse and the library-mode note.

import {
  ChevronRightIcon,
  FileCodeIcon,
  FolderIcon,
  FunctionSquareIcon,
  HomeIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { useRpc } from "@/api/queries";
import type { CoverageNode, Project, Scan } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Pager } from "@/features/admin/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { chainLink } from "./continuation";
import { crumbs, nodeLabel, readSummary, submoduleNotScanned } from "./logic";
import { QuickNotCoveredCard } from "./QuickCards";
import { ToolsOnlyNotCoveredCard } from "./ToolsOnlyCards";
import { TargetedNotCoveredCard } from "./targeted/NotCovered";

const PER_PAGE = 50;

function NodeIcon({ kind }: { kind: string }) {
  const cls = "size-4 shrink-0 text-muted-foreground";
  if (kind === "dir") return <FolderIcon className={cls} aria-hidden="true" />;
  if (kind === "file") return <FileCodeIcon className={cls} aria-hidden="true" />;
  return <FunctionSquareIcon className={cls} aria-hidden="true" />;
}

function CoverageRow({
  node,
  prefix,
  onOpen,
}: {
  node: CoverageNode;
  prefix: string;
  onOpen: () => void;
}) {
  const { t, formatNumber } = useI18n();
  const drill = node.kind !== "unit";
  const body = (
    <>
      <span className="flex min-w-0 items-center gap-2">
        <NodeIcon kind={node.kind} />
        <span className="truncate font-mono text-[0.8125rem]">{nodeLabel(node, prefix)}</span>
        {drill ? (
          <ChevronRightIcon
            className="size-3.5 shrink-0 text-subtle-foreground"
            aria-hidden="true"
          />
        ) : null}
      </span>
      <span className="flex flex-wrap items-center gap-1">
        {node.reasons.map((r) => (
          <Badge key={r} tone="warn">
            {t(`scans.gap.${r}` as MessageKey)}
          </Badge>
        ))}
      </span>
      <span className="text-[0.8125rem] text-muted-foreground tabular-nums sm:text-right">
        {node.kind === "unit"
          ? node.tier !== null
            ? t("scans.coverage_tier", { tier: node.tier })
            : ""
          : t("scans.coverage_units", {
              done: formatNumber(node.units_complete),
              total: formatNumber(node.units),
            })}
      </span>
      <span className="text-[0.8125rem] font-medium tabular-nums sm:text-right">
        {t("scans.coverage_gaps", { n: formatNumber(node.gaps) })}
      </span>
    </>
  );
  const cls =
    "grid grid-cols-2 items-center gap-x-3 gap-y-1 px-4 py-2.5 sm:grid-cols-[minmax(0,2fr)_minmax(0,1.5fr)_8rem_6rem] sm:px-5";
  return (
    <li>
      {drill ? (
        <button
          type="button"
          onClick={onOpen}
          className={cn(
            cls,
            "w-full text-left transition-colors outline-offset-[-2px] hover:bg-accent/60",
          )}
        >
          {body}
        </button>
      ) : (
        <div className={cls}>{body}</div>
      )}
    </li>
  );
}

function CoverageTree({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const [prefix, setPrefix] = useState("");
  const [page, setPage] = useState(1);
  const q = useRpc("scans.coverage", {
    scan_id: scan.id,
    path_prefix: prefix || null,
    gaps_only: true,
    page,
    per_page: PER_PAGE,
  });
  const go = (p: string) => {
    setPrefix(p);
    setPage(1);
  };
  // A file's units are listed under `path_prefix = file path`; a unit row has no further level.
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / q.data.per_page)) : 1;
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t("scans.ns.coverage_title")}</CardTitle>
          <CardDescription>{t("scans.ns.coverage_text")}</CardDescription>
        </div>
      </CardHeader>
      <nav
        aria-label={t("scans.ns.breadcrumb")}
        className="flex flex-wrap items-center gap-1 border-y border-border bg-muted/40 px-4 py-2 text-[0.8125rem] sm:px-5"
      >
        <button
          type="button"
          onClick={() => go("")}
          className="inline-flex items-center gap-1 rounded text-link hover:underline"
        >
          <HomeIcon className="size-3.5" aria-hidden="true" /> {t("scans.ns.root")}
        </button>
        {crumbs(prefix).map((c, i, all) => (
          <span key={c.path} className="inline-flex items-center gap-1">
            <ChevronRightIcon className="size-3 text-subtle-foreground" aria-hidden="true" />
            {i === all.length - 1 ? (
              <span className="font-mono text-foreground" aria-current="page">
                {c.label}
              </span>
            ) : (
              <button
                type="button"
                onClick={() => go(c.path)}
                className="rounded font-mono text-link hover:underline"
              >
                {c.label}
              </button>
            )}
          </span>
        ))}
      </nav>
      {q.isPending ? (
        <div className="flex flex-col gap-2 p-4" aria-hidden="true">
          <Skeleton className="h-8" />
          <Skeleton className="h-8" />
          <Skeleton className="h-8" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title={t("scans.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      ) : q.data.items.length === 0 ? (
        <EmptyState
          icon={ShieldCheckIcon}
          title={t("scans.ns.no_gaps_title")}
          text={t("scans.ns.no_gaps_text")}
          className="py-8"
        />
      ) : (
        <>
          <div
            aria-hidden="true"
            className="hidden border-b border-border px-5 py-2 text-xs font-medium text-muted-foreground sm:grid sm:grid-cols-[minmax(0,2fr)_minmax(0,1.5fr)_8rem_6rem] sm:gap-x-3"
          >
            <span>{t("scans.ns.col_path")}</span>
            <span>{t("scans.ns.col_reason")}</span>
            <span className="text-right">{t("scans.ns.col_done")}</span>
            <span className="text-right">{t("scans.ns.col_gaps")}</span>
          </div>
          <ul className="divide-y divide-border" aria-label={t("scans.ns.coverage_title")}>
            {q.data.items.map((n) => (
              <CoverageRow
                key={`${n.kind}:${n.path}`}
                node={n}
                prefix={prefix}
                onOpen={() => go(n.path)}
              />
            ))}
          </ul>
          <Pager page={page} pages={pages} onPage={setPage} />
        </>
      )}
    </Card>
  );
}

/** Submodules that were not fetched, with the reason (D12); parse failures from the coverage. */
function SubmodulesCard({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const rows = scan.submodules.filter((s) => submoduleNotScanned(s.status));
  if (rows.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.ns.submodules_title")}</CardTitle>
          <CardDescription>{t("scans.ns.submodules_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="pb-2">
        <ul className="divide-y divide-border">
          {rows.map((s) => (
            <li
              key={s.path}
              className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0">
                <p className="truncate font-mono text-[0.8125rem]">{s.path}</p>
                <p className="truncate text-xs text-muted-foreground">
                  {s.repo ?? s.url_host ?? t("common.none")}
                  {s.commit_sha ? ` · ${s.commit_sha.slice(0, 7)}` : ""}
                </p>
              </div>
              <Badge tone="warn" className="self-start sm:self-auto">
                {t(`scans.submodule.${s.status}` as MessageKey)}
              </Badge>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

function ParseFailuresCard({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const q = useRpc("scans.coverage", {
    scan_id: scan.id,
    path_prefix: null,
    gaps_only: true,
    page: 1,
    per_page: PER_PAGE,
  });
  const files = q.data?.parse_failures ?? [];
  if (files.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.ns.parse_title")}</CardTitle>
          <CardDescription>{t("scans.ns.parse_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-1">
          {files.map((f) => (
            <li key={f} className="truncate font-mono text-[0.8125rem]">
              {f}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

function UnverifiedCard({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const [page, setPage] = useState(1);
  const q = useRpc("scans.candidates", {
    scan_id: scan.id,
    statuses: ["unverified_budget", "unverified_time"],
    page,
    per_page: 100,
  });
  const rows = q.data?.items ?? [];
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / q.data.per_page)) : 1;
  if (q.isSuccess && rows.length === 0 && pages === 1) return null;
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t("scans.ns.unverified_title")}</CardTitle>
          <CardDescription>{t("scans.ns.unverified_text")}</CardDescription>
        </div>
        {q.isSuccess ? <Badge tone="warn">{formatNumber(rows.length)}</Badge> : null}
      </CardHeader>
      {q.isPending ? (
        <div className="p-4">
          <Skeleton className="h-8" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title={t("scans.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      ) : (
        <>
          <ul className="divide-y divide-border border-t border-border">
            {rows.map((c) => (
              <li key={c.id} className="flex flex-col gap-1 px-4 py-3 sm:px-5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{c.title}</span>
                  <Badge tone="outline">{t(`findings.class.${c.agent_class}` as MessageKey)}</Badge>
                  <Badge tone="warn">{t(`scans.candidate.${c.status}` as MessageKey)}</Badge>
                </div>
                <p className="truncate font-mono text-xs text-muted-foreground">
                  {c.file_path}
                  {c.start_line ? `:${c.start_line}` : ""}
                  {c.symbol ? ` · ${c.symbol}` : ""}
                </p>
                <p className="text-[0.8125rem] break-words text-muted-foreground">{c.claim}</p>
              </li>
            ))}
          </ul>
          <Pager page={page} pages={pages} onPage={setPage} />
        </>
      )}
    </Card>
  );
}

function NotReviewedHitsCard({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const [page, setPage] = useState(1);
  const q = useRpc("scans.analyser_hits", {
    scan_id: scan.id,
    disposition: "not_reviewed",
    page,
    per_page: 25,
  });
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / q.data.per_page)) : 1;
  if (q.isSuccess && q.data.total === 0) return null;
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t("scans.ns.hits_title")}</CardTitle>
          <CardDescription>{t("scans.ns.hits_text")}</CardDescription>
        </div>
        {q.isSuccess ? <Badge tone="warn">{formatNumber(q.data.total)}</Badge> : null}
      </CardHeader>
      {q.isPending ? (
        <div className="p-4">
          <Skeleton className="h-8" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title={t("scans.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      ) : (
        <>
          <ul className="divide-y divide-border border-t border-border">
            {q.data.items.map((h) => (
              <li key={h.id} className="flex flex-col gap-1 px-4 py-3 sm:px-5">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="outline">{t(`scans.tool.${h.tool}` as MessageKey)}</Badge>
                  <span className="font-mono text-xs text-muted-foreground">{h.rule_id}</span>
                </div>
                <p className="truncate font-mono text-xs text-muted-foreground">
                  {h.file_path}
                  {h.start_line ? `:${h.start_line}` : ""}
                </p>
                <p className="text-[0.8125rem] break-words">{h.message}</p>
              </li>
            ))}
          </ul>
          <Pager page={page} pages={pages} onPage={setPage} />
        </>
      )}
    </Card>
  );
}

export function NotScannedTab({ project, scan }: { project: Project; scan: Scan }) {
  const { t, formatDateTime } = useI18n();
  const next = chainLink(scan.chain, scan.continued_by_scan_id);
  const prev = chainLink(scan.chain, scan.continues_scan_id);
  const summary = readSummary(scan.summary);
  // A quick scan writes no coverage rows: the card states what it did not look for instead.
  const toolsOnly = scan.kind === "tools_only";
  const targeted = scan.kind === "targeted";
  const quick = scan.kind === "quick" || toolsOnly || targeted;
  const href = (id: string) => `/projects/${project.id}/scans/${id}`;
  return (
    <div className="flex flex-col gap-4">
      {scan.continued_by_scan_id ? (
        <div data-testid="ns-continued">
          <Alert tone="info">
            <p className="font-medium text-foreground">{t("scans.ns.continued_title")}</p>
            <p className="mt-0.5">
              {next
                ? t("scans.ns.continued_text", { date: formatDateTime(next.created_at) })
                : t("scans.ns.continued_text_plain")}
            </p>
            <Link
              to={href(scan.continued_by_scan_id)}
              className="mt-1.5 inline-block rounded text-[0.8125rem] font-medium text-link hover:underline"
            >
              {t("scans.ns.continued_open")}
            </Link>
          </Alert>
        </div>
      ) : null}
      {scan.continues_scan_id ? (
        <div data-testid="ns-continues">
          <Alert tone="info">
            {prev
              ? t("scans.ns.continues_text", { date: formatDateTime(prev.created_at) })
              : t("scans.ns.continues_text_plain")}
          </Alert>
        </div>
      ) : null}
      {quick ? (
        <Alert tone="info">
          {t(
            toolsOnly
              ? "scans.tools_only.ns_intro"
              : targeted
                ? "targeted.ns.intro"
                : "scans.quick.ns_intro",
          )}
        </Alert>
      ) : scan.status === "partial" ? (
        <Alert tone="warn">{t("scans.ns.partial_note")}</Alert>
      ) : (
        <Alert tone="info">{t("scans.ns.intro")}</Alert>
      )}
      {summary?.libraryMode ? <Alert tone="info">{t("scans.ns.library_mode")}</Alert> : null}
      {toolsOnly ? (
        <ToolsOnlyNotCoveredCard scan={scan} />
      ) : targeted ? (
        <TargetedNotCoveredCard scan={scan} />
      ) : quick ? (
        <QuickNotCoveredCard scan={scan} />
      ) : (
        <CoverageTree scan={scan} />
      )}
      <UnverifiedCard scan={scan} />
      <NotReviewedHitsCard scan={scan} />
      <SubmodulesCard scan={scan} />
      {quick ? null : <ParseFailuresCard scan={scan} />}
    </div>
  );
}
