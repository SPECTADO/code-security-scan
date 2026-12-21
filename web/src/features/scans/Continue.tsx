// Continuing an unfinished scan (docs/design/stage2.md § 32.11, ADR 0046): the action with the
// server's reason when it is not available, the confirm dialog, and the chain strip that links a
// scan to the one it continues and the one that continued it, with the totals of the whole chain.
// Eligibility is the server's: the action only displays `scan.continuation` and the server refuses
// `scans.continue` again.

import { useQueryClient } from "@tanstack/react-query";
import { LinkIcon, RotateCwIcon } from "lucide-react";
import { Link, useNavigate } from "react-router";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, Scan, ScanKind, ScanListItem } from "@/api/types";
import { useMe } from "@/app/session";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { chainLink, continueAction, unitTotals } from "./continuation";
import { continueErrorText } from "./errors";
import { formatDuration, formatUsd, shortSha } from "./logic";
import { ScanStatusBadge } from "./parts";

type Continuable = Pick<Scan, "id" | "status" | "continuation"> & {
  kind: ScanKind;
  commit_sha: string | null;
};

/**
 * Facts of the dialog: what is taken over (partial full scans only) from the earlier scan's own
 * data. A failed scan never ran finalise, so its waiting candidates are still `pending`, which
 * `scans.candidates` does not list: no counts are shown for it rather than a wrong one.
 */
function useTakeOver(scanId: string, kind: ScanKind, status: Scan["status"], enabled: boolean) {
  const full = kind === "full" && status === "partial";
  const coverage = useRpc(
    "scans.coverage",
    { scan_id: scanId, path_prefix: null, gaps_only: false, page: 1, per_page: 200 },
    { enabled: enabled && full },
  );
  const waiting = useRpc(
    "scans.candidates",
    { scan_id: scanId, statuses: ["unverified_budget", "unverified_time"], page: 1, per_page: 1 },
    { enabled: enabled && full },
  );
  if (!full) return { units: null, waiting: null };
  const units = coverage.data ? unitTotals(coverage.data.items, coverage.data.total) : null;
  return { units, waiting: waiting.data?.total ?? null };
}

/** The confirm dialog: the same commit, only the remaining part, the daily cap, a fresh ceiling. */
export function ContinueScanDialog({
  project,
  scan,
  open,
  onOpenChange,
}: {
  project: Project;
  scan: Continuable;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t, locale, formatDateTime } = useI18n();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const me = useMe();
  const isAdmin = me.user.role === "admin";
  const c = scan.continuation;
  const config = useRpc("projects.scan_config.get", { project_id: project.id }, { enabled: open });
  const { units, waiting } = useTakeOver(scan.id, scan.kind, scan.status, open);
  const go = useRpcMutation("scans.continue", {
    onSuccess: (next) => {
      toast(t("scans.continue.started"));
      onOpenChange(false);
      // The caller's own events are not echoed: refresh the earlier scan, the list and the cap.
      void qc.invalidateQueries({
        predicate: (q) =>
          ["scans.get", "scans.list", "scans.availability"].includes(String(q.queryKey[0])),
      });
      navigate(`/projects/${project.id}/scans/${next.id}`);
    },
  });
  const ceiling = config.data?.effective.cost_ceiling_micros;
  const sha = shortSha(scan.commit_sha);
  const what =
    scan.kind === "quick"
      ? t("scans.continue.what_quick", { sha })
      : units && waiting !== null
        ? t("scans.continue.what_full", {
            sha,
            done: units.done,
            total: units.total,
            waiting,
          })
        : t("scans.continue.what_full_plain", { sha });
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) go.reset();
        onOpenChange(o);
      }}
    >
      <DialogContent closeLabel={t("common.close")}>
        <DialogHeader>
          <DialogTitle>{t("scans.continue.title")}</DialogTitle>
          <DialogDescription>{t("scans.continue.text")}</DialogDescription>
        </DialogHeader>
        <DialogBody className="flex flex-col gap-3">
          <ul className="flex flex-col gap-2.5 text-sm" data-testid="continue-facts">
            <li>{what}</li>
            <li>
              {isAdmin || !c || c.daily_cap === null
                ? t("scans.continue.cap_admin")
                : t("scans.continue.cap", { cap: c.daily_cap, used: c.used_today })}
              {ceiling !== undefined
                ? ` ${t("scans.continue.ceiling", { ceiling: formatUsd(ceiling, locale) })}`
                : ""}
            </li>
            {scan.kind === "full" ? (
              <li className="text-muted-foreground">{t("scans.continue.caveat")}</li>
            ) : null}
          </ul>
          {c?.continuable_until ? (
            <p className="text-[0.8125rem] text-muted-foreground">
              {t("scans.continue.until", { date: formatDateTime(c.continuable_until) })}
            </p>
          ) : null}
          {go.error ? (
            <Alert tone="error">{continueErrorText(t, go.error, scan.kind)}</Alert>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" type="button" onClick={() => onOpenChange(false)}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            disabled={go.isPending}
            aria-busy={go.isPending}
            onClick={() => go.mutate({ scan_id: scan.id })}
          >
            {go.isPending ? <Spinner /> : <RotateCwIcon />} {t("scans.continue.action")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * The Continue button of one scan: enabled, or disabled with the server's reason as text next to
 * it (as the start dialog shows the reasons of a scan type); nothing where it does not apply.
 * `compact` is the row and card variant.
 */
export function ContinueAction({
  project,
  scan,
  compact = false,
  className,
  onOpen,
}: {
  project: Project;
  scan: Pick<Continuable, "status" | "continuation">;
  compact?: boolean;
  className?: string;
  onOpen: () => void;
}) {
  const { t } = useI18n();
  const me = useMe();
  const action = continueAction(scan, project, me.user.role === "admin", t);
  if (action.mode === "none") return null;
  const hintId = `continue-hint-${scan.continuation?.scan_id ?? "x"}`;
  return (
    <div className={cn("flex min-w-0 flex-col items-start gap-1.5", className)}>
      <Button
        type="button"
        size={compact ? "sm" : "md"}
        variant={compact ? "secondary" : "default"}
        disabled={action.mode === "disabled"}
        aria-describedby={action.mode === "disabled" ? hintId : undefined}
        onClick={onOpen}
      >
        <RotateCwIcon /> {t("scans.continue.action")}
      </Button>
      {action.mode === "disabled" ? (
        <p id={hintId} className="max-w-prose text-[0.8125rem] leading-5 text-state-warn">
          {action.text}
          {action.fix ? (
            <>
              {" "}
              <Link
                to={action.fix.to}
                className="font-medium whitespace-nowrap text-link underline-offset-2 hover:underline"
              >
                {action.fix.label}
              </Link>
            </>
          ) : null}
        </p>
      ) : null}
    </div>
  );
}

/** "Continued" / "Continuation" markers of a list row. */
export function ChainMarkers({
  scan,
}: {
  scan: Pick<ScanListItem, "continues_scan_id" | "continued_by_scan_id">;
}) {
  const { t } = useI18n();
  return (
    <>
      {scan.continues_scan_id ? (
        <span
          className="inline-flex items-center gap-1 text-xs text-muted-foreground"
          data-testid="marker-continuation"
        >
          <LinkIcon className="size-3" aria-hidden="true" /> {t("scans.continue.marker_continues")}
        </span>
      ) : null}
      {scan.continued_by_scan_id ? (
        <span
          className="inline-flex items-center gap-1 text-xs text-muted-foreground"
          data-testid="marker-continued"
        >
          <LinkIcon className="size-3" aria-hidden="true" /> {t("scans.continue.marker_continued")}
        </span>
      ) : null}
    </>
  );
}

/** Chain strip of the scan detail: links both ways, the links with their status, the totals. */
export function ChainCard({ project, scan }: { project: Project; scan: Scan }) {
  const { t, formatDateTime, formatNumber, locale } = useI18n();
  if (!scan.chain && !scan.continues_scan_id && !scan.continued_by_scan_id) return null;
  const chain = scan.chain;
  const prev = chainLink(chain, scan.continues_scan_id);
  const next = chainLink(chain, scan.continued_by_scan_id);
  const href = (id: string) => `/projects/${project.id}/scans/${id}`;
  const linkText = (key: MessageKey, id: string, at: string | undefined) => (
    <Link to={href(id)} className="font-medium text-link underline-offset-2 hover:underline">
      {at ? t(key, { date: formatDateTime(at) }) : t(`${key}_plain` as MessageKey)}
    </Link>
  );
  const tot = chain?.totals;
  return (
    <Card data-testid="chain-card">
      <CardHeader>
        <CardTitle>{t("scans.chain.title")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <ul className="flex flex-col gap-1.5 text-sm">
          {scan.continues_scan_id ? (
            <li>{linkText("scans.chain.continues", scan.continues_scan_id, prev?.created_at)}</li>
          ) : null}
          {scan.continued_by_scan_id ? (
            <li>
              {linkText("scans.chain.continued_by", scan.continued_by_scan_id, next?.created_at)}
            </li>
          ) : null}
        </ul>
        {chain && chain.links.length > 1 ? (
          <ol className="flex flex-col gap-1.5" aria-label={t("scans.chain.links")}>
            {chain.links.map((l, i) => (
              <li
                key={l.id}
                className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[0.8125rem]"
              >
                <span className="w-5 text-xs text-subtle-foreground tabular-nums">{i + 1}.</span>
                <ScanStatusBadge status={l.status} />
                {l.id === scan.id ? (
                  <span className="font-medium">{t("scans.chain.this")}</span>
                ) : (
                  <Link to={href(l.id)} className="text-link underline-offset-2 hover:underline">
                    {formatDateTime(l.created_at)}
                  </Link>
                )}
                {l.id === scan.id ? (
                  <time className="text-muted-foreground" dateTime={l.created_at}>
                    {formatDateTime(l.created_at)}
                  </time>
                ) : null}
              </li>
            ))}
          </ol>
        ) : null}
        {tot ? (
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-sm sm:grid-cols-3 lg:grid-cols-5">
            <Total label={t("scans.chain.cost")}>
              {formatUsd(tot.cost_spent_micros, locale)}
              {tot.cost_incomplete ? (
                <span className="ml-1 text-xs text-muted-foreground">
                  {t("scans.chain.incomplete")}
                </span>
              ) : null}
            </Total>
            <Total label={t("scans.chain.tokens")}>
              {t("scans.chain.tokens_value", {
                in: formatNumber(tot.tokens_in),
                out: formatNumber(tot.tokens_out),
              })}
            </Total>
            <Total label={t("scans.chain.calls")}>{formatNumber(tot.llm_calls)}</Total>
            <Total label={t("scans.chain.duration")}>
              {formatDuration(tot.duration_seconds * 1000)}
            </Total>
            <Total label={t("scans.chain.findings")}>{formatNumber(tot.findings_new)}</Total>
          </dl>
        ) : null}
        <p className="text-xs text-muted-foreground">{t("scans.chain.totals_note")}</p>
      </CardContent>
    </Card>
  );
}

function Total({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 font-medium tabular-nums">{children}</dd>
    </div>
  );
}
