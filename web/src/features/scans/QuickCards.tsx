// Cards of a quick scan (ADR 0040, docs/design/stage2.md § 6.8): what the analysers reported and
// what the scan did not look for. A quick scan writes no coverage rows, so the "Not scanned" tab
// shows `QuickNotCoveredCard` where a full scan shows the coverage tree.

import { MinusIcon, ShieldAlertIcon } from "lucide-react";
import type { Scan } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type MessageKey, useI18n } from "@/i18n";
import { QUICK_NOT_LOOKED_FOR, readSummary, type Tone } from "./logic";

const RUN_TONE: Record<string, Tone> = {
  done: "ok",
  running: "info",
  failed: "error",
  timeout: "warn",
  skipped: "neutral",
};

function runStatusKey(status: string): MessageKey {
  return (
    status in RUN_TONE ? `scans.run_status.${status}` : "scans.run_status.unknown"
  ) as MessageKey;
}

function toolKey(tool: string): MessageKey {
  return `scans.tool.${tool}` as MessageKey;
}

/** Counters of the analyser hits and the state of each tool (Summary tab). */
export function QuickResultCard({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const quick = readSummary(scan.summary)?.quick;
  if (scan.kind !== "quick" || !quick) return null;
  const n = (v: number | null) => (v === null ? "—" : formatNumber(v));
  const stats: [string, number | null][] = [
    [t("scans.quick.hits"), quick.hits],
    [t("scans.quick.candidates"), quick.candidates],
    [t("scans.quick.merged"), quick.mergedHits],
    [t("scans.quick.no_class"), quick.hitsWithoutClass],
  ];
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.quick.result_title")}</CardTitle>
          <CardDescription>{t("scans.quick.result_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
          {stats.map(([label, v]) => (
            <div key={label}>
              <dt className="text-xs text-muted-foreground">{label}</dt>
              <dd className="text-lg font-semibold tabular-nums">{n(v)}</dd>
            </div>
          ))}
        </dl>
        {quick.tools.length > 0 ? (
          <ul className="flex flex-wrap gap-2" aria-label={t("scans.quick.tools")}>
            {quick.tools.map((x) => (
              <li key={x.tool}>
                <Badge tone={RUN_TONE[x.status] ?? "neutral"}>
                  {t(toolKey(x.tool))}: {t(runStatusKey(x.status))}
                </Badge>
              </li>
            ))}
          </ul>
        ) : null}
      </CardContent>
    </Card>
  );
}

/** The gaps of a quick scan, in plain words (Not scanned tab). */
export function QuickNotCoveredCard({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const quick = readSummary(scan.summary)?.quick;
  const classes = quick?.notLookedFor ?? [...QUICK_NOT_LOOKED_FOR];
  const missing = (quick?.tools ?? []).filter((x) => x.status !== "done");
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.quick.ns_title")}</CardTitle>
          <CardDescription>{t("scans.quick.ns_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="pb-2">
        <ul className="divide-y divide-border">
          {classes.map((c) => (
            <li key={c} className="flex items-start gap-2.5 py-2.5 text-[0.8125rem]">
              <ShieldAlertIcon
                className="mt-0.5 size-4 shrink-0 text-state-warn"
                aria-hidden="true"
              />
              <span className="min-w-0">
                <span className="font-medium">{t(`findings.class.${c}` as MessageKey)}</span>
                <span className="text-muted-foreground">
                  {" "}
                  · {t("scans.quick.class_not_looked")}
                </span>
              </span>
            </li>
          ))}
          {missing.map((x) => (
            <li key={x.tool} className="flex items-start gap-2.5 py-2.5 text-[0.8125rem]">
              <MinusIcon
                className="mt-0.5 size-4 shrink-0 text-subtle-foreground"
                aria-hidden="true"
              />
              <span className="min-w-0">
                <span className="font-medium">{t(toolKey(x.tool))}</span>
                <span className="text-muted-foreground">
                  {" "}
                  · {t("scans.quick.tool_missing", { status: t(runStatusKey(x.status)) })}
                </span>
              </span>
            </li>
          ))}
          {quick?.overCap ? (
            <li className="flex items-start gap-2.5 py-2.5 text-[0.8125rem]">
              <MinusIcon
                className="mt-0.5 size-4 shrink-0 text-subtle-foreground"
                aria-hidden="true"
              />
              <span className="text-muted-foreground">
                {t("scans.quick.over_cap", { n: formatNumber(quick.overCap) })}
              </span>
            </li>
          ) : null}
        </ul>
      </CardContent>
    </Card>
  );
}
