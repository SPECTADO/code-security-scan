// Cards of a tools-only scan (ADR 0042, docs/design/stage2.md § 6.9): what the analysers reported
// and what the scan did not look for. Like a quick scan it writes no coverage rows, so the "Not
// scanned" tab shows `ToolsOnlyNotCoveredCard` where a full scan shows the coverage tree.

import { MinusIcon, ShieldAlertIcon } from "lucide-react";
import type { Scan } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type MessageKey, useI18n } from "@/i18n";
import { QUICK_NOT_LOOKED_FOR, readSummary } from "./logic";
import { RUN_TONE, runStatusKey, toolKey } from "./toolRuns";

/** Counters of the stored hits and the state of each tool (Summary tab). */
export function ToolsOnlyResultCard({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const r = readSummary(scan.summary)?.toolsOnly;
  if (scan.kind !== "tools_only" || !r) return null;
  const n = (v: number | null) => (v === null ? "—" : formatNumber(v));
  const stats: [string, number | null][] = [
    [t("scans.tools_only.hits"), r.hits],
    [t("scans.tools_only.created"), r.unverifiedCreated],
    [t("scans.tools_only.counted"), r.countedCreated],
    [t("scans.tools_only.seen"), r.seenExisting],
    [t("scans.tools_only.fixed_kept"), r.fixedNotReopened],
    [t("scans.tools_only.reused"), r.reusedVerdicts],
    [t("scans.tools_only.rejected"), r.knownRejected],
    [t("scans.tools_only.no_class"), r.hitsWithoutClass],
  ];
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.tools_only.result_title")}</CardTitle>
          <CardDescription>{t("scans.tools_only.result_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
          {stats.map(([label, v]) => (
            <div key={label} className="min-w-0">
              <dt className="text-xs text-muted-foreground">{label}</dt>
              <dd className="text-lg font-semibold tabular-nums">{n(v)}</dd>
            </div>
          ))}
        </dl>
        {r.tools.length > 0 ? (
          <ul className="flex flex-wrap gap-2" aria-label={t("scans.quick.tools")}>
            {r.tools.map((x) => (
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

/** The gaps of a tools-only scan, in plain words (Not scanned tab). */
export function ToolsOnlyNotCoveredCard({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const r = readSummary(scan.summary)?.toolsOnly;
  const classes = r?.notLookedFor ?? [...QUICK_NOT_LOOKED_FOR];
  const missing = (r?.tools ?? []).filter((x) => x.status !== "done");
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("scans.tools_only.ns_title")}</CardTitle>
          <CardDescription>{t("scans.tools_only.ns_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="pb-2">
        <ul className="divide-y divide-border">
          <li className="flex items-start gap-2.5 py-2.5 text-[0.8125rem]">
            <ShieldAlertIcon
              className="mt-0.5 size-4 shrink-0 text-state-warn"
              aria-hidden="true"
            />
            <span className="min-w-0">
              <span className="font-medium">{t("scans.tools_only.no_verification")}</span>
              <span className="text-muted-foreground">
                {" "}
                · {t("scans.tools_only.no_verification_text")}
              </span>
            </span>
          </li>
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
                  · {t("scans.tools_only.class_not_looked")}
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
          {r?.overCap ? (
            <li className="flex items-start gap-2.5 py-2.5 text-[0.8125rem]">
              <MinusIcon
                className="mt-0.5 size-4 shrink-0 text-subtle-foreground"
                aria-hidden="true"
              />
              <span className="text-muted-foreground">
                {t("scans.quick.over_cap", { n: formatNumber(r.overCap) })}
              </span>
            </li>
          ) : null}
        </ul>
      </CardContent>
    </Card>
  );
}
