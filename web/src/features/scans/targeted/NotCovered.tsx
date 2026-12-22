// Tab "Not scanned" of a targeted scan (docs/design/stage2.md section 36.4). Like a quick scan it
// writes no coverage rows, so the tab says what it did not look at: the checks that did not run,
// the technologies no pack covers, and that everything outside the selected places is unexamined.

import { PauseCircleIcon } from "lucide-react";
import type { Scan } from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { type MessageKey, useI18n } from "@/i18n";
import { useScanChecks } from "./api";

export function TargetedNotCoveredCard({ scan }: { scan: Scan }) {
  const { t, locale } = useI18n();
  const q = useScanChecks(scan.id, true);
  if (q.isPending) return <Skeleton className="h-40 rounded-xl" aria-hidden="true" />;
  if (q.isError)
    return (
      <Card>
        <ErrorState
          title={t("targeted.checks.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      </Card>
    );
  const data = q.data;
  const gaps = data.packs.flatMap((p) =>
    p.checks.filter((c) => c.state === "not_run").map((c) => ({ pack: p.id, check: c })),
  );
  return (
    <Card data-testid="targeted-not-covered">
      <CardHeader>
        <div>
          <CardTitle>{t("targeted.ns.title")}</CardTitle>
          <CardDescription>{t("targeted.ns.text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 pb-4">
        <div>
          <h3 className="text-[0.8125rem] font-semibold">{t("targeted.ns.checks_title")}</h3>
          {gaps.length > 0 ? (
            <ul className="mt-1 divide-y divide-border">
              {gaps.map(({ pack, check }) => (
                <li key={check.id} className="flex items-start gap-2.5 py-2.5 text-[0.8125rem]">
                  <PauseCircleIcon
                    className="mt-0.5 size-4 shrink-0 text-state-warn"
                    aria-hidden="true"
                  />
                  <span className="min-w-0">
                    <span className="font-medium">{check.title[locale]}</span>
                    <span className="text-muted-foreground">
                      {" "}
                      · <span className="font-mono text-xs break-all">{pack}</span>
                    </span>
                    {check.reason ? (
                      <span className="block text-muted-foreground">
                        {t(`targeted.reason.${check.reason}` as MessageKey)}
                      </span>
                    ) : null}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-1 text-[0.8125rem] text-muted-foreground">
              {t("targeted.ns.checks_none")}
            </p>
          )}
        </div>
        <div>
          <h3 className="text-[0.8125rem] font-semibold">{t("targeted.preview.not_covered")}</h3>
          {data.not_covered.length > 0 ? (
            <p className="mt-1.5 flex flex-wrap gap-1.5">
              {data.not_covered.map((x) => (
                <Badge key={x.id}>{x.name}</Badge>
              ))}
            </p>
          ) : (
            <p className="mt-1 text-[0.8125rem] text-muted-foreground">
              {t("targeted.ns.tech_none")}
            </p>
          )}
        </div>
        <p className="text-[0.8125rem] text-muted-foreground">{t("targeted.ns.rest")}</p>
      </CardContent>
    </Card>
  );
}
