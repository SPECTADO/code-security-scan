// Building blocks of the findings screens: severity, outcome, level and state badges, the effective
// severity with its protected reduction or override, and a code excerpt with line numbers.

import {
  CheckCircle2Icon,
  CircleDashedIcon,
  CircleDotIcon,
  FlaskConicalIcon,
  GitCommitHorizontalIcon,
  HelpCircleIcon,
  PencilLineIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
} from "lucide-react";
import type { FindingOutcome, FindingState, Severity, VerificationLevel } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { severityBg } from "@/components/viz/SeverityBar";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { languageOf, type TokenKind, tokenLines } from "./highlight";
import type { SeverityView } from "./logic";

/** Severity as a coloured square plus the label: never colour alone. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const { t } = useI18n();
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border border-border bg-card px-2 py-0.5 text-xs leading-4 font-medium whitespace-nowrap",
        className,
      )}
    >
      <span
        className={cn("size-2 shrink-0 rounded-[3px]", severityBg[severity])}
        aria-hidden="true"
      />
      {t(`project.severity.${severity}` as MessageKey)}
    </span>
  );
}

/**
 * Effective severity with what changed it: a protected finding shows the lowered value and the
 * original one ("was High") and an overridden one an "Override" badge with the computed value
 * (ADR 0038 D11, § 12.3). `compact` is the one-line form of the list.
 */
export function SeverityCell({ view, compact = false }: { view: SeverityView; compact?: boolean }) {
  const { t } = useI18n();
  return (
    <span
      className={cn("inline-flex flex-wrap items-center gap-x-2 gap-y-1", compact && "gap-y-0.5")}
    >
      <SeverityBadge severity={view.severity} />
      {view.source === "tool" ? (
        <span
          className="inline-flex items-center gap-1 text-xs text-muted-foreground italic"
          title={t("findings.sev.tool_estimate_hint")}
        >
          ({t("findings.sev.tool_estimate")})
        </span>
      ) : null}
      {view.reason === "protected" && view.original ? (
        <span className="text-xs text-muted-foreground">
          {t("findings.sev.was", {
            severity: t(`project.severity.${view.original}` as MessageKey),
          })}
        </span>
      ) : null}
      {view.reason === "override" ? (
        <Badge tone="accent">
          <PencilLineIcon aria-hidden="true" />
          {t("findings.sev.override")}
          {view.original
            ? ` · ${t("findings.sev.was", { severity: t(`project.severity.${view.original}` as MessageKey) })}`
            : ""}
        </Badge>
      ) : null}
    </span>
  );
}

/**
 * `counted` only matters for an unverified finding: a leaked secret or vulnerable dependency
 * counts among the regular findings and says so ("not verified by a model"); the others are the
 * plain "unverified" ones kept out of the main counts (ADR 0043).
 */
export function OutcomeBadge({
  outcome,
  counted = false,
}: {
  outcome: FindingOutcome;
  counted?: boolean;
}) {
  const { t } = useI18n();
  if (outcome === "unverified") {
    return (
      <Badge
        tone={counted ? "warn" : "outline"}
        title={t(counted ? "findings.not_model_verified_hint" : "findings.tab.unverified_hint")}
      >
        <CircleDashedIcon aria-hidden="true" />
        {t(counted ? "findings.not_model_verified" : "findings.outcome.unverified")}
      </Badge>
    );
  }
  if (outcome === "protected") {
    return (
      <Badge tone="info">
        <ShieldCheckIcon aria-hidden="true" />
        {t("findings.outcome.protected")}
      </Badge>
    );
  }
  if (outcome === "needs_review") {
    return (
      <Badge tone="warn">
        <HelpCircleIcon aria-hidden="true" />
        {t("findings.outcome.needs_review")}
      </Badge>
    );
  }
  return (
    <Badge tone="error">
      <CircleDotIcon aria-hidden="true" />
      {t("findings.outcome.exploitable")}
    </Badge>
  );
}

export function LevelBadge({ level }: { level: VerificationLevel }) {
  const { t } = useI18n();
  return (
    <Badge
      tone={level === "isolated_test" || level === "live" ? "ok" : "outline"}
      title={t(`findings.level_hint.${level}` as MessageKey)}
    >
      {level === "isolated_test" ? <FlaskConicalIcon aria-hidden="true" /> : null}
      {t(`findings.level.${level}` as MessageKey)}
    </Badge>
  );
}

const STATE_TONE: Record<FindingState, "neutral" | "info" | "ok" | "outline" | "warn"> = {
  new: "info",
  confirmed: "warn",
  fixed: "ok",
  false_positive: "neutral",
  accepted_risk: "outline",
};

export function StateBadge({ state }: { state: FindingState }) {
  const { t } = useI18n();
  return (
    <Badge tone={STATE_TONE[state]}>
      {state === "fixed" ? <CheckCircle2Icon aria-hidden="true" /> : null}
      {t(`findings.state.${state}` as MessageKey)}
    </Badge>
  );
}

export function RegressionBadge() {
  const { t } = useI18n();
  return (
    <Badge tone="warn">
      <RotateCcwIcon aria-hidden="true" />
      {t("findings.regression")}
    </Badge>
  );
}

// --- code excerpt ---------------------------------------------------------------------------------

const TOKEN_CLASS: Record<TokenKind, string> = {
  plain: "",
  comment: "text-muted-foreground italic",
  string: "text-state-ok",
  number: "text-state-warn",
  keyword: "text-link font-medium",
};

/**
 * Plain-text code excerpt with line numbers, syntax colours and an optional marked line.
 * The text is rendered as React text nodes only; repository content is data, never markup.
 */
export function CodeBlock({
  code,
  startLine,
  filePath,
  markLine,
  commit,
  label,
}: {
  code: string;
  startLine: number | null;
  filePath: string | null;
  markLine?: number | null;
  commit?: string | null;
  label: string;
}) {
  const { t } = useI18n();
  const lines = tokenLines(code.replace(/\n$/, ""), languageOf(filePath));
  const first = startLine ?? 1;
  const width = String(first + lines.length).length;
  return (
    <figure className="min-w-0 overflow-hidden rounded-lg border border-border bg-muted/40">
      <figcaption className="flex flex-wrap items-center gap-x-3 gap-y-0.5 border-b border-border px-3 py-1.5 text-xs text-muted-foreground">
        <span className="min-w-0 truncate font-mono">{label}</span>
        {commit ? (
          <span className="inline-flex items-center gap-1 font-mono">
            <GitCommitHorizontalIcon className="size-3" aria-hidden="true" />
            <span className="sr-only">{t("findings.code.commit")}</span>
            {commit.slice(0, 7)}
          </span>
        ) : null}
      </figcaption>
      <pre
        className="overflow-x-auto py-2 font-mono text-[0.8125rem] leading-5"
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable code region must be keyboard reachable
        tabIndex={0} // NOSONAR S6845: reviewed false positive, a scrollable region must be keyboard reachable (WCAG 2.1.1)
      >
        <code>
          {lines.map((tokens, i) => {
            const n = first + i;
            const marked = markLine === n;
            return (
              <span
                // biome-ignore lint/suspicious/noArrayIndexKey: the line position is its identity
                key={i}
                className={cn("flex", marked && "bg-state-warn/12")}
              >
                <span
                  aria-hidden="true"
                  className="sticky left-0 shrink-0 bg-inherit px-3 text-right text-subtle-foreground select-none"
                  style={{ minWidth: `${width + 2}ch` }}
                >
                  {n}
                </span>
                <span className="pr-3 whitespace-pre">
                  {tokens.length === 0
                    ? "\u00a0"
                    : tokens.map((tok, j) => (
                        // biome-ignore lint/suspicious/noArrayIndexKey: tokens are positional
                        <span key={j} className={TOKEN_CLASS[tok.kind]}>
                          {tok.text}
                        </span>
                      ))}
                </span>
                {marked ? <span className="sr-only">{t("findings.code.marked")}</span> : null}
              </span>
            );
          })}
        </code>
      </pre>
    </figure>
  );
}

/** A small "label: value" pair on one line (list rows, headers). */
export function Meta({ children }: { children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">{children}</span>
  );
}
