// Project › Finding detail (docs/design/stage2.md § 22): header with severity (protected reduction
// and override shown plainly), outcome, level, state; description, exploit path with code
// excerpts, facts with reasons, CVSS, protecting controls, isolated test, history, comments, and
// the actions each role may take. The API checks every action; the UI only hides what a role
// cannot do.

import {
  ArrowLeftIcon,
  CheckIcon,
  ChevronDownIcon,
  MessageSquarePlusIcon,
  SearchXIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link, useParams } from "react-router";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Finding, FindingFacts, FindingTestRun, Project, SeverityOverride } from "@/api/types";
import { useMe } from "@/app/session";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError } from "@/features/auth/shared";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import {
  AssignSelect,
  ChangeRequestDialog,
  DecideSeverityDialog,
  ProposeSeverityDialog,
  ResolveReviewDialog,
  ReverifyDialog,
  StateDialog,
  type StateMode,
} from "./dialogs";
import { useRefreshFindings } from "./hooks";
import { actionsFor, eventDetail, evidenceForStep, protectedSeverity, severityView } from "./logic";
import {
  CodeBlock,
  LevelBadge,
  OutcomeBadge,
  RegressionBadge,
  SeverityCell,
  StateBadge,
} from "./parts";

type Dialog =
  | { kind: "state"; mode: StateMode }
  | { kind: "review"; action: "confirm" | "false_positive" }
  | { kind: "reverify" }
  | { kind: "propose" }
  | { kind: "decide" }
  | { kind: "change_request" };

function lineRange(start: number | null, end: number | null): string {
  if (start === null) return "";
  return end !== null && end !== start ? `:${start}-${end}` : `:${start}`;
}

// --- header and actions -----------------------------------------------------------------------

function Header({
  project,
  finding,
  members,
  onOpen,
}: {
  project: Project;
  finding: Finding;
  members: ReturnType<typeof useRpc<"projects.members.list">>;
  onOpen: (d: Dialog) => void;
}) {
  const { t } = useI18n();
  const a = actionsFor(finding, project.my_access);
  const view = severityView({
    severity: finding.severity,
    computed_severity: finding.computed_severity,
    outcome: finding.outcome,
    override_active: finding.active_override !== null,
    severity_source: finding.severity_source,
  });
  const primary =
    a.confirm || a.reopen || a.resolveReview ? (
      <>
        {a.confirm ? (
          <Button onClick={() => onOpen({ kind: "state", mode: "confirmed" })}>
            <CheckIcon /> {t("findings.act.confirm")}
          </Button>
        ) : null}
        {a.reopen ? (
          <Button onClick={() => onOpen({ kind: "state", mode: "reopen" })}>
            {t("findings.act.reopen")}
          </Button>
        ) : null}
      </>
    ) : null;
  const hasMore =
    a.falsePositive || a.acceptRisk || a.reverify || a.proposeSeverity || a.changeRequest;
  return (
    <Card>
      <CardContent className="flex flex-col gap-4 pt-4 sm:pt-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0">
            <h2 className="flex min-w-0 flex-wrap items-baseline gap-x-2.5 text-xl leading-7 font-semibold tracking-tight break-words">
              <span className="font-mono text-base font-medium text-muted-foreground">
                #{finding.number}
              </span>
              <span className="min-w-0">{finding.title}</span>
            </h2>
            <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem] text-muted-foreground">
              <span className="font-mono break-all">
                {finding.submodule_path ? `${finding.submodule_path}/` : ""}
                {finding.file_path}
                {lineRange(finding.start_line, finding.end_line)}
              </span>
              {finding.symbol ? <span className="font-mono">{finding.symbol}</span> : null}
              <span>
                {t(`findings.class.${finding.agent_class}` as MessageKey)} · {finding.cwe}
              </span>
            </p>
            {finding.submodule_path ? (
              <p className="mt-1.5">
                <Badge tone="outline">
                  {t("findings.from_submodule", { path: finding.submodule_path })}
                </Badge>
              </p>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2 sm:justify-end">
            {primary}
            {hasMore ? (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="secondary">
                    {t("findings.act.more")} <ChevronDownIcon />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-64">
                  {a.falsePositive ? (
                    <DropdownMenuItem
                      onSelect={() => onOpen({ kind: "state", mode: "false_positive" })}
                    >
                      {t("findings.act.false_positive")}
                    </DropdownMenuItem>
                  ) : null}
                  {a.acceptRisk ? (
                    <DropdownMenuItem
                      onSelect={() => onOpen({ kind: "state", mode: "accepted_risk" })}
                    >
                      {t("findings.act.accept_risk")}
                    </DropdownMenuItem>
                  ) : null}
                  {a.reverify ? (
                    <DropdownMenuItem onSelect={() => onOpen({ kind: "reverify" })}>
                      {t("findings.act.reverify")}
                    </DropdownMenuItem>
                  ) : null}
                  <DropdownMenuSeparator />
                  {a.proposeSeverity ? (
                    <DropdownMenuItem onSelect={() => onOpen({ kind: "propose" })}>
                      {t("findings.act.propose_severity")}
                    </DropdownMenuItem>
                  ) : null}
                  {a.changeRequest ? (
                    <DropdownMenuItem onSelect={() => onOpen({ kind: "change_request" })}>
                      {t("findings.act.change_request")}
                    </DropdownMenuItem>
                  ) : null}
                </DropdownMenuContent>
              </DropdownMenu>
            ) : null}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SeverityCell view={view} />
          <OutcomeBadge outcome={finding.outcome} counted={finding.counted} />
          <LevelBadge level={finding.level} />
          <StateBadge state={finding.state} />
          {finding.is_regression ? <RegressionBadge /> : null}
          {finding.changed_since_decision ? (
            <Badge tone="info">{t("findings.changed_since_decision")}</Badge>
          ) : null}
          {finding.threat_model_unapproved ? (
            <Badge tone="warn">{t("scans.threat_model_draft")}</Badge>
          ) : null}
        </div>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 border-t border-border pt-4 text-sm sm:grid-cols-3">
          <div>
            <dt className="mb-1 text-xs text-muted-foreground">{t("findings.assignee")}</dt>
            <dd>
              {a.assign ? (
                <div className="max-w-xs">
                  <AssignSelect finding={finding} members={members.data ?? []} id="fd-assignee" />
                </div>
              ) : (
                (finding.assignee?.display_name ?? (
                  <span className="text-muted-foreground">{t("findings.unassigned")}</span>
                ))
              )}
            </dd>
          </div>
          <div>
            <dt className="mb-1 text-xs text-muted-foreground">{t("findings.first_seen")}</dt>
            <dd>
              <Link
                to={`/projects/${project.id}/scans/${finding.first_seen_scan_id}`}
                className="text-link hover:underline"
              >
                {t("findings.open_scan")}
              </Link>
            </dd>
          </div>
          <div>
            <dt className="mb-1 text-xs text-muted-foreground">{t("findings.last_seen")}</dt>
            <dd>
              <Link
                to={`/projects/${project.id}/scans/${finding.last_seen_scan_id}`}
                className="text-link hover:underline"
              >
                {t("findings.open_scan")}
              </Link>
            </dd>
          </div>
        </dl>
      </CardContent>
    </Card>
  );
}

// --- banners ----------------------------------------------------------------------------------

/** An unverified finding: not examined by a model, with the tool's severity estimate (ADR 0043). */
function UnverifiedBanner({ finding }: { finding: Finding }) {
  const { t, formatNumber } = useI18n();
  const est = finding.severity_estimate;
  return (
    <Alert tone="warn">
      <p className="font-medium text-foreground">{t("findings.unverified.title")}</p>
      <p className="mt-0.5">{t("findings.unverified.text")}</p>
      <p className="mt-1 text-muted-foreground">
        {t(finding.counted ? "findings.unverified.counted" : "findings.unverified.uncounted")}
      </p>
      {est ? (
        <p className="mt-2.5 text-xs font-medium text-foreground">
          {t("findings.unverified.estimate_title")}
        </p>
      ) : null}
      {est ? (
        <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[0.8125rem]">
          <dt className="text-muted-foreground">{t("findings.unverified.estimate_tool")}</dt>
          <dd>{t(`scans.tool.${est.tool}` as MessageKey)}</dd>
          <dt className="text-muted-foreground">{t("findings.unverified.estimate_rule")}</dt>
          <dd className="min-w-0 font-mono text-xs break-all">{est.rule_id}</dd>
          {est.label ? (
            <>
              <dt className="text-muted-foreground">{t("findings.unverified.estimate_label")}</dt>
              <dd>{est.label}</dd>
            </>
          ) : null}
          {est.cvss_score !== null ? (
            <>
              <dt className="text-muted-foreground">{t("findings.unverified.estimate_cvss")}</dt>
              <dd className="tabular-nums">{formatNumber(est.cvss_score)}</dd>
            </>
          ) : null}
        </dl>
      ) : null}
      <p className="mt-2 text-muted-foreground">{t("findings.unverified.no_severity_proposal")}</p>
    </Alert>
  );
}

function StatusBanners({
  project,
  finding,
  onOpen,
}: {
  project: Project;
  finding: Finding;
  onOpen: (d: Dialog) => void;
}) {
  const { t, formatDate, formatDateTime } = useI18n();
  const me = useMe();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const a = actionsFor(finding, project.my_access);
  const withdraw = useRpcMutation("findings.severity.withdraw", {
    onSuccess: () => {
      refresh();
      toast(t("findings.sev.withdrawn"));
    },
    onError: () => toast(t("findings.sev.withdraw_failed"), "error"),
  });
  const pending = finding.pending_override;
  const active = finding.active_override;
  return (
    <div className="flex flex-col gap-3">
      {finding.outcome === "needs_review" && finding.state !== "fixed" ? (
        <Alert tone="warn">
          <p className="font-medium text-foreground">{t("findings.review.title")}</p>
          <p className="mt-0.5">
            {finding.needs_review_reason
              ? t(`findings.review_reason.${finding.needs_review_reason}` as MessageKey)
              : t("findings.review.unknown")}
          </p>
          {finding.needs_review_note ? (
            <p className="mt-1 break-words whitespace-pre-wrap text-muted-foreground">
              {finding.needs_review_note}
            </p>
          ) : null}
          {a.resolveReview ? (
            <div className="mt-3 flex flex-wrap gap-2">
              <Button size="sm" onClick={() => onOpen({ kind: "review", action: "confirm" })}>
                {t("findings.review.confirm")}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => onOpen({ kind: "review", action: "false_positive" })}
              >
                {t("findings.review.false_positive")}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => onOpen({ kind: "reverify" })}>
                {t("findings.review.reverify")}
              </Button>
            </div>
          ) : null}
        </Alert>
      ) : null}
      {finding.outcome === "unverified" && finding.state !== "fixed" ? (
        <UnverifiedBanner finding={finding} />
      ) : null}
      {finding.outcome === "protected" ? (
        <Alert tone="info">
          <p className="font-medium text-foreground">{t("findings.protected.title")}</p>
          <p className="mt-0.5">
            {t("findings.protected.text", {
              from: t(`project.severity.${finding.computed_severity}` as MessageKey),
              to: t(
                `project.severity.${protectedSeverity(finding.computed_severity)}` as MessageKey,
              ),
            })}
          </p>
          <p className="mt-1 text-muted-foreground">{t("findings.protected.excluded")}</p>
        </Alert>
      ) : null}
      {finding.state === "false_positive" && finding.state_changed_by === null ? (
        <Alert tone="info">
          <p className="font-medium text-foreground">{t("findings.closed.dismissed")}</p>
          <p className="mt-0.5">{t("findings.closed.dismissed_text")}</p>
          {finding.false_positive_reason ? (
            <p className="mt-1 break-words whitespace-pre-wrap">{finding.false_positive_reason}</p>
          ) : null}
        </Alert>
      ) : finding.state === "false_positive" && finding.false_positive_reason ? (
        <Alert tone="info">
          <p className="font-medium text-foreground">{t("findings.closed.false_positive")}</p>
          <p className="mt-0.5 break-words whitespace-pre-wrap">{finding.false_positive_reason}</p>
        </Alert>
      ) : null}
      {finding.state === "accepted_risk" ? (
        <Alert tone="info">
          <p className="font-medium text-foreground">{t("findings.closed.accepted_risk")}</p>
          {finding.accepted_risk_reason ? (
            <p className="mt-0.5 break-words whitespace-pre-wrap">{finding.accepted_risk_reason}</p>
          ) : null}
          {finding.review_date ? (
            <p className="mt-1 text-muted-foreground">
              {t("findings.closed.review_date", {
                date: formatDate(`${finding.review_date}T00:00:00`),
              })}
            </p>
          ) : null}
        </Alert>
      ) : null}
      {active ? (
        <Alert tone="info">
          <p className="font-medium text-foreground">
            {t("findings.sev.active_title", {
              severity: t(`project.severity.${active.proposed_severity}` as MessageKey),
            })}
          </p>
          <p className="mt-0.5">
            {t("findings.sev.active_text", {
              original: t(`project.severity.${finding.computed_severity}` as MessageKey),
            })}
          </p>
          <OverrideMeta o={active} />
        </Alert>
      ) : null}
      {pending ? (
        <Alert tone="warn">
          <p className="font-medium text-foreground">
            {t("findings.sev.pending_title", {
              severity: t(`project.severity.${pending.proposed_severity}` as MessageKey),
            })}
          </p>
          <p className="mt-0.5 text-muted-foreground">
            {pending.requested_by?.display_name ?? t("common.none")} ·{" "}
            {formatDateTime(pending.created_at)}
          </p>
          <p className="mt-1 break-words whitespace-pre-wrap">{pending.reason}</p>
          <div className="mt-3 flex flex-wrap gap-2">
            {a.decideSeverity ? (
              <Button size="sm" onClick={() => onOpen({ kind: "decide" })}>
                {t("findings.sev.decide")}
              </Button>
            ) : null}
            {pending.requested_by?.id === me.user.id && project.my_access !== "reader" ? (
              <Button
                size="sm"
                variant="secondary"
                disabled={withdraw.isPending}
                onClick={() => withdraw.mutate({ id: pending.id })}
              >
                {withdraw.isPending ? <Spinner /> : null} {t("findings.sev.withdraw")}
              </Button>
            ) : null}
          </div>
        </Alert>
      ) : null}
    </div>
  );
}

function OverrideMeta({ o }: { o: SeverityOverride }) {
  const { t, formatDateTime } = useI18n();
  return (
    <>
      <p className="mt-1 break-words whitespace-pre-wrap text-muted-foreground">{o.reason}</p>
      <p className="mt-1 text-xs text-muted-foreground">
        {t("findings.sev.decided_by", {
          name: o.decided_by?.display_name ?? t("common.none"),
          date: o.decided_at ? formatDateTime(o.decided_at) : "",
        })}
        {o.decision_note ? ` · ${o.decision_note}` : ""}
      </p>
    </>
  );
}

// --- text sections ----------------------------------------------------------------------------

function TextSection({
  title,
  text,
  lang,
}: {
  title: string;
  text: string | null;
  lang: string | null;
}) {
  const { t } = useI18n();
  if (!text) return null;
  return (
    <section>
      <h3 className="mb-1.5 text-[0.8125rem] font-semibold text-foreground">{title}</h3>
      {/* Model output in the project's output language: plain text, never markup. */}
      <p lang={lang ?? undefined} className="text-sm leading-6 break-words whitespace-pre-wrap">
        {text}
      </p>
      <span className="sr-only">{t("findings.model_output")}</span>
    </section>
  );
}

function DescriptionCard({ finding }: { finding: Finding }) {
  const { t } = useI18n();
  if (!finding.description && !finding.impact && !finding.fix_proposal) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("findings.sec.description")}</CardTitle>
        {finding.report_language ? <Badge tone="outline">{finding.report_language}</Badge> : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <TextSection
          title={t("findings.sec.what")}
          text={finding.description}
          lang={finding.report_language}
        />
        <TextSection
          title={t("findings.sec.impact")}
          text={finding.impact}
          lang={finding.report_language}
        />
        <TextSection
          title={t("findings.sec.fix")}
          text={finding.fix_proposal}
          lang={finding.report_language}
        />
      </CardContent>
    </Card>
  );
}

// --- exploit path -----------------------------------------------------------------------------

function ExploitPathCard({ finding }: { finding: Finding }) {
  const { t } = useI18n();
  const path = finding.exploit_path;
  if (!path && finding.evidence.length === 0) return null;
  const used = new Set<string>();
  const steps = path
    ? [
        ...path.steps.map((s, i) => ({ key: `s${i}`, kind: "step" as const, step: s })),
        ...(path.sink ? [{ key: "sink", kind: "sink" as const, step: path.sink }] : []),
      ]
    : [];
  const rendered = steps.map((s) => {
    const ev = evidenceForStep(s.step, finding.evidence);
    if (ev) used.add(ev.id);
    return { ...s, ev };
  });
  const rest = finding.evidence.filter((e) => !used.has(e.id) && e.excerpt);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("findings.sec.path")}</CardTitle>
          <CardDescription>{t("findings.sec.path_hint")}</CardDescription>
        </div>
        {path ? (
          <Badge tone="outline">
            {t(`findings.control_attacker.${path.attacker_control}` as MessageKey)}
          </Badge>
        ) : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {path?.entry_point ? (
          <p className="text-sm">
            <span className="text-muted-foreground">{t("findings.path.entry")}: </span>
            <span className="font-mono text-[0.8125rem] break-all">{path.entry_point}</span>
          </p>
        ) : null}
        {rendered.length > 0 ? (
          <ol className="flex flex-col gap-4">
            {rendered.map((s, i) => (
              <li key={s.key} className="flex gap-3">
                <span
                  aria-hidden="true"
                  className="flex size-6 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold text-muted-foreground"
                >
                  {i + 1}
                </span>
                <div className="flex min-w-0 flex-1 flex-col gap-2">
                  <p className="text-sm">
                    {s.kind === "sink" ? (
                      <Badge tone="error" className="mr-2">
                        {t("findings.path.sink")}
                      </Badge>
                    ) : null}
                    <span className="break-words">{s.step.note}</span>
                  </p>
                  <p className="font-mono text-xs break-all text-muted-foreground">
                    {s.step.file}
                    {s.step.line !== null ? `:${s.step.line}` : ""}
                  </p>
                  {s.ev ? (
                    <CodeBlock
                      code={s.ev.excerpt}
                      startLine={s.ev.start_line}
                      filePath={s.ev.file_path}
                      markLine={s.step.line}
                      commit={s.ev.commit_sha}
                      label={`${s.ev.file_path ?? ""}${lineRange(s.ev.start_line, s.ev.end_line)}`}
                    />
                  ) : null}
                </div>
              </li>
            ))}
          </ol>
        ) : null}
        {path?.path_broken_at ? (
          <Alert tone="info">
            <p className="font-medium text-foreground">{t("findings.path.broken")}</p>
            <p className="mt-0.5 font-mono text-xs break-all">
              {path.path_broken_at.file}
              {path.path_broken_at.line !== null ? `:${path.path_broken_at.line}` : ""}
            </p>
            <p className="mt-0.5 break-words">{path.path_broken_at.why}</p>
          </Alert>
        ) : null}
        {rest.length > 0 ? (
          <div className="flex flex-col gap-3">
            <h4 className="text-[0.8125rem] font-semibold">{t("findings.path.more_evidence")}</h4>
            {rest.map((e) => (
              <div key={e.id} className="flex flex-col gap-1.5">
                <p className="text-xs text-muted-foreground">
                  {t(`findings.evidence.${e.role}` as MessageKey)}
                  {e.note ? ` · ${e.note}` : ""}
                </p>
                <CodeBlock
                  code={e.excerpt}
                  startLine={e.start_line}
                  filePath={e.file_path}
                  commit={e.commit_sha}
                  label={`${e.file_path ?? ""}${lineRange(e.start_line, e.end_line)}`}
                />
              </div>
            ))}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

// --- facts, cvss, controls ----------------------------------------------------------------------

const FACT_ROWS: { key: keyof FindingFacts; label: MessageKey }[] = [
  { key: "reachability", label: "findings.fact.reachability" },
  { key: "attack_complexity", label: "findings.fact.attack_complexity" },
  { key: "attack_requirements", label: "findings.fact.attack_requirements" },
  { key: "privileges_required", label: "findings.fact.privileges_required" },
  { key: "user_interaction", label: "findings.fact.user_interaction" },
  { key: "confidentiality", label: "findings.fact.confidentiality" },
  { key: "integrity", label: "findings.fact.integrity" },
  { key: "availability", label: "findings.fact.availability" },
  { key: "subsequent_confidentiality", label: "findings.fact.subsequent_confidentiality" },
  { key: "subsequent_integrity", label: "findings.fact.subsequent_integrity" },
  { key: "subsequent_availability", label: "findings.fact.subsequent_availability" },
  { key: "sensitive_data", label: "findings.fact.sensitive_data" },
];

function FactsCard({ finding }: { finding: Finding }) {
  const { t, formatNumber } = useI18n();
  if (!finding.facts) return null;
  const facts = finding.facts;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("findings.sec.facts")}</CardTitle>
          <CardDescription>
            {t("findings.sec.facts_hint", { version: finding.severity_rule_version })}
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <dl className="divide-y divide-border">
          {FACT_ROWS.map((r) => {
            const fact = facts[r.key];
            return (
              <div key={r.key} className="flex flex-col gap-0.5 py-2.5">
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-[0.8125rem] text-muted-foreground">{t(r.label)}</dt>
                  <dd className="text-sm font-medium">
                    {t(`findings.fv.${fact.value}` as MessageKey)}
                  </dd>
                </div>
                <dd className="text-[0.8125rem] break-words text-muted-foreground">
                  {fact.reason}
                </dd>
              </div>
            );
          })}
        </dl>
        {finding.cvss_vector ? (
          <div className="rounded-lg border border-border bg-muted/40 p-3">
            <p className="text-xs font-medium text-muted-foreground">{t("findings.cvss.title")}</p>
            <p className="mt-1 flex flex-wrap items-baseline gap-x-3 gap-y-1">
              {finding.cvss_score !== null ? (
                <span className="text-lg font-semibold tabular-nums">
                  {formatNumber(finding.cvss_score)}
                </span>
              ) : null}
              <code className="font-mono text-xs break-all">{finding.cvss_vector}</code>
            </p>
            <p className="mt-1 text-xs text-muted-foreground">{t("findings.cvss.note")}</p>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

function ControlsCard({ finding }: { finding: Finding }) {
  const { t } = useI18n();
  if (finding.controls.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("findings.sec.controls")}</CardTitle>
          <CardDescription>{t("findings.sec.controls_hint")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-3">
          {finding.controls.map((c) => (
            <li key={c.id} className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheckIcon className="size-4 text-state-info" aria-hidden="true" />
                <Badge tone="outline">{t(`findings.control.${c.kind}` as MessageKey)}</Badge>
                <Badge tone={c.status === "present" ? "ok" : "error"}>
                  {t(`findings.control_status.${c.status}` as MessageKey)}
                </Badge>
              </div>
              <p className="text-sm break-words">{c.description}</p>
              {c.file_path ? (
                <p className="font-mono text-xs break-all text-muted-foreground">
                  {c.file_path}
                  {c.symbol ? ` · ${c.symbol}` : ""}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

// --- isolated test ----------------------------------------------------------------------------

function RunRow({ run }: { run: FindingTestRun }) {
  const { t, formatDateTime } = useI18n();
  return (
    <li className="flex flex-col gap-1 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge
          tone={
            run.result === "demonstrated"
              ? "ok"
              : run.result === "not_demonstrated"
                ? "neutral"
                : "warn"
          }
        >
          {t(`findings.test.result.${run.result}` as MessageKey)}
        </Badge>
        <span className="text-xs text-muted-foreground">
          {t(`findings.test.purpose.${run.purpose}` as MessageKey)}
        </span>
        <time className="ml-auto text-xs text-muted-foreground" dateTime={run.created_at}>
          {formatDateTime(run.created_at)}
        </time>
      </div>
      {run.output_tail ? (
        <pre className="max-h-40 overflow-auto rounded-md bg-muted/60 p-2 font-mono text-xs leading-5 whitespace-pre-wrap break-all">
          {run.output_tail}
        </pre>
      ) : null}
    </li>
  );
}

function TestCard({ finding }: { finding: Finding }) {
  const { t } = useI18n();
  const q = useRpc("findings.test.get", { id: finding.id }, { enabled: finding.test !== null });
  if (!finding.test) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t("findings.sec.test")}</CardTitle>
          <CardDescription>{t("findings.sec.test_hint")}</CardDescription>
        </div>
        <Badge tone="outline">
          {t(`findings.test.framework.${finding.test.framework}` as MessageKey)}
        </Badge>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {q.isPending ? (
          <Skeleton className="h-24" />
        ) : q.isError ? (
          <ErrorState
            title={t("findings.load_error")}
            error={q.error}
            onRetry={() => void q.refetch()}
          />
        ) : (
          <>
            {q.data.test ? (
              <CodeBlock
                code={q.data.test.code}
                startLine={1}
                filePath={q.data.test.file_path}
                label={q.data.test.file_path}
              />
            ) : null}
            {q.data.runs.length > 0 ? (
              <ul className="divide-y divide-border">
                {q.data.runs.map((r) => (
                  <RunRow key={r.id} run={r} />
                ))}
              </ul>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}

// --- history and comments ------------------------------------------------------------------------

function HistoryCard({ finding }: { finding: Finding }) {
  const { t, formatDateTime } = useI18n();
  const [limit, setLimit] = useState(20);
  const q = useRpc("findings.history", { id: finding.id, limit }, { placeholderData: (p) => p });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("findings.sec.history")}</CardTitle>
      </CardHeader>
      <CardContent>
        {q.isPending ? (
          <Skeleton className="h-20" />
        ) : q.isError ? (
          <ErrorState
            title={t("findings.load_error")}
            error={q.error}
            onRetry={() => void q.refetch()}
          />
        ) : (
          <>
            <ol className="relative flex flex-col gap-4 border-l border-border pl-5">
              {q.data.items.map((e) => {
                const detail = eventDetail(e);
                return (
                  <li key={e.id} className="relative">
                    <span
                      aria-hidden="true"
                      className="absolute top-1.5 -left-[1.5rem] size-2 rounded-full bg-border-strong ring-4 ring-card"
                    />
                    <p className="text-sm font-medium">
                      {t(`findings.event.${e.kind}` as MessageKey)}
                    </p>
                    {detail ? (
                      <p className="text-[0.8125rem] break-words whitespace-pre-wrap text-muted-foreground">
                        {detail}
                      </p>
                    ) : null}
                    <p className="text-xs text-subtle-foreground">
                      {e.actor_kind === "system"
                        ? t("findings.event.system")
                        : (e.actor?.display_name ?? t("common.none"))}{" "}
                      · <time dateTime={e.occurred_at}>{formatDateTime(e.occurred_at)}</time>
                    </p>
                  </li>
                );
              })}
            </ol>
            {q.data.next_before_id !== null ? (
              <Button
                variant="secondary"
                size="sm"
                className="mt-4"
                onClick={() => setLimit((l) => l + 40)}
              >
                {t("findings.history_more")}
              </Button>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}

function CommentsCard({ project, finding }: { project: Project; finding: Finding }) {
  const { t, formatDateTime } = useI18n();
  const toast = useToast();
  const refresh = useRefreshFindings();
  const [body, setBody] = useState("");
  const q = useRpc("findings.comments.list", { id: finding.id });
  const create = useRpcMutation("findings.comments.create", {
    onSuccess: () => {
      setBody("");
      refresh();
      toast(t("findings.comment_added"));
    },
  });
  const canComment = actionsFor(finding, project.my_access).comment;
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (body.trim()) create.mutate({ id: finding.id, body: body.trim() });
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("findings.sec.comments")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {q.isPending ? (
          <Skeleton className="h-16" />
        ) : q.isError ? (
          <ErrorState
            title={t("findings.load_error")}
            error={q.error}
            onRetry={() => void q.refetch()}
          />
        ) : q.data.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("findings.comments_empty")}</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {q.data.map((c) => (
              <li key={c.id} className="rounded-lg border border-border bg-muted/30 px-3 py-2.5">
                <p className="text-xs text-muted-foreground">
                  <span className="font-medium text-foreground">
                    {c.author?.display_name ?? t("common.none")}
                  </span>{" "}
                  · <time dateTime={c.created_at}>{formatDateTime(c.created_at)}</time>
                </p>
                <p className="mt-1 text-sm break-words whitespace-pre-wrap">{c.body}</p>
              </li>
            ))}
          </ul>
        )}
        {canComment ? (
          <form onSubmit={onSubmit} className="flex flex-col gap-3">
            <Field id="fc-body" label={t("findings.comment_label")}>
              <Textarea
                id="fc-body"
                name="comment"
                rows={3}
                maxLength={8000}
                required
                autoComplete="off"
                value={body}
                onChange={(e) => setBody(e.target.value)}
              />
            </Field>
            <FormError error={create.error} />
            <div>
              <Button type="submit" disabled={create.isPending || !body.trim()}>
                {create.isPending ? <Spinner /> : <MessageSquarePlusIcon />}{" "}
                {t("findings.comment_add")}
              </Button>
            </div>
          </form>
        ) : null}
      </CardContent>
    </Card>
  );
}

// --- page ---------------------------------------------------------------------------------------------

function DetailSkeleton() {
  return (
    <div aria-hidden="true" className="flex flex-col gap-4">
      <Skeleton className="h-40 rounded-xl" />
      <Skeleton className="h-56 rounded-xl" />
    </div>
  );
}

export function FindingDetail({ project }: { project: Project }) {
  const { t } = useI18n();
  const { number = "" } = useParams();
  const n = Number(number);
  const valid = Number.isInteger(n) && n > 0;
  const q = useRpc("findings.get", { project_id: project.id, number: n }, { enabled: valid });
  const members = useRpc("projects.members.list", { project_id: project.id });
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const back = (
    <Link
      to={`/projects/${project.id}/findings`}
      className="mb-4 inline-flex items-center gap-1.5 rounded text-[0.8125rem] font-medium text-muted-foreground hover:text-foreground"
    >
      <ArrowLeftIcon className="size-3.5" aria-hidden="true" /> {t("findings.back")}
    </Link>
  );
  if (!valid || (q.isError && isApiError(q.error) && q.error.code === "not_found")) {
    return (
      <>
        {back}
        <Card>
          <EmptyState
            icon={SearchXIcon}
            title={t("findings.not_found_title")}
            text={t("findings.not_found_text")}
          />
        </Card>
      </>
    );
  }
  if (q.isPending) {
    return (
      <>
        {back}
        <DetailSkeleton />
      </>
    );
  }
  if (q.isError) {
    return (
      <>
        {back}
        <Card>
          <ErrorState
            title={t("findings.load_error")}
            error={q.error}
            onRetry={() => void q.refetch()}
          />
        </Card>
      </>
    );
  }
  const f = q.data;
  const close = (o: boolean) => {
    if (!o) setDialog(null);
  };
  return (
    <>
      {back}
      <div className="flex flex-col gap-4">
        <Header project={project} finding={f} members={members} onOpen={setDialog} />
        <StatusBanners project={project} finding={f} onOpen={setDialog} />
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="flex min-w-0 flex-col gap-4 lg:col-span-2">
            <DescriptionCard finding={f} />
            <ExploitPathCard finding={f} />
            <TestCard finding={f} />
            <CommentsCard project={project} finding={f} />
          </div>
          <div className={cn("flex min-w-0 flex-col gap-4")}>
            <FactsCard finding={f} />
            <ControlsCard finding={f} />
            <HistoryCard finding={f} />
          </div>
        </div>
      </div>
      {dialog?.kind === "state" ? (
        <StateDialog ids={[f.id]} mode={dialog.mode} open onOpenChange={close} />
      ) : null}
      {dialog?.kind === "review" ? (
        <ResolveReviewDialog finding={f} action={dialog.action} open onOpenChange={close} />
      ) : null}
      {dialog?.kind === "reverify" ? (
        <ReverifyDialog project={project} finding={f} open onOpenChange={close} />
      ) : null}
      {dialog?.kind === "propose" ? (
        <ProposeSeverityDialog finding={f} open onOpenChange={close} />
      ) : null}
      {dialog?.kind === "decide" && f.pending_override ? (
        <DecideSeverityDialog request={f.pending_override} open onOpenChange={close} />
      ) : null}
      {dialog?.kind === "change_request" ? (
        <ChangeRequestDialog project={project} finding={f} open onOpenChange={close} />
      ) : null}
    </>
  );
}
