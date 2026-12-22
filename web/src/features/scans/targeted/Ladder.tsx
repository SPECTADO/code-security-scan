// Start dialog (docs/design/stage2.md section 36.4): the four scan types as a ladder from
// the cheapest to the most thorough, and under the ladder what the targeted scan would check.

import type {
  PackPreview,
  Project,
  RepoAccess,
  ScanKindAvailability,
  TargetedPreview,
} from "@/api/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { availabilityOf } from "../logic";
import { UnavailableReason } from "../UnavailableReason";
import { LADDER, type LadderKind, pluralText } from "./ladderLogic";

type ProjectRef = Pick<Project, "id"> & { repo_access?: RepoAccess | null };

/** Availability of the targeted step in the shape of the real entries, for the shared wording. */
function targetedAvailability(p: TargetedPreview): ScanKindAvailability {
  return {
    kind: "quick",
    available: p.available,
    reason: p.reason === "no_pack_applies" ? null : p.reason,
    group: p.group,
    retry_after_seconds: p.retry_after_seconds,
    used_today: 0,
    daily_cap: null,
    needs_model: true,
  };
}

function TargetedReason({ preview, project }: { preview: TargetedPreview; project: ProjectRef }) {
  const { t } = useI18n();
  if (preview.available) return null;
  if (preview.reason === "no_pack_applies") {
    // Nothing in the settings changes which packs apply, so there is no fix link here.
    const names = preview.not_covered.map((x) => x.name).join(", ");
    return (
      <span className="mt-1.5 block text-[0.8125rem] leading-5 text-state-warn">
        <span className="font-medium">{t("scans.kind.unavailable")}.</span>{" "}
        {t("targeted.unavail.no_pack_applies")}
        {names ? <> {t("targeted.unavail.detected", { names })}</> : null}
      </span>
    );
  }
  return <UnavailableReason availability={targetedAvailability(preview)} project={project} />;
}

/** Four bars: how deep the type looks. Decoration; the step is also written out for readers. */
function Depth({ step }: { step: number }) {
  const { t } = useI18n();
  return (
    <span
      role="img"
      aria-label={t("targeted.step", { n: step, total: LADDER.length })}
      className="flex items-end gap-0.5"
    >
      {LADDER.map((k, i) => (
        <span
          key={k}
          className={cn(
            "w-1.5 rounded-[2px]",
            i < step ? "bg-primary/70" : "bg-border-strong/40",
            ["h-1.5", "h-2.5", "h-3.5", "h-[1.125rem]"][i],
          )}
        />
      ))}
    </span>
  );
}

/** The ladder: radio choice of the four scan types, with the reason under an inactive one. */
export function ScanLadder({
  value,
  onChange,
  name,
  project,
  availability,
  preview,
}: {
  value: LadderKind;
  onChange: (k: LadderKind) => void;
  name: string;
  project: ProjectRef;
  availability: readonly ScanKindAvailability[] | undefined;
  preview: TargetedPreview;
}) {
  const { t } = useI18n();
  return (
    <fieldset className="flex min-w-0 flex-col gap-2" data-testid="scan-ladder">
      <legend className="mb-0.5 text-[0.8125rem] font-medium">{t("scans.kind.legend")}</legend>
      <p className="mb-1 text-xs text-muted-foreground">{t("targeted.ladder_hint")}</p>
      {LADDER.map((k, i) => {
        const a = k === "targeted" ? null : availabilityOf(availability, k);
        const inactive = k === "targeted" ? !preview.available : a !== null && !a.available;
        const needsModel = k === "targeted" ? true : a?.needs_model;
        return (
          <label
            key={k}
            className={cn(
              "flex items-start gap-2.5 rounded-lg border px-3 py-2.5 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-ring",
              inactive
                ? "cursor-not-allowed border-dashed border-border bg-muted/40"
                : "cursor-pointer",
              !inactive &&
                (value === k
                  ? "border-primary/50 bg-primary/5"
                  : "border-border hover:bg-accent/60"),
            )}
          >
            <input
              type="radio"
              name={name}
              value={k}
              checked={value === k}
              disabled={inactive}
              onChange={() => onChange(k)}
              className="mt-0.5 size-4 shrink-0 accent-primary"
            />
            <span className="min-w-0 flex-1">
              <span
                className={cn(
                  "flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-medium",
                  inactive && "text-muted-foreground",
                )}
              >
                {t(`scans.kind.${k}` as MessageKey)}
                {needsModel !== undefined ? (
                  <span className="text-xs font-normal text-subtle-foreground">
                    {needsModel ? t("scans.kind.needs_model") : t("scans.kind.no_model_needed")}
                  </span>
                ) : null}
              </span>
              <span className="mt-0.5 block text-[0.8125rem] leading-5 text-muted-foreground">
                {t(`scans.kind.${k}_text` as MessageKey)}
              </span>
              {k === "targeted" ? (
                <TargetedReason preview={preview} project={project} />
              ) : inactive && a ? (
                <UnavailableReason availability={a} project={project} />
              ) : null}
            </span>
            <Depth step={i + 1} />
          </label>
        );
      })}
    </fieldset>
  );
}

/** Where a pack's reasons for applying come from, as short chips. */
function BecauseChips({ pack }: { pack: PackPreview }) {
  const { t } = useI18n();
  return (
    <p className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
      <span>{t("targeted.preview.because")}:</span>
      {pack.because.map((b) => (
        <Badge key={b.signal} tone="outline" title={b.evidence ?? undefined}>
          {b.label}
        </Badge>
      ))}
    </p>
  );
}

/** What the targeted scan would check: packs, why, counts, the models and the order of questions. */
export function TargetedPreviewCard({ preview }: { preview: TargetedPreview }) {
  const { t, locale, formatNumber } = useI18n();
  const noPacks = preview.packs.length === 0;
  return (
    <section
      className="flex flex-col gap-3 rounded-lg border border-border bg-muted/30 p-3 sm:p-4"
      aria-label={t("targeted.preview.title")}
      data-testid="targeted-preview"
    >
      <div>
        <h3 className="text-sm font-semibold">{t("targeted.preview.title")}</h3>
        <p className="mt-0.5 text-[0.8125rem] text-muted-foreground">
          {preview.profile.state === "ready"
            ? t("targeted.preview.text")
            : t("targeted.preview.profile_missing")}
        </p>
      </div>
      {noPacks ? null : (
        <ul className="flex flex-col gap-2.5">
          {preview.packs.map((p) => (
            <li key={p.id} className="rounded-md border border-border bg-card px-3 py-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                <span className="text-sm font-medium">{p.title[locale]}</span>
                <span className="text-xs text-muted-foreground tabular-nums">
                  {pluralText(t, locale, "targeted.preview.checks", p.checks)}
                  {" · "}
                  {pluralText(t, locale, "targeted.preview.units", p.units_selected, {
                    n: formatNumber(p.units_selected),
                  })}
                </span>
              </div>
              <p className="mt-0.5 text-[0.8125rem] leading-5 text-muted-foreground">
                {p.summary[locale]}
              </p>
              <BecauseChips pack={p} />
              {p.not_applicable > 0 ? (
                <p className="mt-1 text-xs text-subtle-foreground">
                  {t("targeted.preview.skipped_now", { n: p.not_applicable })}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {noPacks ? null : (
        <p className="text-[0.8125rem] text-muted-foreground">
          {t("targeted.preview.numbers", {
            checks: preview.checks_total,
            packs: preview.packs.length,
            rules: preview.rule_checks,
            questions: preview.question_checks,
          })}{" "}
          {t("targeted.preview.tasks", { n: preview.question_tasks })}
        </p>
      )}
      {preview.not_covered.length > 0 ? (
        <Alert tone="info">
          <p className="font-medium text-foreground">{t("targeted.preview.not_covered")}</p>
          <p className="mt-1 flex flex-wrap gap-1.5">
            {preview.not_covered.map((x) => (
              <Badge key={x.id} tone="neutral">
                {x.name}
              </Badge>
            ))}
          </p>
          <p className="mt-1.5">{t("targeted.preview.not_covered_text")}</p>
        </Alert>
      ) : null}
      {noPacks ? null : (
        <p className="text-xs text-muted-foreground">
          {t(
            preview.threat_model === "approved"
              ? "targeted.preview.threat_approved"
              : preview.threat_model === "preliminary"
                ? "targeted.preview.threat_preliminary"
                : "targeted.preview.threat_none",
          )}
        </p>
      )}
    </section>
  );
}
