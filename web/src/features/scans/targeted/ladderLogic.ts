// Pure helpers of the targeted scan screens.

import type { TargetedPreview } from "@/api/types";
import type { MessageKey } from "@/i18n";
import { type ChoosableKind, formatUsd } from "../logic";

export type LadderKind = ChoosableKind | "targeted";
/** Cheapest first. */
export const LADDER: readonly LadderKind[] = ["tools_only", "quick", "targeted", "full"];

type T = (k: MessageKey, v?: Record<string, string | number>) => string;

/**
 * A text with one form per plural category: the keys `<base>.one`, `<base>.few` and
 * `<base>.other` (Czech has all three, English uses `one` and `other`; `few` is a copy there).
 * `n` picks the form and is passed to the text as `{n}`.
 */
export function pluralText(
  t: T,
  locale: string,
  base: string,
  n: number,
  vars: Record<string, string | number> = {},
): string {
  const cat = new Intl.PluralRules(locale === "cs" ? "cs-CZ" : "en-GB").select(n);
  const form = cat === "one" ? "one" : cat === "few" ? "few" : "other";
  return t(`${base}.${form}` as MessageKey, { n, ...vars });
}

/** Micro-USD for a check or an estimate: "$0.00" for nothing, "< $0.01" under one cent. */
export function formatCost(micros: number, locale: string): string {
  if (micros > 0 && micros < 10_000) return `< ${formatUsd(10_000, locale)}`;
  return formatUsd(micros, locale);
}

/** The cost range of the targeted scan against the ceiling, for the facts table of the dialog. */
export function targetedEstimateText(
  preview: TargetedPreview,
  t: (k: MessageKey, v?: Record<string, string | number>) => string,
  locale: string,
): string | null {
  if (!preview.estimate) return null;
  return t("targeted.start_estimate_range", {
    low: formatCost(preview.estimate.low_micros, locale),
    high: formatCost(preview.estimate.high_micros, locale),
  });
}
