// Money and number text helpers. Money is stored as integer micro-USD (1 USD = 1,000,000); the UI
// never goes through floating point: decimal text is split and padded as a string.

import { groupThousands, trimEndChar } from "@/lib/text";

const DECIMAL = /^\d{1,12}(?:[.,]\d{1,6})?$/;

/** `"20"`, `"0.5"`, `"3,25"` -> micro-USD; `null` for an empty text; `"invalid"` otherwise. */
export function parseUsd(text: string): number | null | "invalid" {
  const s = text.trim();
  if (s === "") return null;
  if (!DECIMAL.test(s)) return "invalid";
  const [whole = "0", frac = ""] = s.replace(",", ".").split(".");
  return Number(whole) * 1_000_000 + Number(frac.padEnd(6, "0"));
}

/** micro-USD -> editable decimal text without trailing zeros (`20000000` -> `"20"`). */
export function microsToText(micros: number | null | undefined): string {
  if (micros === null || micros === undefined) return "";
  const whole = Math.floor(micros / 1_000_000);
  const frac = trimEndChar(String(micros % 1_000_000).padStart(6, "0"), "0");
  return frac ? `${whole}.${frac}` : String(whole);
}

/** micro-USD -> `$20.00` / `$0.0035` for display (at least two decimals, at most six). */
export function formatUsd(micros: number, locale = "en"): string {
  const text = microsToText(micros);
  const [whole = "0", frac = ""] = text.split(".");
  const decimals = frac.padEnd(2, "0");
  const sep = locale === "cs" ? "," : ".";
  const grouped = groupThousands(whole, "\u202f");
  return `$${grouped}${sep}${decimals}`;
}

/** Whole non-negative integer text -> number; `null` for empty; `"invalid"` otherwise. */
export function parseInteger(text: string, max = 1_000_000_000_000): number | null | "invalid" {
  const s = text.trim();
  if (s === "") return null;
  if (!/^\d{1,13}$/.test(s)) return "invalid";
  const n = Number(s);
  return n > max ? "invalid" : n;
}

/**
 * Lines of a textarea -> trimmed, non-empty, de-duplicated list. Host lists also accept commas and
 * spaces (`hosts = true`); path patterns do not (a glob may contain commas).
 */
export function parseLines(text: string, hosts = false): string[] {
  const out: string[] = [];
  for (const raw of text.split(hosts ? /[\s,]+/ : /\r?\n/)) {
    const v = raw.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

export function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}
