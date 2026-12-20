// Client-side preview of a 5-field cron expression (docs/design/stage2.md § 17): a readable
// description and the next occurrences in an IANA time zone. The server parses the expression
// itself (croner) and decides; this only helps the admin see what they typed. Day-of-month and
// day-of-week combine with OR when both are restricted (classic cron, also croner's default).

export interface CronFields {
  minutes: number[];
  hours: number[];
  days: number[];
  months: number[];
  weekdays: number[]; // 0 = Sunday .. 6
  domAny: boolean;
  dowAny: boolean;
}

const MONTH_NAMES = [
  "jan",
  "feb",
  "mar",
  "apr",
  "may",
  "jun",
  "jul",
  "aug",
  "sep",
  "oct",
  "nov",
  "dec",
];
const DOW_NAMES = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

function parseField(
  text: string,
  min: number,
  max: number,
  names?: string[],
  nameBase = 0,
): number[] | null {
  const out = new Set<number>();
  for (const part of text.split(",")) {
    if (!part) return null;
    const [range = "", stepText] = part.split("/");
    if (part.split("/").length > 2) return null;
    let step = 1;
    if (stepText !== undefined) {
      if (!/^\d+$/.test(stepText)) return null;
      step = Number(stepText);
      if (step < 1) return null;
    }
    const num = (s: string): number | null => {
      if (/^\d+$/.test(s)) return Number(s);
      const i = names?.indexOf(s.toLowerCase()) ?? -1;
      return i >= 0 ? i + nameBase : null;
    };
    let lo: number | null;
    let hi: number | null;
    if (range === "*") {
      lo = min;
      hi = max;
    } else if (range.includes("-")) {
      const [a = "", b = "", ...rest] = range.split("-");
      if (rest.length) return null;
      lo = num(a);
      hi = num(b);
    } else {
      lo = num(range);
      hi = stepText !== undefined ? max : lo;
    }
    if (lo === null || hi === null || lo < min || hi > max || lo > hi) return null;
    for (let v = lo; v <= hi; v += step) out.add(v);
  }
  return [...out].sort((a, b) => a - b);
}

export function parseCron(expr: string): CronFields | null {
  const f = expr.trim().split(/\s+/);
  if (f.length !== 5) return null;
  const [mi, h, dom, mon, dow] = f as [string, string, string, string, string];
  const minutes = parseField(mi, 0, 59);
  const hours = parseField(h, 0, 23);
  const days = parseField(dom, 1, 31);
  const months = parseField(mon, 1, 12, MONTH_NAMES, 1);
  const wd = parseField(dow, 0, 7, DOW_NAMES, 0);
  if (!minutes || !hours || !days || !months || !wd) return null;
  const weekdays = [...new Set(wd.map((d) => d % 7))].sort((a, b) => a - b);
  return {
    minutes,
    hours,
    days,
    months,
    weekdays,
    domAny: dom === "*" || dom.startsWith("*/"),
    dowAny: dow === "*" || dow.startsWith("*/"),
  };
}

export function isValidTimeZone(tz: string): boolean {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

interface Zoned {
  y: number;
  m: number;
  d: number;
  h: number;
  mi: number;
}

function zonedParts(ms: number, tz: string): Zoned {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    hourCycle: "h23",
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
  }).formatToParts(new Date(ms));
  const get = (t: string) => Number(parts.find((p) => p.type === t)?.value ?? 0);
  return { y: get("year"), m: get("month"), d: get("day"), h: get("hour") % 24, mi: get("minute") };
}

/** Local wall-clock time in `tz` -> instant; `null` when that time does not exist (DST gap). */
function zonedToInstant(z: Zoned, tz: string): number | null {
  const wanted = Date.UTC(z.y, z.m - 1, z.d, z.h, z.mi);
  let guess = wanted;
  for (let i = 0; i < 3; i++) {
    const p = zonedParts(guess, tz);
    guess -= Date.UTC(p.y, p.m - 1, p.d, p.h, p.mi) - wanted;
  }
  const p = zonedParts(guess, tz);
  return Date.UTC(p.y, p.m - 1, p.d, p.h, p.mi) === wanted ? guess : null;
}

/** The next `count` occurrences after `from` (epoch ms), as ISO strings; `[]` if invalid. */
export function nextRuns(expr: string, tz: string, count: number, from = Date.now()): string[] {
  const c = parseCron(expr);
  if (!c || !isValidTimeZone(tz)) return [];
  const start = zonedParts(from, tz);
  const out: number[] = [];
  for (let off = 0; off < 800 && out.length < count; off++) {
    const civil = new Date(Date.UTC(start.y, start.m - 1, start.d + off));
    const y = civil.getUTCFullYear();
    const m = civil.getUTCMonth() + 1;
    const d = civil.getUTCDate();
    const dow = civil.getUTCDay();
    if (!c.months.includes(m)) continue;
    const domOk = c.days.includes(d);
    const dowOk = c.weekdays.includes(dow);
    const dayOk =
      !c.domAny && !c.dowAny
        ? domOk || dowOk
        : c.domAny && c.dowAny
          ? true
          : c.domAny
            ? dowOk
            : domOk;
    if (!dayOk) continue;
    for (const h of c.hours)
      for (const mi of c.minutes) {
        const t = zonedToInstant({ y, m, d, h, mi }, tz);
        if (t !== null && t > from) out.push(t);
      }
    out.sort((a, b) => a - b);
  }
  return [...new Set(out)].slice(0, count).map((t) => new Date(t).toISOString());
}

/** Smallest gap between the next occurrences, in minutes (`Infinity` for fewer than two). */
export function minGapMinutes(expr: string, tz: string, from = Date.now()): number {
  const runs = nextRuns(expr, tz, 12, from).map((r) => Date.parse(r));
  let min = Number.POSITIVE_INFINITY;
  for (let i = 1; i < runs.length; i++)
    min = Math.min(min, ((runs[i] as number) - (runs[i - 1] as number)) / 60000);
  return min;
}

export type CronDescription =
  | { kind: "invalid" }
  | { kind: "every_n_minutes"; n: number }
  | { kind: "hourly"; minute: number }
  | { kind: "every_n_hours"; n: number; minute: number }
  | { kind: "daily"; time: string }
  | { kind: "weekdays"; time: string }
  | { kind: "weekly"; time: string; weekday: number }
  | { kind: "monthly"; time: string; day: number }
  | { kind: "custom"; fields: string };

const pad = (n: number) => String(n).padStart(2, "0");

function isStep(list: number[], max: number): number | null {
  if (list.length < 2 || list[0] !== 0) return null;
  const step = (list[1] as number) - (list[0] as number);
  for (let i = 1; i < list.length; i++)
    if ((list[i] as number) - (list[i - 1] as number) !== step) return null;
  return (list.length - 1) * step + step >= max && max % step === 0 ? step : null;
}

/** A structured description of common patterns; everything else becomes `custom`. */
export function describeCron(expr: string): CronDescription {
  const c = parseCron(expr);
  if (!c) return { kind: "invalid" };
  const f = expr.trim().split(/\s+/);
  const allMonths = c.months.length === 12;
  const single = (l: number[]) => (l.length === 1 ? (l[0] as number) : null);
  const minute = single(c.minutes);
  const hour = single(c.hours);
  if (allMonths && c.domAny && c.dowAny) {
    const everyMin = isStep(c.minutes, 60);
    if (c.hours.length === 24) {
      if (c.minutes.length === 60) return { kind: "every_n_minutes", n: 1 };
      if (everyMin) return { kind: "every_n_minutes", n: everyMin };
      if (minute !== null) return { kind: "hourly", minute };
    }
    const everyHour = isStep(c.hours, 24);
    if (minute !== null && everyHour) return { kind: "every_n_hours", n: everyHour, minute };
    if (minute !== null && hour !== null)
      return { kind: "daily", time: `${pad(hour)}:${pad(minute)}` };
  }
  if (allMonths && c.domAny && minute !== null && hour !== null && !c.dowAny) {
    const time = `${pad(hour)}:${pad(minute)}`;
    if (c.weekdays.join() === "1,2,3,4,5") return { kind: "weekdays", time };
    if (c.weekdays.length === 1) return { kind: "weekly", time, weekday: c.weekdays[0] as number };
  }
  if (allMonths && c.dowAny && !c.domAny && minute !== null && hour !== null && c.days.length === 1)
    return { kind: "monthly", time: `${pad(hour)}:${pad(minute)}`, day: c.days[0] as number };
  return { kind: "custom", fields: f.join(" ") };
}

export const CRON_PRESETS: readonly { id: string; cron: string }[] = [
  { id: "daily", cron: "0 2 * * *" },
  { id: "weekdays", cron: "0 6 * * 1-5" },
  { id: "weekly", cron: "0 3 * * 1" },
  { id: "monthly", cron: "0 4 1 * *" },
];
