import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import type { Locale } from "@/api/types";
import { cs } from "./cs";
import { en, type MessageKey } from "./en";

export type { MessageKey } from "./en";

const DICTS: Record<Locale, Record<MessageKey, string>> = { en, cs };
const STORAGE_KEY = "css.locale";

export type Vars = Record<string, string | number>;

export function translate(locale: Locale, key: MessageKey, vars?: Vars): string {
  const text = DICTS[locale][key] ?? en[key] ?? key;
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in vars ? String(vars[name]) : m));
}

export function initialLocale(): Locale {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "en" || stored === "cs") return stored;
  } catch {
    // ignore
  }
  const nav = typeof navigator !== "undefined" ? navigator.language.toLowerCase() : "en";
  return nav.startsWith("cs") || nav.startsWith("sk") ? "cs" : "en";
}

interface I18nValue {
  locale: Locale;
  setLocale: (l: Locale) => void;
  t: (key: MessageKey, vars?: Vars) => string;
  formatDate: (iso: string, opts?: Intl.DateTimeFormatOptions) => string;
  formatDateTime: (iso: string) => string;
  formatRelative: (iso: string) => string;
  formatNumber: (n: number) => string;
}

const I18nContext = createContext<I18nValue | null>(null);

export function I18nProvider({ children, initial }: { children: ReactNode; initial?: Locale }) {
  const [locale, setLocaleState] = useState<Locale>(initial ?? initialLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const setLocale = useCallback((l: Locale) => {
    setLocaleState(l);
    try {
      localStorage.setItem(STORAGE_KEY, l);
    } catch {
      // ignore
    }
  }, []);

  const value = useMemo<I18nValue>(() => {
    const tag = locale === "cs" ? "cs-CZ" : "en-GB";
    const dateFmt = new Intl.DateTimeFormat(tag, {
      day: "numeric",
      month: "short",
      year: "numeric",
    });
    const dateTimeFmt = new Intl.DateTimeFormat(tag, { dateStyle: "medium", timeStyle: "short" });
    const rtf = new Intl.RelativeTimeFormat(tag, { numeric: "auto" });
    const numFmt = new Intl.NumberFormat(tag);
    return {
      locale,
      setLocale,
      t: (key, vars) => translate(locale, key, vars),
      formatDate: (iso, opts) =>
        (opts ? new Intl.DateTimeFormat(tag, opts) : dateFmt).format(new Date(iso)),
      formatDateTime: (iso) => dateTimeFmt.format(new Date(iso)),
      formatRelative: (iso) => {
        const diff = (new Date(iso).getTime() - Date.now()) / 1000;
        const abs = Math.abs(diff);
        if (abs < 45) return translate(locale, "time.just_now");
        const units: [Intl.RelativeTimeFormatUnit, number][] = [
          ["minute", 60],
          ["hour", 3600],
          ["day", 86400],
          ["week", 604800],
          ["month", 2629800],
          ["year", 31557600],
        ];
        let unit: Intl.RelativeTimeFormatUnit = "minute";
        let size = 60;
        for (const [u, s] of units) {
          if (abs >= s) {
            unit = u;
            size = s;
          }
        }
        return rtf.format(Math.round(diff / size), unit);
      },
      formatNumber: (n) => numFmt.format(n),
    };
  }, [locale, setLocale]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const v = useContext(I18nContext);
  if (!v) throw new Error("useI18n outside I18nProvider");
  return v;
}
