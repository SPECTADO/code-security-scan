import { useI18n } from "@/i18n";
import { type CronDescription, describeCron } from "./cron";

/** A readable sentence for a cron expression, in the active language. */
export function useCronText() {
  const { t, locale } = useI18n();
  const weekday = (d: number) =>
    new Intl.DateTimeFormat(locale === "cs" ? "cs-CZ" : "en-GB", { weekday: "long" }).format(
      new Date(Date.UTC(2024, 0, 7 + d)),
    );
  return (cron: string): string => {
    const d: CronDescription = describeCron(cron);
    switch (d.kind) {
      case "invalid":
        return t("scan_settings.cron_invalid");
      case "every_n_minutes":
        return d.n === 1
          ? t("scan_settings.cron_every_minute")
          : t("scan_settings.cron_every_n_minutes", { n: d.n });
      case "hourly":
        return t("scan_settings.cron_hourly", { minute: String(d.minute).padStart(2, "0") });
      case "every_n_hours":
        return t("scan_settings.cron_every_n_hours", {
          n: d.n,
          minute: String(d.minute).padStart(2, "0"),
        });
      case "daily":
        return t("scan_settings.cron_daily", { time: d.time });
      case "weekdays":
        return t("scan_settings.cron_weekdays", { time: d.time });
      case "weekly":
        return t("scan_settings.cron_weekly", { time: d.time, weekday: weekday(d.weekday) });
      case "monthly":
        return t("scan_settings.cron_monthly", { time: d.time, day: d.day });
      case "custom":
        return t("scan_settings.cron_custom", { fields: d.fields });
    }
  };
}
