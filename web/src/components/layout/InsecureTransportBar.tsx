import { ShieldAlertIcon } from "lucide-react";
import { useSession } from "@/app/session";
import { useI18n } from "@/i18n";

/**
 * Permanent, non-dismissible warning when the server runs with ALLOW_UNSECURE_WEB or the page is
 * served over plain HTTP (ws-protocol.md § 9). Shown on every page, including sign-in and setup.
 */
export function InsecureTransportBar() {
  const { t } = useI18n();
  const { config, insecure } = useSession();
  if (!insecure) return null;
  const text = config?.insecure_transport_allowed ? t("insecure.text") : t("insecure.http_text");
  return (
    <div
      role="alert"
      data-testid="insecure-transport-bar"
      className="relative z-40 flex shrink-0 items-center justify-center gap-2 border-b border-amber-600/30 bg-amber-400 px-4 py-1.5 text-center text-[0.8125rem] leading-5 font-medium text-amber-950 dark:border-amber-400/25 dark:bg-amber-500/15 dark:text-amber-200"
    >
      <ShieldAlertIcon className="size-4 shrink-0" aria-hidden="true" />
      <span>
        <strong className="font-semibold">{t("insecure.title")}.</strong> {text}
      </span>
    </div>
  );
}
