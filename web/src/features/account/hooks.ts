import { useCallback } from "react";
import { getWsClient } from "@/api/connection";
import { useSession } from "@/app/session";
import { useI18n } from "@/i18n";
import type { DeviceInfo } from "./logic";

/** Re-reads `me` over the socket after a change of factors (counts drive the re-auth dialog). */
export function useRefreshMe() {
  const { setMe, refresh } = useSession();
  return useCallback(async () => {
    try {
      setMe(await getWsClient().rpc("me.get", undefined));
    } catch {
      await refresh().catch(() => undefined);
    }
  }, [setMe, refresh]);
}

/** "Chrome on macOS", or whatever part is known. */
export function useDeviceLabel() {
  const { t } = useI18n();
  return (d: DeviceInfo): string | null => {
    if (d.browser && d.os) return t("account.device_on", { browser: d.browser, os: d.os });
    return d.browser ?? d.os;
  };
}
