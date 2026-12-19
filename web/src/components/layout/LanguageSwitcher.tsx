import { LanguagesIcon } from "lucide-react";
import { getWsClient } from "@/api/connection";
import type { Locale } from "@/api/types";
import { useSession } from "@/app/session";
import { useToast } from "@/components/feedback/Toaster";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";

/** Changes the UI language; for a signed-in user it is also saved through `me.update`. */
export function useChangeLocale() {
  const { setLocale, t } = useI18n();
  const { me, setMe } = useSession();
  const toast = useToast();
  return async (l: Locale) => {
    setLocale(l);
    if (me?.session.state !== "full") return;
    try {
      setMe(await getWsClient().rpc("me.update", { locale: l }));
    } catch (e) {
      toast(errorText(t, e), "error");
    }
  };
}

export function LanguageRadioItems() {
  const { locale, t } = useI18n();
  const change = useChangeLocale();
  return (
    <DropdownMenuRadioGroup value={locale} onValueChange={(v) => void change(v as Locale)}>
      <DropdownMenuRadioItem value="en" lang="en">
        <span className="w-6 text-xs font-semibold text-muted-foreground">EN</span> {t("lang.en")}
      </DropdownMenuRadioItem>
      <DropdownMenuRadioItem value="cs" lang="cs">
        <span className="w-6 text-xs font-semibold text-muted-foreground">CS</span> {t("lang.cs")}
      </DropdownMenuRadioItem>
    </DropdownMenuRadioGroup>
  );
}

export function LanguageSwitcher({ showLabel = false }: { showLabel?: boolean }) {
  const { locale, t } = useI18n();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size={showLabel ? "md" : "icon"}
          aria-label={`${t("lang.label")}: ${t(`lang.${locale}`)}`}
        >
          <LanguagesIcon />
          {showLabel ? (
            <span className="text-[0.8125rem] font-semibold uppercase">{locale}</span>
          ) : null}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-44">
        <DropdownMenuLabel>{t("lang.label")}</DropdownMenuLabel>
        <LanguageRadioItems />
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
