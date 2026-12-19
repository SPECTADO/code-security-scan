import { MonitorIcon, MoonIcon, SunIcon } from "lucide-react";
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
import { type ThemePref, useTheme } from "@/lib/theme";

export function ThemeToggle() {
  const { t } = useI18n();
  const { pref, resolved, setPref } = useTheme();
  const Icon = resolved === "dark" ? MoonIcon : SunIcon;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={t("theme.toggle")}>
          <Icon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-40">
        <DropdownMenuLabel>{t("theme.label")}</DropdownMenuLabel>
        <ThemeRadioItems pref={pref} setPref={setPref} />
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function ThemeRadioItems({
  pref,
  setPref,
}: {
  pref: ThemePref;
  setPref: (p: ThemePref) => void;
}) {
  const { t } = useI18n();
  return (
    <DropdownMenuRadioGroup value={pref} onValueChange={(v) => setPref(v as ThemePref)}>
      <DropdownMenuRadioItem value="system">
        <MonitorIcon /> {t("theme.system")}
      </DropdownMenuRadioItem>
      <DropdownMenuRadioItem value="light">
        <SunIcon /> {t("theme.light")}
      </DropdownMenuRadioItem>
      <DropdownMenuRadioItem value="dark">
        <MoonIcon /> {t("theme.dark")}
      </DropdownMenuRadioItem>
    </DropdownMenuRadioGroup>
  );
}
