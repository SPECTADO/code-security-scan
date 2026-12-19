import { LogOutIcon, ShieldCheckIcon, UserRoundCogIcon } from "lucide-react";
import { useNavigate } from "react-router";
import { useMe, useSession } from "@/app/session";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useI18n } from "@/i18n";
import { useTheme } from "@/lib/theme";
import { LanguageRadioItems } from "./LanguageSwitcher";
import { ThemeRadioItems } from "./ThemeToggle";

export function UserMenu() {
  const { t } = useI18n();
  const me = useMe();
  const { signOut } = useSession();
  const { pref, setPref } = useTheme();
  const navigate = useNavigate();
  const u = me.user;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label={t("user_menu.label")}
        className="inline-flex size-10 items-center justify-center rounded-full outline-offset-2 transition-opacity hover:opacity-90 sm:size-9"
      >
        <Avatar name={u.display_name} seed={u.id} />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-64">
        <div className="flex items-center gap-3 px-2 py-2">
          <Avatar name={u.display_name} seed={u.id} className="size-9" />
          <div className="min-w-0">
            <p className="truncate text-sm font-medium">{u.display_name}</p>
            <p className="truncate text-xs text-muted-foreground">@{u.username}</p>
          </div>
          <Badge tone={u.role === "admin" ? "accent" : "neutral"} className="ml-auto">
            {t(`role.${u.role}`)}
          </Badge>
        </div>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => navigate("/account")}>
          <UserRoundCogIcon /> {t("user_menu.account")}
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => navigate("/account/security")}>
          <ShieldCheckIcon /> {t("account.tab_security")}
        </DropdownMenuItem>
        <div className="md:hidden">
          <DropdownMenuSeparator />
          <DropdownMenuLabel>{t("lang.label")}</DropdownMenuLabel>
          <LanguageRadioItems />
          <DropdownMenuSeparator />
          <DropdownMenuLabel>{t("theme.label")}</DropdownMenuLabel>
          <ThemeRadioItems pref={pref} setPref={setPref} />
        </div>
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={() => {
            void signOut().then(() => navigate("/sign-in", { replace: true }));
          }}
        >
          <LogOutIcon /> {t("user_menu.sign_out")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
