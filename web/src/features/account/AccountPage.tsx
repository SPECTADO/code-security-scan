import { Navigate, Route, Routes } from "react-router";
import { useMe } from "@/app/session";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";
import { ProfileTab } from "./ProfileTab";
import { AccountTabs } from "./parts";
import { SecurityTab } from "./SecurityTab";

function Header() {
  const { t } = useI18n();
  const { user } = useMe();
  return (
    <div className="mb-5 flex min-w-0 items-center gap-4">
      <Avatar name={user.display_name} seed={user.id} className="size-12 text-base" />
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <h1 className="truncate text-[1.375rem] leading-8 font-semibold tracking-tight">
            {user.display_name}
          </h1>
          <Badge tone={user.role === "admin" ? "accent" : "neutral"}>
            {t(`role.${user.role}`)}
          </Badge>
        </div>
        <p className="truncate text-[0.8125rem] text-muted-foreground">
          @{user.username}
          {user.email ? <span className="text-subtle-foreground"> · {user.email}</span> : null}
        </p>
      </div>
    </div>
  );
}

/** `/account` (profile and password) and `/account/security` for every signed-in user. */
export function AccountPage() {
  return (
    <>
      <Header />
      <AccountTabs />
      <Routes>
        <Route index element={<ProfileTab />} />
        <Route path="security" element={<SecurityTab />} />
        <Route path="*" element={<Navigate to="/account" replace />} />
      </Routes>
    </>
  );
}
