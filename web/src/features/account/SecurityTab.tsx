import { useMe } from "@/app/session";
import { PasskeysCard } from "./PasskeysCard";
import { SessionsCard } from "./SessionsCard";
import { TwoFactorCard } from "./TwoFactorCard";

/**
 * Two-step verification with recovery codes, passkeys and active sessions. Sensitive actions go
 * through the step-up dialog (the WS client opens it on `reauthentication_required`; REST calls
 * use `withReauth`). Live updates: `session.revoked` and `me.updated` on the implicit user topic.
 */
export function SecurityTab() {
  const { user } = useMe();
  return (
    <div className="flex flex-col gap-6">
      <TwoFactorCard user={user} />
      <PasskeysCard user={user} />
      <SessionsCard />
    </div>
  );
}
