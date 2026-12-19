// Route guards. They only shape the UI: every permission is enforced by the API.

import { ShieldOffIcon } from "lucide-react";
import { type ReactNode, useEffect } from "react";
import { Navigate, useLocation } from "react-router";
import type { SessionState } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { Card } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { clearNext, peekNext, rememberNext, routeForState, useSession } from "./session";

/** Full session required; otherwise the matching sign-in step (remembering the target). */
export function RequireFull({ children }: { children: ReactNode }) {
  const { initialized, me } = useSession();
  const location = useLocation();
  const target = routeForState(initialized, me?.session.state ?? null);
  useEffect(() => {
    if (!target) clearNext();
  }, [target]);
  if (target) {
    rememberNext(location.pathname + location.search);
    return <Navigate to={target} replace />;
  }
  return <>{children}</>;
}

/** An auth step page: shown only in its own state, otherwise redirect to where the session belongs. */
export function AuthStep({
  state,
  children,
}: {
  state: SessionState | null | "setup";
  children: ReactNode;
}) {
  const { initialized, me } = useSession();
  const current = routeForState(initialized, me?.session.state ?? null);
  const mine = state === "setup" ? "/setup" : routeForState(true, state);
  if (current === mine) return <>{children}</>;
  return <Navigate to={current ?? peekNext()} replace />;
}

/**
 * Global role `admin` required. `fallback` replaces the "not allowed" card; the administration
 * screens pass the not-found page so a user learns nothing about routes they cannot use.
 */
export function RequireAdmin({
  children,
  fallback,
}: {
  children: ReactNode;
  fallback?: ReactNode;
}) {
  const { t } = useI18n();
  const { me } = useSession();
  if (me?.user.role !== "admin") {
    if (fallback !== undefined) return <>{fallback}</>;
    return (
      <Card>
        <EmptyState icon={ShieldOffIcon} title={t("forbidden.title")} text={t("forbidden.text")} />
      </Card>
    );
  }
  return <>{children}</>;
}
