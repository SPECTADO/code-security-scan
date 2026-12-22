// Session state: public config, setup status, the current `MeResponse`, and the WebSocket
// lifecycle tied to it. The UI only routes on this state; the backend decides what is allowed.

import { useQueryClient } from "@tanstack/react-query";
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { getWsClient, wsHooks } from "@/api/connection";
import { invalidateForEvent } from "@/api/queries";
import { probeSession, rest } from "@/api/rest";
import type {
  LoginResponse,
  MeResponse,
  PublicConfig,
  SecondFactorMethod,
  SessionState,
} from "@/api/types";
import { useI18n } from "@/i18n";

export type BootState = "loading" | "error" | "ready";

interface SessionValue {
  boot: BootState;
  config: PublicConfig | null;
  initialized: boolean;
  me: MeResponse | null;
  secondFactorMethods: SecondFactorMethod[] | null;
  reauthenticatedUntil: string | null;
  /** Insecure transport: the server allows it, or this page itself is plain HTTP. */
  insecure: boolean;
  retryBoot: () => void;
  refresh: () => Promise<void>;
  applyLogin: (res: LoginResponse) => Promise<void>;
  markInitialized: () => void;
  signOut: () => Promise<void>;
  setMe: (me: MeResponse) => void;
  setReauthenticatedUntil: (until: string) => void;
}

const SessionContext = createContext<SessionValue | null>(null);

/** Where a session in this state belongs. `null` = the app (full session). */
export function routeForState(initialized: boolean, state: SessionState | null): string | null {
  if (!initialized) return "/setup";
  switch (state) {
    case null:
      return "/sign-in";
    case "pending_second_factor":
      return "/sign-in/second-factor";
    case "pending_password_change":
      return "/sign-in/password";
    case "pending_totp_enrolment":
      return "/sign-in/totp";
    case "full":
      return null;
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const { setLocale } = useI18n();
  const [boot, setBoot] = useState<BootState>("loading");
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [initialized, setInitialized] = useState(true);
  const [me, setMeState] = useState<MeResponse | null>(null);
  const [secondFactorMethods, setSecondFactorMethods] = useState<SecondFactorMethod[] | null>(null);
  const [reauthenticatedUntil, setReauthenticatedUntil] = useState<string | null>(null);
  const [bootAttempt, setBootAttempt] = useState(0);
  const localeFromServer = useRef<string | null>(null);

  const setMe = useCallback(
    (next: MeResponse | null) => {
      setMeState(next);
      if (next && localeFromServer.current !== `${next.user.id}:${next.user.locale}`) {
        localeFromServer.current = `${next.user.id}:${next.user.locale}`;
        setLocale(next.user.locale);
      }
    },
    [setLocale],
  );

  const refresh = useCallback(async () => {
    const probe = await probeSession();
    setMe(probe.kind === "none" ? null : probe.me);
  }, [setMe]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `bootAttempt` is a deliberate re-run trigger (the retry button on the boot error screen)
  useEffect(() => {
    let cancelled = false;
    // `void`: the whole body is in try/catch (a failure sets the boot error screen), so it never rejects.
    void (async () => {
      try {
        const [cfg, setup] = await Promise.all([rest.config(), rest.setupStatus()]);
        const probe = setup.initialized ? await probeSession() : ({ kind: "none" } as const);
        if (cancelled) return;
        wsHooks.wsPath = cfg.ws_path;
        setConfig(cfg);
        setInitialized(setup.initialized);
        setMe(probe.kind === "none" ? null : probe.me);
        setBoot("ready");
      } catch {
        if (!cancelled) setBoot("error");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [bootAttempt, setMe]);

  // Open the socket only for a full session; pending sessions never get one.
  const fullSessionId = me?.session.state === "full" ? me.session.id : null;
  useEffect(() => {
    const ws = getWsClient();
    if (!fullSessionId) {
      ws.disconnect();
      return;
    }
    ws.connect();
    const offEvent = ws.onEvent((e) => {
      invalidateForEvent(qc, e);
      if (e.event === "session.reauthenticated") {
        const until = (e.data as { reauthenticated_until?: string }).reauthenticated_until;
        if (until) setReauthenticatedUntil(until);
      }
      if (e.event === "me.updated") void refresh().catch(() => undefined);
    });
    const offReconnect = ws.onReconnect(() => void qc.invalidateQueries());
    const offState = ws.onState((s) => {
      if (s === "open" && ws.hello) setReauthenticatedUntil(ws.hello.reauthenticated_until);
    });
    return () => {
      offEvent();
      offReconnect();
      offState();
    };
  }, [fullSessionId, qc, refresh]);

  useEffect(() => {
    wsHooks.onSessionEnded = () => {
      qc.clear();
      void refresh().catch(() => setMe(null));
    };
  }, [qc, refresh, setMe]);

  const applyLogin = useCallback(
    async (res: LoginResponse) => {
      signedOutDeliberately = false;
      setSecondFactorMethods(
        res.status === "pending_second_factor" ? (res.second_factor_methods ?? []) : null,
      );
      if (res.status === "full" && res.me) setMe(res.me);
      else await refresh();
    },
    [refresh, setMe],
  );

  const signOut = useCallback(async () => {
    try {
      await rest.logout();
    } catch {
      // The session may already be gone; the UI signs out either way.
    }
    getWsClient().disconnect();
    qc.clear();
    setSecondFactorMethods(null);
    // A deliberate sign-out must not carry the current page over to the next person's sign-in.
    clearNext();
    signedOutDeliberately = true;
    setMe(null);
  }, [qc, setMe]);

  const insecure =
    (config?.insecure_transport_allowed ?? false) ||
    (typeof location !== "undefined" && location.protocol === "http:");

  const value = useMemo<SessionValue>(
    () => ({
      boot,
      config,
      initialized,
      me,
      secondFactorMethods,
      reauthenticatedUntil,
      insecure,
      retryBoot: () => {
        setBoot("loading");
        setBootAttempt((n) => n + 1);
      },
      refresh,
      applyLogin,
      markInitialized: () => setInitialized(true),
      signOut,
      setMe,
      setReauthenticatedUntil,
    }),
    [
      boot,
      config,
      initialized,
      me,
      secondFactorMethods,
      reauthenticatedUntil,
      insecure,
      refresh,
      applyLogin,
      signOut,
      setMe,
    ],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(SessionContext);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}

/** The public configuration, or `null` before it is loaded or outside a `SessionProvider`. */
export function usePublicConfig(): PublicConfig | null {
  return useContext(SessionContext)?.config ?? null;
}

/** The signed-in user (only inside full-session routes). */
export function useMe(): MeResponse {
  const { me } = useSession();
  if (!me) throw new Error("useMe without a session");
  return me;
}

const NEXT_KEY = "css.next";

/** Set by signOut until the next sign-in, so the guard does not remember the page left behind. */
let signedOutDeliberately = false;

export function rememberNext(path: string): void {
  if (signedOutDeliberately) return;
  try {
    if (path && path !== "/" && !path.startsWith("/sign-in") && !path.startsWith("/setup"))
      sessionStorage.setItem(NEXT_KEY, path);
  } catch {
    // ignore
  }
}

/** The remembered deep link (or `/projects`), without forgetting it: safe to call while rendering. */
export function peekNext(): string {
  try {
    const v = sessionStorage.getItem(NEXT_KEY);
    if (v?.startsWith("/") && !v.startsWith("//")) return v;
  } catch {
    // ignore
  }
  return "/projects";
}

/** Forgets the remembered deep link (called once a full session reached the app). */
export function clearNext(): void {
  try {
    sessionStorage.removeItem(NEXT_KEY);
  } catch {
    // ignore
  }
}

/**
 * Where to go after the last login step. Not forgotten here: the guards may render before the
 * navigation commits and must resolve to the same target; RequireFull clears it on arrival.
 */
export const takeNext = peekNext;
