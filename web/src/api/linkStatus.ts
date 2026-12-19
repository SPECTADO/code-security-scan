// What the status indicator shows: the WebSocket state, refined while the socket is down into
// "this device has no network" and "the network is there but the server does not answer".
//
// The browser can only tell us whether the device has a network link (navigator.onLine); whether
// the wider internet works cannot be known without calling a third party, which the app never
// does (CSP connect-src 'self'). So: no link -> "no_internet"; link but the health check of our
// own server fails -> "server_offline".

import { useEffect, useState } from "react";
import { useConnectionState } from "./connection";
import { rest } from "./rest";

export type LinkStatus =
  | "live"
  | "connecting"
  | "reconnecting"
  | "no_internet"
  | "server_offline"
  | "idle"
  | "ended";

const PROBE_INTERVAL_MS = 5_000;

function useBrowserOnline(): boolean {
  const [online, setOnline] = useState(() => navigator.onLine !== false);
  useEffect(() => {
    const update = () => setOnline(navigator.onLine !== false);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);
  return online;
}

export function useLinkStatus(): { status: LinkStatus; apiVersion: string | null } {
  const ws = useConnectionState();
  const online = useBrowserOnline();
  const [serverDown, setServerDown] = useState(false);
  const [apiVersion, setApiVersion] = useState<string | null>(null);
  const probing = online && (ws === "connecting" || ws === "reconnecting");

  // The version is read once; it also changes after a server upgrade, so re-read on reconnect.
  useEffect(() => {
    if (ws !== "open") return;
    let alive = true;
    rest.health().then(
      (h) => alive && setApiVersion(h.version),
      () => undefined,
    );
    return () => {
      alive = false;
    };
  }, [ws]);

  useEffect(() => {
    if (!probing) {
      setServerDown(false);
      return;
    }
    let alive = true;
    const probe = () => {
      rest.health().then(
        (h) => alive && setServerDown(h.status !== "ok"),
        () => alive && setServerDown(true),
      );
    };
    probe();
    const timer = setInterval(probe, PROBE_INTERVAL_MS);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [probing]);

  let status: LinkStatus;
  if (ws === "open") status = "live";
  else if (ws === "ended" || ws === "idle") status = ws;
  else if (!online) status = "no_internet";
  else if (serverDown) status = "server_offline";
  else status = ws;
  return { status, apiVersion };
}
