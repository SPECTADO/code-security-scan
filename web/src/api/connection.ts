// The tab's single WebSocket client, created outside React (StrictMode double effects must not
// open two sockets). The session provider wires the hooks.

import { useSyncExternalStore } from "react";
import { probeSession } from "./rest";
import { type ConnectionState, defaultWsUrl, WsClient } from "./ws/client";

export const wsHooks: {
  wsPath: string;
  onSessionEnded: () => void;
  onReauthRequired: () => Promise<boolean>;
} = {
  wsPath: "/api/v1/ws",
  onSessionEnded: () => undefined,
  onReauthRequired: async () => false,
};

let client: WsClient | null = null;

export function getWsClient(): WsClient {
  if (!client) {
    client = new WsClient({
      url: () => defaultWsUrl(wsHooks.wsPath),
      checkSession: async () => ((await probeSession()).kind === "full" ? "full" : "ended"),
      onSessionEnded: () => wsHooks.onSessionEnded(),
      onReauthRequired: () => wsHooks.onReauthRequired(),
    });
  }
  return client;
}

export function useConnectionState(): ConnectionState {
  const ws = getWsClient();
  return useSyncExternalStore(
    (cb) => ws.onState(cb),
    () => ws.state,
    () => ws.state,
  );
}
