// Envelope types of the `css.v1` WebSocket protocol (docs/api/ws-protocol.md § 2-3).

import type { ApiErrorBody, Timestamp, Uuid } from "../types";

export const WS_PROTOCOL = "css.v1";

export interface HelloMessage {
  type: "hello";
  protocol: string;
  user_id: Uuid;
  session_id: Uuid;
  server_time: Timestamp;
  reauthenticated_until: Timestamp | null;
  heartbeat_secs: number;
  limits: { max_message_bytes: number; max_in_flight: number; max_subscriptions: number };
}

export interface RequestMessage {
  type: "request";
  id: string;
  method: string;
  params?: unknown;
}

export type ResponseMessage =
  | { type: "response"; id: string; ok: true; result: unknown }
  | { type: "response"; id: string; ok: false; error: ApiErrorBody };

export interface EventMessage {
  type: "event";
  event: string;
  topic?: string;
  subscription_id?: string;
  data: unknown;
  occurred_at: Timestamp;
}

/** A frame the server could not attribute to a request (invalid JSON, binary frame). */
export interface ProtocolErrorMessage {
  type: "error";
  error: ApiErrorBody;
}

export type ServerMessage = HelloMessage | ResponseMessage | EventMessage | ProtocolErrorMessage;

/** Close codes with a defined client behaviour (ws-protocol.md § 6). */
export const CloseCode = {
  Normal: 1000,
  GoingAway: 1001,
  ProtocolViolation: 1008,
  TooBig: 1009,
  Internal: 1011,
  Overloaded: 1013,
  SessionEnded: 4001,
  Flooding: 4008,
} as const;

export function parseServerMessage(raw: unknown): ServerMessage | null {
  if (typeof raw !== "string") return null;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object") return null;
  const type = (value as { type?: unknown }).type;
  if (type === "hello" || type === "response" || type === "event" || type === "error") {
    return value as ServerMessage;
  }
  return null;
}
