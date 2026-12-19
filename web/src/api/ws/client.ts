// WebSocket connection manager for the `css.v1` protocol (docs/api/ws-protocol.md, docs/frontend.md
// § WebSocket client). One instance per tab, created outside React.
//
// - request/response RPC with correlation ids, a per-request timeout and an in-flight cap;
// - server events, topic subscriptions that survive reconnects;
// - heartbeat (`system.ping`), reconnect with exponential backoff and full jitter;
// - close codes: 4001 (session ended) and failed handshakes ask `checkSession` (GET /me) before
//   reconnecting, so a signed-out tab goes back to sign-in instead of retrying forever;
// - `reauthentication_required` can be resolved by the UI (step-up dialog) and the request is
//   re-sent once with a new id.
//
// Never logs frames, params or results: passwords and tokens travel in them.

import { ApiError } from "../errors";
import type { MethodName, ParamsOf, ResultOf } from "../methods";
import {
  CloseCode,
  type EventMessage,
  type HelloMessage,
  parseServerMessage,
  WS_PROTOCOL,
} from "./protocol";

export type ConnectionState = "idle" | "connecting" | "open" | "reconnecting" | "ended";

export interface WsClientOptions {
  /** Full `ws(s)://` URL of the upgrade endpoint, or a function computing it per attempt. */
  url: string | (() => string);
  /** Called after a failed handshake or a 4001 close: does the session still allow a socket? */
  checkSession: () => Promise<"full" | "ended">;
  /** The session is gone (or pending): route the UI to sign-in / the pending step. */
  onSessionEnded: () => void;
  /** Resolve a `reauthentication_required` error (step-up dialog). `true` re-sends the request once. */
  onReauthRequired?: () => Promise<boolean>;
  WebSocketImpl?: typeof WebSocket;
  requestTimeoutMs?: number;
  heartbeatMs?: number;
  pongTimeoutMs?: number;
  maxInFlight?: number;
  backoffBaseMs?: number;
  backoffCapMs?: number;
  stableAfterMs?: number;
  random?: () => number;
  /** Listen to `online` / `visibilitychange` to reconnect at once (default: when `window` exists). */
  windowEvents?: boolean;
}

interface PendingRequest {
  id: string;
  method: string;
  params: unknown;
  resolve: (v: unknown) => void;
  reject: (e: unknown) => void;
  timer: ReturnType<typeof setTimeout> | null;
  sent: boolean;
  reauthTried: boolean;
}

interface Subscription {
  topic: string;
  handlers: Set<(e: EventMessage) => void>;
  serverId: string | null;
}

export class WsClient {
  private readonly opts: Required<Omit<WsClientOptions, "onReauthRequired">> & {
    onReauthRequired?: () => Promise<boolean>;
  };
  private socket: WebSocket | null = null;
  private opened = false;
  private openedAt = 0;
  private helloCount = 0;
  private attempt = 0;
  private seq = 0;
  private stopped = true;
  private _state: ConnectionState = "idle";
  private _hello: HelloMessage | null = null;
  private readonly pending = new Map<string, PendingRequest>();
  private readonly queue: string[] = [];
  private readonly subs = new Map<string, Subscription>();
  private readonly eventListeners = new Set<(e: EventMessage) => void>();
  private readonly stateListeners = new Set<(s: ConnectionState) => void>();
  private readonly reconnectListeners = new Set<() => void>();
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private windowBound = false;

  constructor(options: WsClientOptions) {
    this.opts = {
      WebSocketImpl: globalThis.WebSocket,
      requestTimeoutMs: 35_000,
      heartbeatMs: 25_000,
      pongTimeoutMs: 10_000,
      maxInFlight: 16,
      backoffBaseMs: 500,
      backoffCapMs: 30_000,
      stableAfterMs: 60_000,
      random: Math.random,
      windowEvents: typeof window !== "undefined",
      ...options,
    };
  }

  get state(): ConnectionState {
    return this._state;
  }

  get hello(): HelloMessage | null {
    return this._hello;
  }

  /** Opens the connection (no-op when already running). */
  connect(): void {
    if (!this.stopped && this.socket) return;
    this.stopped = false;
    this.bindWindow();
    this.open();
  }

  /** Closes the connection for good (sign-out, tab teardown). Pending requests fail. */
  disconnect(): void {
    this.stopped = true;
    this.clearReconnect();
    this.stopHeartbeat();
    const s = this.socket;
    this.detach();
    if (s && s.readyState <= 1) s.close(CloseCode.Normal);
    this.failAll(new ApiError("connection_lost"));
    for (const sub of this.subs.values()) sub.serverId = null;
    this.setState("idle");
  }

  rpc<M extends MethodName>(method: M, params?: ParamsOf<M>): Promise<ResultOf<M>> {
    return this.enqueue(method, params ?? {}, false) as Promise<ResultOf<M>>;
  }

  /** Subscribes to a topic; returns the unsubscribe function. The `user` topic is implicit. */
  subscribe(topic: string, handler: (e: EventMessage) => void): () => void {
    let sub = this.subs.get(topic);
    if (!sub) {
      sub = { topic, handlers: new Set(), serverId: null };
      this.subs.set(topic, sub);
      if (this._state === "open") void this.sendSubscribe(sub);
    }
    sub.handlers.add(handler);
    return () => {
      const s = this.subs.get(topic);
      if (!s) return;
      s.handlers.delete(handler);
      if (s.handlers.size > 0) return;
      this.subs.delete(topic);
      if (s.serverId && this._state === "open") {
        this.rpc("events.unsubscribe", { subscription_id: s.serverId }).catch(() => undefined);
      }
    };
  }

  /** Every event (all topics, including the implicit `user` topic). */
  onEvent(fn: (e: EventMessage) => void): () => void {
    this.eventListeners.add(fn);
    return () => this.eventListeners.delete(fn);
  }

  onState(fn: (s: ConnectionState) => void): () => void {
    this.stateListeners.add(fn);
    return () => this.stateListeners.delete(fn);
  }

  /** Called after every reconnect (not the first connect): refetch cached data, events were missed. */
  onReconnect(fn: () => void): () => void {
    this.reconnectListeners.add(fn);
    return () => this.reconnectListeners.delete(fn);
  }

  // --- internals --------------------------------------------------------------------------

  private url(): string {
    return typeof this.opts.url === "function" ? this.opts.url() : this.opts.url;
  }

  private setState(s: ConnectionState): void {
    if (this._state === s) return;
    this._state = s;
    for (const fn of this.stateListeners) fn(s);
  }

  private open(): void {
    this.clearReconnect();
    this.opened = false;
    this._hello = null;
    this.setState(this.helloCount > 0 || this.attempt > 0 ? "reconnecting" : "connecting");
    let ws: WebSocket;
    try {
      ws = new this.opts.WebSocketImpl(this.url(), [WS_PROTOCOL]);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.socket = ws;
    ws.onopen = () => {
      this.opened = true;
      this.openedAt = Date.now();
      this.startHeartbeat();
      this.flush();
    };
    ws.onmessage = (ev: MessageEvent) => this.handleMessage(ev.data);
    ws.onclose = (ev: CloseEvent) => this.handleClose(ev.code);
    ws.onerror = () => {
      // The close event that follows carries the outcome.
    };
  }

  private detach(): void {
    const s = this.socket;
    if (!s) return;
    s.onopen = null;
    s.onmessage = null;
    s.onclose = null;
    s.onerror = null;
    this.socket = null;
  }

  private handleMessage(raw: unknown): void {
    const msg = parseServerMessage(raw);
    if (!msg) return;
    switch (msg.type) {
      case "hello": {
        this._hello = msg;
        const isReconnect = this.helloCount > 0;
        this.helloCount++;
        this.setState("open");
        this.subs.forEach((sub) => {
          sub.serverId = null;
          void this.sendSubscribe(sub);
        });
        if (isReconnect) for (const fn of this.reconnectListeners) fn();
        return;
      }
      case "response": {
        const req = this.pending.get(msg.id);
        if (!req) return;
        this.settle(req);
        if (msg.ok) {
          req.resolve(msg.result);
        } else if (
          msg.error.code === "reauthentication_required" &&
          !req.reauthTried &&
          this.opts.onReauthRequired
        ) {
          const retry = this.opts.onReauthRequired;
          retry()
            .then((ok) => {
              if (!ok) throw ApiError.fromBody(msg.error);
              return this.enqueue(req.method, req.params, true);
            })
            .then(req.resolve, req.reject);
        } else {
          req.reject(ApiError.fromBody(msg.error));
        }
        this.flush();
        return;
      }
      case "event": {
        this.handleEvent(msg);
        return;
      }
      case "error":
        // Protocol error for a frame we sent; nothing to correlate. Never log frame contents.
        return;
    }
  }

  private handleEvent(ev: EventMessage): void {
    if (ev.event === "subscription.ended" && ev.subscription_id) {
      for (const [topic, sub] of this.subs) {
        if (sub.serverId === ev.subscription_id) {
          this.subs.delete(topic);
          for (const fn of sub.handlers) fn(ev);
        }
      }
    } else if (ev.subscription_id) {
      for (const sub of this.subs.values()) {
        if (sub.serverId === ev.subscription_id) for (const fn of sub.handlers) fn(ev);
      }
    }
    for (const fn of this.eventListeners) fn(ev);
  }

  private handleClose(code: number): void {
    const wasOpened = this.opened;
    const uptime = wasOpened ? Date.now() - this.openedAt : 0;
    this.detach();
    this.stopHeartbeat();
    this.failSent(new ApiError("connection_lost"));
    for (const sub of this.subs.values()) sub.serverId = null;
    if (this.stopped) return;
    if (uptime >= this.opts.stableAfterMs) this.attempt = 0;

    if (code === CloseCode.SessionEnded || !wasOpened) {
      // 4001: session ended. Not opened: the handshake failed and browsers hide the HTTP status.
      this.setState("reconnecting");
      this.opts
        .checkSession()
        .then((r) => (r === "full" ? this.scheduleReconnect() : this.end()))
        .catch(() => this.scheduleReconnect());
      return;
    }
    if (code === CloseCode.Flooding) this.scheduleReconnect(30_000);
    else if (code === CloseCode.Overloaded) this.scheduleReconnect(0, 4);
    else this.scheduleReconnect();
  }

  private end(): void {
    this.stopped = true;
    this.clearReconnect();
    this.failAll(new ApiError("unauthenticated"));
    this.setState("ended");
    this.opts.onSessionEnded();
  }

  private backoffDelay(factor = 1): number {
    const cap = Math.min(
      this.opts.backoffCapMs,
      this.opts.backoffBaseMs * 2 ** this.attempt * factor,
    );
    return Math.round(this.opts.random() * cap);
  }

  private scheduleReconnect(minDelayMs = 0, factor = 1): void {
    if (this.stopped) return;
    this.clearReconnect();
    const delay = Math.max(minDelayMs, this.backoffDelay(factor));
    this.attempt++;
    this.setState("reconnecting");
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.open();
    }, delay);
  }

  private clearReconnect(): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
  }

  private reconnectNow = (): void => {
    if (this.stopped || !this.reconnectTimer) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    this.open();
  };

  private bindWindow(): void {
    if (this.windowBound || !this.opts.windowEvents || typeof window === "undefined") return;
    this.windowBound = true;
    window.addEventListener("online", this.reconnectNow);
    document.addEventListener("visibilitychange", this.reconnectNow);
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (!this.socket || !this.opened) return;
      const socket = this.socket;
      const timeout = setTimeout(() => {
        // No pong: the socket is half-open (sleep, network change). Drop it and reconnect.
        if (this.socket !== socket) return;
        this.detach();
        try {
          socket.close(3000, "heartbeat timeout");
        } catch {
          // ignore
        }
        this.handleClose(1006);
      }, this.opts.pongTimeoutMs);
      this.rpc("system.ping", {})
        .catch(() => undefined)
        .finally(() => clearTimeout(timeout));
    }, this.opts.heartbeatMs);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = null;
  }

  private async sendSubscribe(sub: Subscription): Promise<void> {
    try {
      const res = await this.rpc("events.subscribe", { topic: sub.topic });
      if (this.subs.get(sub.topic) === sub) sub.serverId = res.subscription_id;
      else
        this.rpc("events.unsubscribe", { subscription_id: res.subscription_id }).catch(
          () => undefined,
        );
    } catch {
      // not_found / forbidden: the topic is not visible to this user; keep handlers silent.
    }
  }

  private enqueue(method: string, params: unknown, reauthTried: boolean): Promise<unknown> {
    if (this._state === "ended") return Promise.reject(new ApiError("unauthenticated"));
    return new Promise((resolve, reject) => {
      const id = `r-${++this.seq}`;
      const req: PendingRequest = {
        id,
        method,
        params,
        resolve,
        reject,
        timer: null,
        sent: false,
        reauthTried,
      };
      req.timer = setTimeout(() => {
        this.settle(req);
        reject(new ApiError("timeout"));
        this.flush();
      }, this.opts.requestTimeoutMs);
      this.pending.set(id, req);
      this.queue.push(id);
      this.flush();
    });
  }

  private inFlight(): number {
    let n = 0;
    for (const r of this.pending.values()) n += r.sent ? 1 : 0;
    return n;
  }

  private flush(): void {
    const s = this.socket;
    if (!s || !this.opened || s.readyState !== 1) return;
    while (this.queue.length > 0 && this.inFlight() < this.opts.maxInFlight) {
      const id = this.queue.shift();
      const req = id === undefined ? undefined : this.pending.get(id);
      if (!req) continue;
      req.sent = true;
      s.send(JSON.stringify({ type: "request", id, method: req.method, params: req.params }));
    }
  }

  private settle(req: PendingRequest): void {
    if (req.timer) clearTimeout(req.timer);
    this.pending.delete(req.id);
    const i = this.queue.indexOf(req.id);
    if (i >= 0) this.queue.splice(i, 1);
  }

  /** Requests already on the wire have an unknown outcome when the socket drops. */
  private failSent(err: ApiError): void {
    for (const req of [...this.pending.values()]) {
      if (!req.sent) continue;
      this.settle(req);
      req.reject(err);
    }
  }

  private failAll(err: ApiError): void {
    for (const req of [...this.pending.values()]) {
      this.settle(req);
      req.reject(err);
    }
  }
}

/** `wss://<host>/api/v1/ws`, or `ws://` only when the page itself is served over `http:`. */
export function defaultWsUrl(path = "/api/v1/ws"): string {
  const scheme = window.location.protocol === "http:" ? "ws:" : "wss:";
  return `${scheme}//${window.location.host}${path}`;
}
