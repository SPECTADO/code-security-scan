import { useEffect, useRef, useState } from "react";
import { getWsClient } from "@/api/connection";
import type { EventMessage } from "@/api/ws/protocol";

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const h = setTimeout(() => setV(value), ms);
    return () => clearTimeout(h);
  }, [value, ms]);
  return v;
}

/**
 * Subscribes to a topic for live updates while the screen is mounted. The global event handler
 * already invalidates the matching queries; `onEvent` is for screen-specific refreshes.
 */
export function useTopic(topic: string, onEvent?: (e: EventMessage) => void) {
  const handler = useRef(onEvent);
  handler.current = onEvent;
  useEffect(() => getWsClient().subscribe(topic, (e) => handler.current?.(e)), [topic]);
}
