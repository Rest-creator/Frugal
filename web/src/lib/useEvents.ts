import { useEffect, useRef, useState } from "react";
import { openEventSocket } from "./api";
import type { WsEvent } from "./types";

export type EventStreamStatus = "connecting" | "live" | "down";

export function useEvents(onEvent: (ev: WsEvent) => void, enabled: boolean) {
  const [status, setStatus] = useState<EventStreamStatus>("connecting");
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const handlerRef = useRef(onEvent);
  useEffect(() => {
    handlerRef.current = onEvent;
  }, [onEvent]);
  const everConnected = useRef(false);

  useEffect(() => {
    // Don't open the socket (and don't log a 403) before an API key has
    // actually been entered — the key gate in App.tsx controls `enabled`.
    if (!enabled) return;
    let cancelled = false;
    let ws: WebSocket | null = null;
    let retryTimer: ReturnType<typeof setTimeout>;

    function connect() {
      ws = openEventSocket((msg) => {
        setLastEventAt(Date.now());
        try {
          const parsed = JSON.parse(msg.data) as WsEvent;
          handlerRef.current(parsed);
        } catch {
          // ignore malformed frame
        }
      });
      ws.onopen = () => {
        if (cancelled) return;
        everConnected.current = true;
        setStatus("live");
      };
      ws.onclose = () => {
        if (cancelled) return;
        setStatus(everConnected.current ? "down" : "connecting");
        retryTimer = setTimeout(connect, 3000);
      };
      ws.onerror = () => ws?.close();
    }

    connect();
    return () => {
      cancelled = true;
      clearTimeout(retryTimer);
      ws?.close();
    };
  }, [enabled]);

  return { status, lastEventAt };
}
