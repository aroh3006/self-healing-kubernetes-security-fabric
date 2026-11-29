import { createContext, ReactNode, useContext, useEffect, useMemo, useRef, useState } from "react";
import { streamUrl } from "../services/api";

export interface LiveMessage {
  topic: string;
  data: any;
  at: number;
}

interface LiveState {
  connected: boolean;
  messages: LiveMessage[];
  ticks: Record<string, number>;
}

const Ctx = createContext<LiveState>({ connected: false, messages: [], ticks: {} });
const TOPICS = ["event", "detection", "incident", "response", "decision", "audit", "settings", "reset"];

export function LiveProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false);
  const [messages, setMessages] = useState<LiveMessage[]>([]);
  const [ticks, setTicks] = useState<Record<string, number>>({});
  const buffer = useRef<LiveMessage[]>([]);

  useEffect(() => {
    if (typeof EventSource === "undefined") return;
    const es = new EventSource(streamUrl());
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.addEventListener("hello", () => setConnected(true));
    const handlers = TOPICS.map((t) => {
      const h = (e: MessageEvent) => {
        let data: any = null;
        try {
          data = JSON.parse(e.data);
        } catch {
          data = e.data;
        }
        buffer.current = [{ topic: t, data, at: Date.now() }, ...buffer.current].slice(0, 200);
        setMessages(buffer.current);
        setTicks((x) => ({ ...x, [t]: (x[t] ?? 0) + 1 }));
      };
      es.addEventListener(t, h as EventListener);
      return [t, h] as const;
    });
    return () => {
      handlers.forEach(([t, h]) => es.removeEventListener(t, h as EventListener));
      es.close();
    };
  }, []);

  const value = useMemo(() => ({ connected, messages, ticks }), [connected, messages, ticks]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useLive = () => useContext(Ctx);
