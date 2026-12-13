// The live connection: ONE WebSocket for the whole dashboard, shared through React context.
//
// - Reconnects automatically with exponential back-off (1 s, 2 s, 4 s ... max 10 s) if the
//   backend restarts, like TCP's retransmission timer backs off instead of hammering the server.
// - Batches updates: a PCAP can produce thousands of flows per second. Re-drawing the page for
//   each one would freeze the browser, so messages are buffered and applied 4x per second.
// - Keeps only the most recent flows and alerts (ring buffers), so memory stays bounded.
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "./api";
import type { Alert, FlowSummary, LiveMessage, Stats, Status } from "./types";

const MAX_FLOWS = 400;
const MAX_ALERTS = 200;
const FLUSH_MS = 250;

export type Connection = "connecting" | "open" | "closed";

interface LiveState {
  connection: Connection;
  status: Status | null;
  stats: Stats | null;
  flows: FlowSummary[];        // newest first
  alerts: Alert[];             // newest first, current session
  newAlerts: number;           // alerts since the user last opened the Alerts page
  flowsPerSecond: number;
}

interface LiveContextValue extends LiveState {
  refresh: () => Promise<void>;
  markAlertsSeen: () => void;
  upsertAlert: (a: Alert) => void;
}

const LiveContext = createContext<LiveContextValue | null>(null);

function wsUrl(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/ws`;
}

export function LiveProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<LiveState>({
    connection: "connecting", status: null, stats: null, flows: [], alerts: [], newAlerts: 0, flowsPerSecond: 0,
  });
  const buffer = useRef<{ flows: FlowSummary[]; alerts: Alert[]; status?: Status; stats?: Stats }>({
    flows: [], alerts: [],
  });
  const sessionId = useRef<number | null>(null);
  const flowTimes = useRef<number[]>([]);

  // Load the current state over REST (on start, after reconnecting, after a new session starts).
  const refresh = useCallback(async () => {
    const [status, stats] = await Promise.all([api.status(), api.stats(60)]);
    const sid = status.session?.id ?? null;
    sessionId.current = sid;
    const [flows, alerts] = sid == null
      ? [{ items: [] as FlowSummary[] }, { items: [] as Alert[] }]
      : await Promise.all([api.flows({ limit: MAX_FLOWS }), api.alerts({ session_id: sid, limit: MAX_ALERTS })]);
    buffer.current = { flows: [], alerts: [] };
    setState((s) => ({ ...s, status, stats, flows: flows.items, alerts: alerts.items }));
  }, []);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retry = 0;
    let retryTimer: number | undefined;
    let closedByUs = false;

    const connect = () => {
      setState((s) => ({ ...s, connection: "connecting" }));
      ws = new WebSocket(wsUrl());
      ws.onopen = () => {
        retry = 0;
        setState((s) => ({ ...s, connection: "open" }));
        refresh().catch(() => undefined);
      };
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data) as LiveMessage;
        const b = buffer.current;
        if (msg.type === "flow") {
          b.flows.push(msg.data);
          flowTimes.current.push(Date.now());
        } else if (msg.type === "alert") b.alerts.push(msg.data);
        else if (msg.type === "stats") b.stats = msg.data;
        else if (msg.type === "status") {
          const sid = msg.data.session?.id ?? null;
          if (sid !== sessionId.current) {
            // a new session started: forget the previous one's flows and alerts
            sessionId.current = sid;
            buffer.current = { flows: [], alerts: [], status: msg.data };
            setState((s) => ({ ...s, flows: [], alerts: [], newAlerts: 0, stats: null }));
            return;
          }
          b.status = msg.data;
        }
      };
      ws.onclose = () => {
        if (closedByUs) return;
        setState((s) => ({ ...s, connection: "closed" }));
        const delay = Math.min(10_000, 1000 * 2 ** retry++);
        retryTimer = window.setTimeout(connect, delay);
      };
      ws.onerror = () => ws?.close();
    };
    connect();

    // apply the buffered messages a few times per second
    const flush = window.setInterval(() => {
      const b = buffer.current;
      const now = Date.now();
      flowTimes.current = flowTimes.current.filter((t) => now - t < 5000);
      if (!b.flows.length && !b.alerts.length && !b.status && !b.stats) {
        setState((s) => (s.flowsPerSecond && !flowTimes.current.length ? { ...s, flowsPerSecond: 0 } : s));
        return;
      }
      buffer.current = { flows: [], alerts: [] };
      setState((s) => ({
        ...s,
        status: b.status ?? s.status,
        stats: b.stats ?? s.stats,
        flows: b.flows.length ? [...b.flows.reverse(), ...s.flows].slice(0, MAX_FLOWS) : s.flows,
        alerts: b.alerts.length ? [...b.alerts.reverse(), ...s.alerts].slice(0, MAX_ALERTS) : s.alerts,
        newAlerts: s.newAlerts + b.alerts.length,
        flowsPerSecond: flowTimes.current.length / 5,
      }));
    }, FLUSH_MS);

    return () => {
      closedByUs = true;
      window.clearTimeout(retryTimer);
      window.clearInterval(flush);
      ws?.close();
    };
  }, [refresh]);

  // Very fast sessions may drop live messages on purpose (back-pressure), so when a session ends
  // the complete result is read once more over REST.
  const session = state.status?.session;
  const ended = session && ["finished", "stopped", "failed"].includes(session.state) ? session.id : null;
  const loadedEnd = useRef<number | null>(null);
  useEffect(() => {
    if (ended !== null && loadedEnd.current !== ended) {
      loadedEnd.current = ended;
      refresh().catch(() => undefined);
    }
  }, [ended, refresh]);

  const markAlertsSeen = useCallback(() => setState((s) => (s.newAlerts ? { ...s, newAlerts: 0 } : s)), []);
  const upsertAlert = useCallback(
    (a: Alert) => setState((s) => ({ ...s, alerts: s.alerts.map((x) => (x.id === a.id ? a : x)) })),
    [],
  );

  return (
    <LiveContext.Provider value={{ ...state, refresh, markAlertsSeen, upsertAlert }}>{children}</LiveContext.Provider>
  );
}

export function useLive(): LiveContextValue {
  const ctx = useContext(LiveContext);
  if (!ctx) throw new Error("useLive must be used inside <LiveProvider>");
  return ctx;
}
