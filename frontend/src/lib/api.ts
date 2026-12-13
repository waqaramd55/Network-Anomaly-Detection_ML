// Typed REST client for the FastAPI backend. Paths are relative ("/api/..."), so the same code
// works behind Vite's dev proxy and when the backend serves the built dashboard itself.
import type {
  Alert, AlertStatus, AttackLab, AttackName, AttackRun, FlowDetail, FlowSummary, FullSettings, Graph, LabDraw, ModelInfo, NetInterface, Page,
  PastSession, Settings, Stats, Status, Verdict,
} from "./types";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError(0, "Backend not reachable. Is the API server running (python -m backend)?");
  }
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") message = body.detail;
      else if (Array.isArray(body.detail)) message = body.detail.map((d: { msg: string }) => d.msg).join("; ");
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, message);
  }
  return res.json() as Promise<T>;
}

const json = (method: string, body?: unknown): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: body === undefined ? undefined : JSON.stringify(body),
});

function query(params: Record<string, string | number | boolean | undefined | null>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

export interface FlowQuery {
  label?: string;
  alerts_only?: boolean;
  ip?: string;
  protocol?: "TCP" | "UDP";
  limit?: number;
  offset?: number;
}

export interface AlertQuery {
  session_id?: number;
  severity?: string;
  label?: string;
  status?: AlertStatus;
  ip?: string;
  limit?: number;
  offset?: number;
}

export const api = {
  health: () => request<{ status: string; version: string }>("/api/health"),
  status: () => request<Status>("/api/session"),
  sessions: (limit = 50) => request<PastSession[]>(
    `/api/sessions${query({ limit })}`),
  interfaces: () => request<{ capture_problem: string | null; interfaces: NetInterface[] }>("/api/interfaces"),

  startDemo: () => request<Status>("/api/session/demo", { method: "POST" }),
  startLive: (iface: string) => request<Status>("/api/session/live", json("POST", { iface })),
  startLab: () => request<Status>("/api/session/lab", { method: "POST" }),
  attacks: () => request<AttackLab | null>("/api/attacks"),
  launchAttack: (name: AttackName) => request<AttackRun>(`/api/attacks/${name}`, { method: "POST" }),
  stop: () => request<Status>("/api/session/stop", { method: "POST" }),
  uploadPcap: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<Status>("/api/session/pcap", { method: "POST", body: form });
  },

  stats: (points = 120) => request<Stats>(`/api/stats${query({ points })}`),
  graph: () => request<Graph>("/api/graph"),
  flows: (q: FlowQuery = {}) => request<Page<FlowSummary>>(`/api/flows${query({ ...q })}`),
  flow: (id: number) => request<FlowDetail>(`/api/flows/${id}`),
  alerts: (q: AlertQuery = {}) => request<Page<Alert>>(`/api/alerts${query({ ...q })}`),
  alert: (id: number) => request<Alert & { flow: FlowDetail | null }>(`/api/alerts/${id}`),
  setAlertStatus: (id: number, status: AlertStatus) => request<Alert>(`/api/alerts/${id}`, json("PATCH", { status })),

  settings: () => request<FullSettings>("/api/settings"),
  putSettings: (body: Partial<Settings> & { reset_threshold?: boolean }) =>
    request<FullSettings>("/api/settings", json("PUT", body)),
  model: () => request<ModelInfo>("/api/model"),
  labClasses: () => request<Record<string, number>>("/api/lab/classes"),
  labDraw: (cls: string) => request<LabDraw>(`/api/lab/draw/${encodeURIComponent(cls)}`, { method: "POST" }),
  labScore: (features: Record<string, number>) => request<Verdict>("/api/lab/score", json("POST", { features })),
  report: <T = Record<string, unknown>>(name: string) => request<T>(`/api/reports/${name}`),
};
