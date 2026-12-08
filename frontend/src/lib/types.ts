// Shapes of the JSON the backend sends (backend/service.py, backend/store.py).
// TypeScript checks every use of them at build time, so a typo such as `alert.src_iP` fails the build.

export type Severity = "none" | "low" | "medium" | "high" | "critical";
export type SessionKind = "live" | "pcap" | "demo";
export type SessionState = "starting" | "running" | "stopping" | "finished" | "stopped" | "failed";
export type AlertStatus = "new" | "acknowledged" | "resolved" | "false_positive";
export type DetectorName = "classifier" | "autoencoder" | "correlator";

export interface Session {
  id: number;
  kind: SessionKind;
  source: string;
  model: string;
  threshold: number;
  idle_timeout: number;
  started: number;
  ended: number | null;
  state: SessionState;
  progress: number | null;
  error: string | null;
}

export interface Settings {
  model: "behaviour" | "full";
  threshold: number | null;
  live_idle_timeout: number;
}

export interface Status {
  session: Session | null;
  busy: boolean;
  admin: boolean;
  settings: Settings;
  dropped_events: number;
}

export interface TimelinePoint {
  t: number;
  packets: number;
  bytes: number;
  flows: number;
  alerts: number;
}

export interface Stats {
  packets: number;
  ip_bytes: number;
  tcp_packets: number;
  udp_packets: number;
  flows: number;
  alerts: number;
  first_ts: number | null;
  last_ts: number | null;
  flow_labels: Record<string, number>;
  alert_labels: Record<string, number>;
  span_s: number;
  bits_per_s: number;
  packets_per_s: number;
  session: Session | null;
  timeline: { bucket_s: number; points: TimelinePoint[] };
  sources: { ip: string; bytes: number }[];
  ports: { service: string; flows: number }[];
  protocols: Record<string, number>;
  severities: Record<Exclude<Severity, "none">, number>;
}

export interface VerdictSummary {
  label: string;
  is_alert: boolean;
  severity: Severity;
  source: string;
  confidence: number | null;
  anomaly_score: number | null;
}

export interface Reason {
  feature: string;
  value: number | string | number[] | null;
  contribution: number | null;
}

export interface Verdict extends VerdictSummary {
  anomaly_threshold: number | null;
  class_probs: Record<string, number>;
  reasons: Reason[];
}

export interface FlowSummary {
  id: number;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: "TCP" | "UDP";
  start: number;
  end: number;
  duration_s: number;
  packets_fwd: number;
  packets_bwd: number;
  payload_bytes: number;
  ip_bytes: number;
  tcp_flags: Record<string, number>;
  end_reason: string;
  scorable: boolean;
  verdict: VerdictSummary;
}

export interface FlowDetail extends Omit<FlowSummary, "verdict"> {
  verdict: Verdict;
  features: Record<string, number> | null;
}

export interface Alert {
  id: number;
  session_id: number;
  time: number;
  label: string;
  severity: Severity;
  detector: DetectorName;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  protocol: string | null;
  confidence: number | null;
  anomaly_score: number | null;
  description: string;
  reasons: Reason[];
  flow_id: number | null;
  status: AlertStatus;
}

export interface Page<T> {
  total: number;
  items: T[];
}

export interface NetInterface {
  name: string;
  description: string;
  ip: string;
  mac: string;
}

// messages pushed on the WebSocket
export type LiveMessage =
  | { type: "status"; data: Status }
  | { type: "stats"; data: Stats }
  | { type: "flow"; data: FlowSummary }
  | { type: "alert"; data: Alert };
