// Shapes of the JSON the backend sends (backend/service.py, backend/store.py).
// TypeScript checks every use of them at build time, so a typo such as `alert.src_iP` fails the build.

export type Severity = "none" | "low" | "medium" | "high" | "critical";
export type SessionKind = "live" | "lab" | "pcap" | "demo";
export type SessionState = "starting" | "running" | "stopping" | "finished" | "stopped" | "failed";
export type AlertStatus = "new" | "acknowledged" | "resolved" | "false_positive";
export type DetectorName = "classifier" | "autoencoder" | "correlator" | "honeypot";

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
  capture_problem: string | null;   // why live capture is impossible, or null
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
  port_count?: number;          // distinct destination ports seen
  one_off_ports?: number;       // ports with only 1-2 conversations: the trace a scan leaves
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

export interface GraphLink {
  source: string;
  target: string;
  source_kind: "host" | "flood" | "others";
  target_kind: "host" | "others";
  source_ip: string | null;
  target_ip: string | null;
  source_hosts: number;
  target_hosts: number;
  flows: number;
  bytes: number;
  attack: string | null;
}

export interface Graph {
  links: GraphLink[];
  hosts: number;
}

export interface ModelInfo {
  variant: "behaviour" | "full";
  features: string[];
  classes: string[];
  n_trees: number;
  threshold: number;
  default_threshold: number;
  typical_benign: Record<string, number>;
}

export interface LabDraw {
  truth: { class: string; label: string; day: string };
  features: Record<string, number>;
  verdict: Verdict;
}

export type AttackName = "port_scan" | "password_guessing" | "web_flood" | "slow_connections" | "telnet_bot";

export interface AttackRun {
  id: number;
  attack: AttackName;
  source: string;
  started: number;
  ended: number | null;
  result: string | null;
  state: "watching" | "detected" | "missed" | "stopped";
  detections: { alert_id: number; label: string; detector: DetectorName; after_s: number }[];
}

export interface AttackLab {
  victim: string;
  users: number;
  visits: number;
  false_alarms: number;
  runs: AttackRun[];
  honeypot: Honeypot;
}

/** One connection to the honeypot: what the fake service said, and what the attacker typed. */
export interface TrapSession {
  id: number;
  time: number;
  ended: number | null;
  src_ip: string;
  src_port: number;
  port: number;
  service: string;
  client: string | null;                 // SSH: the version line the attacker's program sent
  logins: [string, string][];            // Telnet: username and password of every attempt
  lines: { who: "trap" | "attacker"; text: string }[];
}

export interface Honeypot {
  ports: { port: number; service: string }[];
  touches: number;
  attackers: number;
  from_users: number;
  sessions: TrapSession[];               // newest first
}

export type PastSession = Session & { packets: number; flows: number; alerts: number };
export type FullSettings = Settings & { effective_threshold: number; default_threshold: number };
