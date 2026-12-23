// What each alert means, in words: shown next to the model's evidence.
import { fmtBytes, fmtDuration, fmtInt } from "./format";

interface Attack {
  name: string;
  what: string;
  steps: string[];
  mitre?: { id: string; name: string };
}

export const ATTACKS: Record<string, Attack> = {
  PortScan: {
    name: "Port scan",
    what: "One host tried many ports on the same target in a few seconds. Attackers do this to find out which services are running before choosing how to break in. Each probe looks harmless alone; the pattern across probes gives it away.",
    steps: ["Check whether the source is an approved scanner.", "Block the source at the firewall if it is not.", "Close ports on the target that do not need to be open."],
    mitre: { id: "T1046", name: "Network Service Discovery" },
  },
  HostSweep: {
    name: "Host sweep",
    what: "One host tried the same port on many machines, looking for any that answer.",
    steps: ["Identify the source: an infected machine often sweeps its neighbours.", "Isolate it if the activity is not expected.", "Check whether any target accepted the connection."],
    mitre: { id: "T1018", name: "Remote System Discovery" },
  },
  "SYN flood": {
    name: "SYN flood",
    what: "Many TCP handshakes were started and never completed. The server keeps memory for each half-open connection, so enough of them stop it accepting real users. Faked source addresses mean blocking by IP does not work.",
    steps: ["Turn on SYN cookies, so the server stores nothing until the handshake completes.", "Rate-limit new connections to the target port.", "Ask the upstream provider to filter if the link itself is full."],
    mitre: { id: "T1499.001", name: "OS Exhaustion Flood" },
  },
  DDoS: {
    name: "DDoS attack",
    what: "Distributed denial of service: the flow matches traffic from many machines overwhelming one target at the same time.",
    steps: ["Confirm the target is slow or unreachable.", "Filter or rate-limit upstream, before the traffic reaches your link.", "Move the service behind a DDoS protection service if it continues."],
    mitre: { id: "T1498", name: "Network Denial of Service" },
  },
  DoS: {
    name: "DoS attack",
    what: "Denial of service: the flow matches a tool that exhausts a web server, either with floods of requests or by holding connections open very slowly.",
    steps: ["Block the source address.", "Set limits on connections and request time per client.", "Check the web server's worker and connection usage."],
    mitre: { id: "T1499.002", name: "Service Exhaustion Flood" },
  },
  BruteForce: {
    name: "Password guessing",
    what: "The flow matches repeated automated logins, as seen in FTP and SSH password guessing.",
    steps: ["Look for a successful login from the source after the failures.", "Lock or rate-limit repeated failures.", "Use key-based login or multi-factor authentication."],
    mitre: { id: "T1110", name: "Brute Force" },
  },
  WebAttack: {
    name: "Web attack",
    what: "The flow matches attacks on a web application, such as SQL injection, cross-site scripting or login guessing.",
    steps: ["Read the web server log for this client and time.", "Block the client while you investigate.", "Fix the affected page: validate input and use bound SQL parameters."],
    mitre: { id: "T1190", name: "Exploit Public-Facing Application" },
  },
  Bot: {
    name: "Botnet traffic",
    what: "The flow matches an infected machine checking in with its controller.",
    steps: ["Isolate the internal host from the network.", "Scan it for malware and review what it downloaded.", "Search for other hosts contacting the same address."],
    mitre: { id: "T1071", name: "Application Layer Protocol" },
  },
  Honeypot: {
    name: "Honeypot touched",
    what: "Someone connected to a fake service that exists only as a trap. Nothing links to it and ordinary users have no reason to go there, so whoever does is exploring the network. No guesswork is involved: the connection itself is the evidence.",
    steps: ["Read what they tried on the trap: the usernames and passwords show what they are after.", "Block the source address at the firewall.", "Check the real servers for the same source: attackers usually touch the trap while looking around."],
  },
  "Unknown anomaly": {
    name: "Unusual traffic",
    what: "No known attack matched, but the flow does not look like the normal traffic the model learned. It may be a new kind of attack, or simply a service that was not in the training data.",
    steps: ["Identify the service behind the destination address and port.", "Compare with other flows from the same host.", "Mark it as a false positive if it is expected."],
  },
};

export const attackName = (label: string) => ATTACKS[label]?.name ?? (label === "Unscored" ? "Not scored" : label === "Benign" ? "Normal" : label);

export const END_REASON: Record<string, string> = {
  FIN: "Closed normally (FIN)", RST: "Reset (RST)", no_reply: "No reply to SYN", idle_timeout: "Went quiet",
  active_timeout: "Reached 120 s limit", flush: "Capture ended",
};

export const DETECTOR: Record<string, string> = {
  classifier: "Known-attack model (XGBoost)",
  autoencoder: "Anomaly model (autoencoder)",
  correlator: "Cross-flow rules",
  honeypot: "Honeypot (trap)",
  both: "Both models",
};

const FRIENDLY: Record<string, string> = {
  distinct_ports: "Different ports tried", sample_ports: "Ports tried", window_s: "Time window",
  distinct_hosts: "Different hosts tried", half_open: "Half-open connections", distinct_sources: "Different sources",
  conversations: "Conversations counted", port: "Target port",
  trap_service: "Fake service touched", users_on_trap: "Ordinary users ever seen on the trap", act_data_pkt_fwd: "Forward packets with data", "Down/Up Ratio": "Download / upload ratio",
};

const PLAIN: Record<string, string> = {
  "Destination Port": "Destination port", "Flow Duration": "Duration",
  "Total Fwd Packets": "Forward packets", "Total Backward Packets": "Reply packets",
  "Total Length of Fwd Packets": "Data sent forward", "Total Length of Bwd Packets": "Data sent in reply",
  "Flow Bytes/s": "Data rate", "Flow Packets/s": "Packet rate",
  "Fwd Packets/s": "Forward packet rate", "Bwd Packets/s": "Reply packet rate",
  Init_Win_bytes_forward: "Initial TCP window, forward", Init_Win_bytes_backward: "Initial TCP window, reply",
};

/** "Fwd IAT Max" -> "Longest gap between forward packets" */
export function featureName(f: string): string {
  if (FRIENDLY[f]) return FRIENDLY[f];
  const iat = f.match(/^(Flow|Fwd|Bwd) IAT (Total|Mean|Std|Max|Min)$/);
  if (iat) {
    const who = { Flow: "packets", Fwd: "forward packets", Bwd: "reply packets" }[iat[1]]!;
    return { Total: `Total time between ${who}`, Mean: `Average gap between ${who}`, Std: `Variation in gaps between ${who}`,
      Max: `Longest gap between ${who}`, Min: `Shortest gap between ${who}` }[iat[2]]!;
  }
  const size = f.match(/^(?:(Fwd|Bwd|Min|Max) )?Packet Length(?: (Mean|Std|Max|Min))?$/);
  if (size) {
    const who = { Fwd: "forward packet", Bwd: "reply packet" }[size[1]] ?? "packet";
    const stat = size[2] ?? size[1];
    return { Mean: `Average ${who} size`, Std: `Variation in ${who} size`, Max: `Largest ${who}`, Min: `Smallest ${who}` }[stat]!;
  }
  return PLAIN[f] ?? f.replace(/_/g, " ");
}

export function featureValue(f: string, v: unknown): string {
  if (Array.isArray(v)) return v.join(", ");
  if (typeof v !== "number") return v == null ? "–" : String(v);
  if (f === "window_s") return `${v} s`;
  if (f === "port" || f === "Destination Port") return String(v);
  if (f.includes("IAT") || f === "Flow Duration") return fmtDuration(v / 1e6);
  if (f === "Flow Bytes/s") return `${fmtBytes(v)}/s`;
  if (f.includes("Length") || f.includes("bytes")) return v < 0 ? "none" : fmtBytes(v);
  if (f.includes("Packets/s")) return `${fmtInt(v)}/s`;
  return Number.isInteger(v) ? fmtInt(v) : v.toFixed(2);
}
