// The three ways to start an analysis: synthetic demo, uploaded capture, live network card.
import { FlaskConical, Loader2, Radio, Upload } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import { useLive } from "../lib/live";
import type { NetInterface } from "../lib/types";
import { ErrorNote } from "./ui";

/** Prefer the real network card (Wi-Fi / Ethernet with an address) over loopback, VPN and VM adapters. */
function pickDefault(list: NetInterface[]): string {
  const usable = list.filter((i) => i.ip && !i.ip.startsWith("169.254") && !i.ip.startsWith("127."));
  const physical = usable.find((i) => /wi-?fi|wireless|ethernet/i.test(i.name) && !/vmware|virtual|vethernet/i.test(i.name));
  return (physical ?? usable[0] ?? list[0])?.name ?? "";
}

export default function StartPanel() {
  const { status } = useLive();
  const [ifaces, setIfaces] = useState<NetInterface[]>([]);
  const [iface, setIface] = useState("");
  const [busy, setBusy] = useState<"demo" | "live" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const admin = status?.admin ?? false;
  const running = status?.busy ?? false;

  useEffect(() => {
    api.interfaces()
      .then((r) => {
        setIfaces(r.interfaces);
        setIface((cur) => cur || pickDefault(r.interfaces));
      })
      .catch(() => undefined);
  }, []);

  const run = async (kind: "demo" | "live") => {
    setBusy(kind);
    setError(null);
    try {
      await (kind === "demo" ? api.startDemo() : api.startLive(iface));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Option icon={FlaskConical} title="Demo capture"
        text="Synthetic traffic with web browsing, DNS, a port scan and a spoofed SYN flood. Safe: nothing is sent on the network.">
        <button className="btn btn-primary w-full" onClick={() => run("demo")} disabled={running || busy !== null}>
          {busy === "demo" && <Loader2 className="size-4 animate-spin" />} Run demo
        </button>
      </Option>

      <Option icon={Upload} title="Analyse a capture file"
        text="Upload a .pcap / .pcapng recorded with Wireshark or tcpdump. Flows are rebuilt and scored exactly as live traffic.">
        <Link to="/analyzer" className="btn btn-ghost w-full">Open PCAP Analyzer</Link>
      </Option>

      <Option icon={Radio} title="Live capture"
        text={admin ? "Capture packets from a network card in real time (Npcap, BPF filter 'tcp or udp')."
          : "Needs the backend to run in an Administrator terminal: capturing gives raw access to all traffic."}>
        <div className="flex gap-2">
          <select className="input min-w-0 flex-1" value={iface} onChange={(e) => setIface(e.target.value)}
            disabled={!admin || running} aria-label="Network interface">
            {ifaces.length === 0 && <option value="">No interfaces</option>}
            {ifaces.map((i) => (
              <option key={i.name} value={i.name}>{i.name}{i.ip ? ` (${i.ip})` : ""}</option>
            ))}
          </select>
          <button className="btn btn-primary" onClick={() => run("live")}
            disabled={!admin || running || !iface || busy !== null}>
            {busy === "live" && <Loader2 className="size-4 animate-spin" />} Start
          </button>
        </div>
      </Option>
      {error && <div className="lg:col-span-3"><ErrorNote message={error} /></div>}
    </div>
  );
}

function Option({ icon: Icon, title, text, children }: {
  icon: typeof Radio; title: string; text: string; children: ReactNode;
}) {
  return (
    <div className="card flex flex-col gap-3 p-4">
      <div className="flex items-center gap-2.5">
        <div className="grid size-8 place-items-center rounded-lg bg-accent/10 text-accent"><Icon className="size-4" /></div>
        <h3 className="text-sm font-semibold">{title}</h3>
      </div>
      <p className="flex-1 text-[13px] leading-relaxed text-ink-2">{text}</p>
      {children}
    </div>
  );
}
