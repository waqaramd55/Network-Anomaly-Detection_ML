// The ways to start an analysis, reachable from every page.
import { Crosshair, FlaskConical, Loader2, Radio, Upload, X } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useLive } from "../lib/live";
import type { NetInterface } from "../lib/types";
import { Chip, ErrorNote, type Tone } from "./ui";

/** Prefer the real network card (Wi-Fi / Ethernet with an address) over loopback, VPN and VM adapters. */
function pickDefault(list: NetInterface[]): string {
  const usable = list.filter((i) => i.ip && !i.ip.startsWith("169.254") && !i.ip.startsWith("127."));
  const physical = usable.find((i) => /wi-?fi|wireless|ethernet/i.test(i.name) && !/vmware|virtual|vethernet/i.test(i.name));
  return (physical ?? usable[0] ?? list[0])?.name ?? "";
}

export default function StartDialog({ onClose }: { onClose: () => void }) {
  const { status } = useLive();
  const navigate = useNavigate();
  const ref = useRef<HTMLDialogElement>(null);
  const [ifaces, setIfaces] = useState<NetInterface[]>([]);
  const [iface, setIface] = useState("");
  const [busy, setBusy] = useState<"demo" | "live" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const problem = status?.capture_problem ?? null;

  useEffect(() => {
    if (!ref.current?.open) ref.current?.showModal();
    api.interfaces().then((r) => {
      setIfaces(r.interfaces);
      setIface(pickDefault(r.interfaces));
    }).catch((e: Error) => setError(e.message));
  }, []);

  const start = async (kind: "demo" | "live") => {
    setBusy(kind);
    setError(null);
    try {
      await (kind === "demo" ? api.startDemo() : api.startLive(iface));
      ref.current?.close();
      navigate("/");
    } catch (e) {
      setError((e as Error).message);
      setBusy(null);
    }
  };

  return (
    <dialog ref={ref} onClose={onClose} onClick={(e) => e.target === ref.current && ref.current.close()} aria-label="Start an analysis"
      className="w-[min(600px,calc(100vw-32px))] rounded-2xl bg-raised p-0 text-ink">
      <div className="p-6 sm:p-8">
        <div className="mb-2 flex items-center justify-between">
          <h2 className="text-[26px]">Start an analysis</h2>
          <button className="btn btn-line w-10 px-0" onClick={() => ref.current?.close()} aria-label="Close"><X className="size-4" /></button>
        </div>
        <Option icon={<FlaskConical />} tone="blue" title="Run the demo"
          text="A made-up recording with web traffic, a port scan and a SYN flood. Nothing is sent on your network.">
          <button className="btn btn-main" onClick={() => start("demo")} disabled={busy !== null}>
            {busy === "demo" && <Loader2 className="size-4 animate-spin" />}Run demo
          </button>
        </Option>
        <Option icon={<Crosshair />} tone="pink" title="Open the attack lab" text="Launch real attacks inside this computer and see which ones are caught.">
          <button className="btn btn-line" onClick={() => { ref.current?.close(); navigate("/lab"); }}>Open the lab</button>
        </Option>
        <Option icon={<Upload />} tone="indigo" title="Open a recording" text="A .pcap or .pcapng file saved from Wireshark or tcpdump.">
          <button className="btn btn-line" onClick={() => { ref.current?.close(); navigate("/recordings"); }}>Choose file</button>
        </Option>
        <Option icon={<Radio />} tone="aqua" title="Watch this computer’s network" last
          text={problem ?? "Reads the packet headers of this computer’s own traffic as they arrive."}>
          {!problem && (
            <div className="flex w-full flex-wrap gap-2">
              <select id="iface" className="field flex-1" value={iface} onChange={(e) => setIface(e.target.value)} aria-label="Network card">
                {ifaces.map((i) => <option key={i.name} value={i.name}>{i.name}{i.ip ? ` (${i.ip})` : ""}</option>)}
              </select>
              <button className="btn btn-main" onClick={() => start("live")} disabled={!iface || busy !== null}>
                {busy === "live" && <Loader2 className="size-4 animate-spin" />}Start watching
              </button>
            </div>
          )}
        </Option>
        <ErrorNote message={error} />
      </div>
    </dialog>
  );
}

function Option({ icon, tone, title, text, children, last }: {
  icon: ReactNode; tone: Tone; title: string; text: string; children: ReactNode; last?: boolean;
}) {
  return (
    <div className={`flex gap-4 py-5 ${last ? "" : "border-b border-line"}`}>
      <Chip icon={icon} tone={tone} />
      <div className="min-w-0 flex-1">
        <h3>{title}</h3>
        <p className="mt-0.5 mb-3 text-[14px] text-ink-2">{text}</p>
        {children}
      </div>
    </div>
  );
}
