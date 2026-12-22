import clsx from "clsx";
import { FileUp, History, Loader2, Square } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { ErrorNote, PageHead, Progress, Section } from "../components/ui";
import { api } from "../lib/api";
import { fmtBytes, fmtDuration, fmtInt, fmtTime } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { useLive } from "../lib/live";
import type { PastSession } from "../lib/types";

const KIND = { live: "Live", lab: "Attack lab", pcap: "File", demo: "Demo" } as const;
const STATE: Record<string, string> = { finished: "Complete", stopped: "Stopped early", failed: "Failed", running: "Running", starting: "Starting", stopping: "Stopping" };
const MAX = 500 * 1024 * 1024;

export default function Recordings() {
  const { status, stats } = useLive();
  const [sending, setSending] = useState<File | null>(null);
  const [over, setOver] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  const s = status?.session;
  const busy = status?.busy ?? false;
  const history = useAsync(() => api.sessions(), [s?.id, s?.state]);

  const send = async (file: File | undefined) => {
    if (!file) return;
    setError(null);
    if (!/\.(pcap|pcapng|cap)$/i.test(file.name)) return setError(`“${file.name}” is not a capture. Choose a .pcap or .pcapng file.`);
    if (file.size > MAX) return setError(`This file is ${fmtBytes(file.size)}. The limit is 500 MB.`);
    setSending(file);
    try {
      await api.uploadPcap(file);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSending(null);
    }
  };

  const reading = busy && s?.kind !== "live" && s?.kind !== "lab";
  return (
    <>
      <PageHead title="Recordings">Open a capture from Wireshark or tcpdump. Its packets go through exactly the same steps as live traffic.</PageHead>
      <div className="page">
      <div className="panel">

      <label htmlFor="pcap"
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); if (!busy && !sending) void send(e.dataTransfer.files[0]); }}
        className={clsx("block rounded-2xl border-2 border-dashed border-line-strong bg-sunk px-6 py-14 text-center text-ink outline-offset-4 focus-within:outline-2 focus-within:outline-traffic",
          over && "border-traffic bg-sky", busy || sending ? "cursor-default" : "cursor-pointer hover:border-traffic")}>
        <input id="pcap" type="file" accept=".pcap,.pcapng,.cap" className="sr-only" disabled={busy || !!sending}
          onChange={(e) => { void send(e.target.files?.[0]); e.target.value = ""; }} />
        {sending || reading ? (
          <div className="mx-auto max-w-[420px]">
            <p className="mb-4 flex items-center justify-center gap-3 font-display text-[22px]">
              <Loader2 className="size-5 animate-spin" />{sending ? `Uploading ${sending.name}` : `Reading ${s?.source}`}
            </p>
            {reading && s?.progress != null && <Progress value={s.progress} />}
            {reading && <p className="mt-3 text-ink-2">{fmtInt(stats?.packets ?? 0)} packets, {fmtInt(stats?.flows ?? 0)} conversations so far</p>}
          </div>
        ) : busy ? (
          <div>
            <p className="font-display text-[20px]">{s?.kind === "lab" ? "The attack lab is running." : "Live watching is on."} Only one analysis runs at a time.</p>
            <button type="button" className="btn btn-main mt-4" disabled={stopping}
              onClick={(e) => { e.preventDefault(); setStopping(true); api.stop().catch((x: Error) => setError(x.message)).finally(() => setStopping(false)); }}>
              {stopping ? <Loader2 className="size-4 animate-spin" /> : <Square className="size-3 fill-current" />}
              Stop {s?.kind === "lab" ? "the lab" : "watching"} and open a recording
            </button>
          </div>
        ) : (
          <>
            <FileUp className="mx-auto mb-4 size-8 text-ink-3" aria-hidden />
            <p className="font-display text-[26px]">{over ? "Drop it here" : "Drop a capture file here, or choose one"}</p>
            <p className="mt-2 text-ink-2">.pcap or .pcapng, up to 500 MB. It stays on this computer and is deleted after reading.</p>
          </>
        )}
      </label>
      <div className="mt-4 empty:hidden"><ErrorNote message={error ?? (s?.state === "failed" ? s.error : null)} /></div>
      </div>

      <Section title="Past sessions" icon={<History />} tone="indigo" note="Alerts are kept between restarts. Conversations are kept only for the latest session.">
        <ErrorNote message={history.error} />
        {history.data?.length === 0 && <p className="text-ink-2">Nothing analysed yet.</p>}
        {!!history.data?.length && (
          <div className="overflow-x-auto">
            <table className="grid-table min-w-[820px]">
              <thead><tr><th>Started</th><th>Source</th><th>Type</th><th>Result</th><th className="num">Took</th><th className="num">Packets</th><th className="num">Conversations</th><th className="num">Alerts</th></tr></thead>
              <tbody>{history.data.map((h) => <Row key={h.id} h={h} />)}</tbody>
            </table>
          </div>
        )}
      </Section>
      </div>
    </>
  );
}

function Row({ h }: { h: PastSession }) {
  const running = ["starting", "running", "stopping"].includes(h.state);
  return (
    <tr>
      <td className="whitespace-nowrap tabular-nums">{fmtTime(h.started, true)}</td>
      <td className="max-w-[260px] truncate" title={h.source}>{h.source}</td>
      <td className="text-ink-2">{KIND[h.kind]}</td>
      <td className={h.state === "failed" ? "text-attack-text" : "text-ink-2"} title={h.error ?? undefined}>{h.state === "stopped" && (h.kind === "live" || h.kind === "lab") ? "Complete" : STATE[h.state]}</td>
      <td className="num">{h.ended ? fmtDuration(h.ended - h.started) : "–"}</td>
      <td className="num">{running ? "–" : fmtInt(h.packets)}</td>
      <td className="num">{running ? "–" : fmtInt(h.flows)}</td>
      <td className="num">
        {h.alerts ? <Link className="font-medium text-attack-text underline underline-offset-4" to={`/alerts?session=${h.id}`}>{fmtInt(h.alerts)}</Link> : running ? "–" : "0"}
      </td>
    </tr>
  );
}
