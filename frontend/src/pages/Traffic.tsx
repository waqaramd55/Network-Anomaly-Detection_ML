import { ArrowLeftRight, ChevronLeft, ChevronRight, Download, X } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import FlowDrawer from "../components/FlowDrawer";
import { useStart } from "../components/Layout";
import TrafficChart from "../components/TrafficChart";
import { Empty, ErrorNote, PageHead, Section, SeverityMark } from "../components/ui";
import { api, type FlowQuery } from "../lib/api";
import { endpoint, fmtBytes, fmtDuration, fmtInt, fmtTime, SERVICES } from "../lib/format";
import { download, toCsv, useAsync, useDebounced } from "../lib/hooks";
import { attackName } from "../lib/knowledge";
import { useLive } from "../lib/live";

const PAGE = 25;

export default function Traffic() {
  const { stats, status } = useLive();
  const start = useStart();
  const [params, setParams] = useSearchParams();
  const [open, setOpen] = useState<number | null>(null);
  const [page, setPage] = useState(0);
  const ip = params.get("ip") ?? "", protocol = params.get("protocol") ?? "", label = params.get("label") ?? "";

  // filters live in the URL, so a filtered view survives a refresh and can be shared
  const set = (k: string, v: string) => {
    setPage(0);
    setParams((p) => {
      if (v) p.set(k, v);
      else p.delete(k);
      return p;
    }, { replace: true });
  };

  const typed = useDebounced(ip);
  const version = useDebounced(`${status?.session?.id}:${status?.session?.state}:${stats?.flows ?? 0}`, status?.busy ? 1000 : 100);
  const q: FlowQuery = {
    ip: typed.trim() || undefined, protocol: (protocol || undefined) as FlowQuery["protocol"],
    label: label && label !== "alerts" ? label : undefined, alerts_only: label === "alerts" || undefined,
  };
  const { data, error } = useAsync(() => api.flows({ ...q, limit: PAGE, offset: page * PAGE }), [typed, protocol, label, page, version]);

  const save = async () => {
    const all = await api.flows({ ...q, limit: 1000 });
    download("flows.csv", toCsv(all.items.map(({ verdict, tcp_flags, ...f }) => ({
      ...f, tcp_flags, label: verdict.label, severity: verdict.severity, confidence: verdict.confidence, anomaly_score: verdict.anomaly_score,
    }))));
  };

  if (!stats?.flows) {
    return (
      <>
        <PageHead title="Traffic">Every conversation between two hosts, and what the models made of it.</PageHead>
        <div className="page"><div className="panel"><Empty title={status?.busy ? "Waiting for the first conversation to end" : "No traffic to show yet"}
          action={!status?.busy && <button className="btn btn-main" onClick={start}>Start an analysis</button>}>
          A conversation is listed once it closes or goes quiet.
        </Empty></div></div>
      </>
    );
  }

  const total = data?.total ?? 0;
  const filtered = !!(ip || protocol || label);
  return (
    <>
    <PageHead title="Traffic">Every conversation between two hosts, and what the models made of it. Select one to see its measurements.</PageHead>
    <div className="page">
      <TrafficChart stats={stats} height={220} />

      <Section title={`${fmtInt(total)} ${filtered ? "matching " : ""}conversations`} icon={<ArrowLeftRight />} tone="aqua"
        action={<button className="btn btn-line" onClick={() => void save()} disabled={!total}><Download className="size-4" />Save as CSV</button>}>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <input id="ip" className="field ip w-full sm:w-64" placeholder="Filter by IP address" value={ip} onChange={(e) => set("ip", e.target.value)} aria-label="Filter by IP address" />
          <select id="protocol" className="field" value={protocol} onChange={(e) => set("protocol", e.target.value)} aria-label="Protocol">
            <option value="">TCP and UDP</option><option>TCP</option><option>UDP</option>
          </select>
          <select id="label" className="field" value={label} onChange={(e) => set("label", e.target.value)} aria-label="Verdict">
            <option value="">All verdicts</option>
            <option value="alerts">Flagged only</option>
            {Object.keys(stats.flow_labels).map((l) => <option key={l} value={l}>{attackName(l)}</option>)}
          </select>
          {filtered && <button className="btn px-3 text-ink-2 hover:text-ink" onClick={() => { setPage(0); setParams({}, { replace: true }); }}><X className="size-4" />Clear</button>}
        </div>
        <ErrorNote message={error} />
        {data && total === 0 ? (
          <p className="rounded-xl bg-sunk px-6 py-8 text-ink-2">
            {label === "alerts"
              ? "No single conversation was flagged. Alerts from scans and floods come from patterns across many conversations: see the Alerts page."
              : "Nothing matches these filters. Addresses must be complete, such as 192.168.1.10."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="grid-table min-w-[860px]">
              <thead>
                <tr><th>Ended</th><th>From</th><th>To</th><th>Service</th><th className="num">Packets</th><th className="num">Content</th><th className="num">Lasted</th><th>Verdict</th></tr>
              </thead>
              <tbody>
                {data?.items.map((f) => (
                  <tr key={f.id} className="cursor-pointer hover:bg-sunk" onClick={() => setOpen(f.id)}>
                    <td className="text-ink-2 tabular-nums">
                      <button aria-label={`Open flow ${f.id}`} onClick={(e) => { e.stopPropagation(); setOpen(f.id); }}>{fmtTime(f.end)}</button>
                    </td>
                    <td className="ip">{endpoint(f.src_ip, f.src_port)}</td>
                    <td className="ip">{endpoint(f.dst_ip, f.dst_port)}</td>
                    <td className="text-ink-2">{SERVICES[f.dst_port] ?? f.protocol}</td>
                    <td className="num">{fmtInt(f.packets_fwd + f.packets_bwd)}</td>
                    <td className="num">{fmtBytes(f.payload_bytes)}</td>
                    <td className="num">{fmtDuration(f.duration_s)}</td>
                    <td className="whitespace-nowrap">
                      {f.verdict.is_alert
                        ? <span className="flex items-center gap-3 font-medium">{attackName(f.verdict.label)}<SeverityMark severity={f.verdict.severity} /></span>
                        : <span className="text-ink-2">{f.verdict.label === "Benign" ? "Normal" : "Not scored"}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {total > PAGE && (
          <div className="mt-4 flex items-center justify-between gap-4 text-[14px] text-ink-2">
            <span>{fmtInt(page * PAGE + 1)} to {fmtInt(Math.min(total, (page + 1) * PAGE))} of {fmtInt(total)}</span>
            <span className="flex gap-2">
              <button className="btn btn-line w-10 px-0" disabled={page === 0} onClick={() => setPage(page - 1)} aria-label="Previous page"><ChevronLeft className="size-4" /></button>
              <button className="btn btn-line w-10 px-0" disabled={(page + 1) * PAGE >= total} onClick={() => setPage(page + 1)} aria-label="Next page"><ChevronRight className="size-4" /></button>
            </span>
          </div>
        )}
      </Section>
      {open !== null && <FlowDrawer id={open} onClose={() => setOpen(null)} />}
    </div>
    </>
  );
}
