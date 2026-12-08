import clsx from "clsx";
import { Activity, ArrowRight, Gauge, Network, ShieldAlert, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import StartPanel from "../components/StartPanel";
import { Card, EmptyState, PageHeader, SEV_BG, SeverityBadge, StatTile } from "../components/ui";
import { endpoint, fmtBits, fmtBytes, fmtCompact, fmtDuration, fmtInt, fmtTime } from "../lib/format";
import { useLive } from "../lib/live";
import type { Severity } from "../lib/types";

const LABEL_COLOUR: Record<string, string> = {
  Benign: "bg-ok", Unscored: "bg-ink-3", "Unknown anomaly": "bg-sev-low",
};

export default function Overview() {
  const { stats, alerts, flows, status, flowsPerSecond } = useLive();
  const session = status?.session ?? null;
  const sev = stats?.severities;
  const labels = Object.entries(stats?.flow_labels ?? {}).sort((a, b) => b[1] - a[1]);
  const totalFlows = labels.reduce((n, [, c]) => n + c, 0);

  return (
    <>
      <PageHeader title="Overview"
        subtitle={session ? `Session #${session.id} · ${session.model} model · anomaly threshold ${session.threshold.toFixed(4)}`
          : "Start an analysis to see traffic, flows and alerts here."} />

      {!status?.busy && <div className="mb-6"><StartPanel /></div>}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile icon={Network} label="Packets analysed" value={fmtCompact(stats?.packets ?? 0)}
          sub={stats ? `${fmtBytes(stats.ip_bytes)} · TCP ${fmtCompact(stats.tcp_packets)} / UDP ${fmtCompact(stats.udp_packets)}` : undefined} />
        <StatTile icon={Activity} label="Flows classified" value={fmtCompact(stats?.flows ?? 0)}
          sub={status?.busy ? `${flowsPerSecond.toFixed(1)} flows/s now` : stats?.flows ? `over ${fmtDuration(stats.span_s)} of traffic` : undefined} />
        <StatTile icon={ShieldAlert} label="Alerts" value={fmtInt(stats?.alerts ?? 0)}
          tone={(stats?.alerts ?? 0) > 0 ? "critical" : "ok"}
          sub={sev ? `${sev.critical} critical · ${sev.high} high · ${sev.medium} medium · ${sev.low} low` : undefined} />
        <StatTile icon={Gauge} label="Average throughput" value={fmtBits(stats?.bits_per_s ?? 0)} tone="muted"
          sub={stats ? `${fmtInt(stats.packets_per_s)} packets/s` : undefined} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-3" title="Recent alerts" bodyClassName="p-0"
          action={<Link to="/alerts" className="flex items-center gap-1 text-xs text-accent hover:underline">All alerts <ArrowRight className="size-3" /></Link>}>
          {alerts.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No alerts">
              {session ? "Nothing suspicious detected in this session so far." : "Alerts appear here the moment they are raised."}
            </EmptyState>
          ) : (
            <ul className="divide-y divide-line">
              {alerts.slice(0, 7).map((a) => (
                <li key={a.id} className="slide-in flex items-start gap-3 px-4 py-3">
                  <span className={clsx("mt-1.5 size-2 shrink-0 rounded-full", SEV_BG[a.severity as Severity])} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold">{a.label}</span>
                      <SeverityBadge severity={a.severity} />
                      <span className="text-xs text-ink-3">{a.detector}</span>
                    </div>
                    <p className="mt-0.5 truncate text-[13px] text-ink-2">{a.description}</p>
                  </div>
                  <span className="mono shrink-0 text-ink-3">{fmtTime(a.time)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card className="xl:col-span-2" title="Flow verdicts">
          {totalFlows === 0 ? (
            <EmptyState icon={Activity} title="No flows yet" />
          ) : (
            <ul className="space-y-3">
              {labels.map(([label, n]) => (
                <li key={label}>
                  <div className="mb-1 flex justify-between text-[13px]">
                    <span className="font-medium">{label}</span>
                    <span className="text-ink-2 tabular-nums">{fmtInt(n)} <span className="text-ink-3">({((n / totalFlows) * 100).toFixed(1)}%)</span></span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-line">
                    <div className={clsx("h-full rounded-full", LABEL_COLOUR[label] ?? "bg-sev-critical")}
                      style={{ width: `${Math.max(1, (n / totalFlows) * 100)}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-4 text-xs leading-relaxed text-ink-3">
            <b className="text-ink-2">Unscored</b> flows had a single packet (zero duration, so no rates can be computed);
            they are still checked by the cross-flow correlator (scans, SYN floods).
          </p>
        </Card>
      </div>

      <Card className="mt-4" title="Latest flows" bodyClassName="p-0"
        action={<Link to="/traffic" className="flex items-center gap-1 text-xs text-accent hover:underline">Live traffic <ArrowRight className="size-3" /></Link>}>
        {flows.length === 0 ? (
          <EmptyState icon={Network} title="No flows yet">A flow ends with FIN/RST or after an idle timeout, then it is classified.</EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="text-xs text-ink-3">
                <tr className="border-b border-line">
                  {["Ended", "Proto", "Source", "Destination", "Packets", "Bytes", "Verdict"].map((h) => (
                    <th key={h} className="px-4 py-2 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {flows.slice(0, 10).map((f) => (
                  <tr key={f.id} className="hover:bg-panel-2/60">
                    <td className="mono px-4 py-2 text-ink-3">{fmtTime(f.end)}</td>
                    <td className="px-4 py-2 text-ink-2">{f.protocol}</td>
                    <td className="mono px-4 py-2">{endpoint(f.src_ip, f.src_port)}</td>
                    <td className="mono px-4 py-2">{endpoint(f.dst_ip, f.dst_port)}</td>
                    <td className="px-4 py-2 tabular-nums">{fmtInt(f.packets_fwd + f.packets_bwd)}</td>
                    <td className="px-4 py-2 tabular-nums">{fmtBytes(f.payload_bytes)}</td>
                    <td className="px-4 py-2">
                      {f.verdict.is_alert ? <SeverityBadge severity={f.verdict.severity} /> : null}{" "}
                      <span className={f.verdict.is_alert ? "font-medium" : "text-ink-3"}>{f.verdict.label}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
