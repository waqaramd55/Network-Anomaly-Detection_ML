import clsx from "clsx";
import { Brain, Check, Download, Filter, ListChecks, SearchCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Opinions, reasonKind, Reasons } from "../components/Explain";
import FlowDrawer from "../components/FlowDrawer";
import Pipeline from "../components/Pipeline";
import TrapLog from "../components/TrapLog";
import { useStart } from "../components/Layout";
import { bySeverity, Empty, ErrorNote, Facts, PageHead, Section, SeverityMark, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { endpoint, fmtInt, fmtPct, fmtTime, SERVICES } from "../lib/format";
import { download, toCsv, useAsync, useDebounced } from "../lib/hooks";
import { ATTACKS, attackName, DETECTOR } from "../lib/knowledge";
import { useLive } from "../lib/live";
import type { AlertStatus } from "../lib/types";

const STATUS: { value: AlertStatus; label: string }[] = [
  { value: "new", label: "New" },
  { value: "acknowledged", label: "Investigating" },
  { value: "resolved", label: "Resolved" },
  { value: "false_positive", label: "False alarm" },
];

export default function Alerts() {
  const { alerts: live, status, markAlertsSeen } = useLive();
  const start = useStart();
  const [params, setParams] = useSearchParams();
  const selected = Number(params.get("id")) || null;
  const currentId = status?.session?.id ?? null;
  const scope = params.get("session") ?? (currentId ? "current" : "all");
  const sessionId = scope === "all" ? undefined : scope === "current" ? currentId ?? undefined : Number(scope);
  const severity = params.get("severity") ?? "", state = params.get("status") ?? "";

  useEffect(() => markAlertsSeen(), [live.length, markAlertsSeen]);

  const set = (changes: Record<string, string>) => setParams((p) => {
    for (const [k, v] of Object.entries(changes)) {
      if (v) p.set(k, v);
      else p.delete(k);
    }
    return p;
  }, { replace: true });

  const version = useDebounced(`${currentId}:${status?.session?.state}:${live[0]?.id ?? 0}`, status?.busy ? 600 : 50);
  const { data, error, reload } = useAsync(
    () => api.alerts({ session_id: sessionId, severity: severity || undefined, status: (state || undefined) as AlertStatus | undefined, limit: 200 }),
    [sessionId, severity, state, version]);
  const items = [...(data?.items ?? [])].sort(bySeverity);
  const shown = selected ?? items[0]?.id ?? null;

  return (
    <>
      <PageHead title="Alerts"
        action={<button className="btn btn-line" disabled={!items.length}
          onClick={() => download("alerts.csv", toCsv(items as unknown as Record<string, unknown>[]))}><Download className="size-4" />Save as CSV</button>}>
        Each alert explains its evidence, so you can decide whether it is real.
      </PageHead>

      <div className="page">

      <div className="panel flex flex-wrap items-center gap-2 py-4!">
        <span className="mr-2 flex items-center gap-2 text-[14px] text-ink-2"><Filter className="size-4" aria-hidden />Show</span>
        <select id="scope" className="field" value={scope} onChange={(e) => set({ session: e.target.value, id: "" })} aria-label="Session">
          {currentId && <option value="current">This session</option>}
          <option value="all">All sessions</option>
          {!["current", "all"].includes(scope) && <option value={scope}>Session {scope}</option>}
        </select>
        <select id="severity" className="field" value={severity} onChange={(e) => set({ severity: e.target.value, id: "" })} aria-label="Severity">
          <option value="">Any severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
        </select>
        <select id="status" className="field" value={state} onChange={(e) => set({ status: e.target.value, id: "" })} aria-label="Status">
          <option value="">Any status</option>{STATUS.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </select>
      </div>
      <ErrorNote message={error} />

      {data && !items.length ? (
        <div className="panel"><Empty title={severity || state ? "No alerts match these filters" : "No alerts here"}
          action={!currentId && <button className="btn btn-main" onClick={start}>Start an analysis</button>}>
          {severity || state ? "Choose “Any severity” or “Any status” to see more." : "Alerts appear the moment an attack or unusual traffic is found."}
        </Empty></div>
      ) : (
        <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,4fr)_minmax(0,7fr)]">
          <ul className="panel max-h-[42vh] overflow-y-auto p-2! lg:sticky lg:top-[88px] lg:max-h-[calc(100vh-112px)]" aria-label="Alerts">
            {items.map((a) => (
              <li key={a.id} className={clsx("border-b border-line last:border-b-0", Date.now() / 1000 - a.time < 20 && a.status === "new" && "arrive")}>
                <button onClick={() => set({ id: String(a.id) })} aria-current={a.id === shown}
                  className={clsx("block w-full rounded-xl px-4 py-3.5 text-left", a.id === shown ? "bg-sky" : "hover:bg-sunk/60")}>
                  <span className="flex items-center justify-between gap-3">
                    <span className={clsx("font-medium", ["resolved", "false_positive"].includes(a.status) && "text-ink-2 line-through decoration-1")}>{attackName(a.label)}</span>
                    <SeverityMark severity={a.severity} />
                  </span>
                  <span className="mt-1 flex justify-between gap-3 text-[13.5px] text-ink-2">
                    <span className="ip truncate">{a.src_ip ?? "many sources"} → {a.dst_ip ?? "many hosts"}</span>
                    <span className="shrink-0">{a.status === "new" ? fmtTime(a.time) : STATUS.find((s) => s.value === a.status)?.label}</span>
                  </span>
                </button>
              </li>
            ))}
            {data && data.total > items.length && <li className="px-4 py-3 text-[14px] text-ink-2">Showing the latest {items.length} of {fmtInt(data.total)}.</li>}
          </ul>
          {shown !== null && <AlertDetail key={shown} id={shown} onChanged={() => void reload()} />}
        </div>
      )}
      </div>
    </>
  );
}

function AlertDetail({ id, onChanged }: { id: number; onChanged: () => void }) {
  const { upsertAlert, status } = useLive();
  const { data: a, error, reload } = useAsync(() => api.alert(id), [id]);
  const [failed, setFailed] = useState<string | null>(null);
  const [flow, setFlow] = useState<number | null>(null);
  // a honeypot alert is raised at the first connection; what the attacker types arrives after it
  const trap = a?.detector === "honeypot";
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!trap || !status?.busy) return;
    const t = window.setInterval(() => setTick((n) => n + 1), 2000);
    return () => window.clearInterval(t);
  }, [trap, status?.busy]);
  const lab = useAsync(() => (trap ? api.attacks() : Promise.resolve(null)), [trap, tick]);
  if (error) return <ErrorNote message={error} />;
  if (!a) return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading the alert">
      <div className="panel space-y-3"><Skeleton className="h-4 w-24" /><Skeleton className="h-9 w-64" /><Skeleton className="h-4 w-full" /><Skeleton className="h-4 w-4/5" /></div>
      <div className="panel"><Skeleton className="h-40 w-full" /></div>
    </div>
  );
  const info = ATTACKS[a.label];
  const ip = a.src_ip ?? a.dst_ip;
  const plain = a.detector === "correlator" || a.detector === "honeypot";     // evidence is facts, not model scores
  const trapped = (lab.data?.honeypot.sessions ?? [])
    .filter((s) => s.src_ip === a.src_ip && s.time >= a.time - 1 && s.time <= a.time + 600);

  const mark = async (status: AlertStatus) => {
    setFailed(null);
    try {
      upsertAlert(await api.setAlertStatus(id, status));
      await reload();
      onChanged();
    } catch (e) {
      setFailed((e as Error).message);
    }
  };

  return (
    <article className="min-w-0 space-y-6">
      <header className="panel">
        <SeverityMark severity={a.severity} />
        <h2 className="mt-2 text-[30px] tracking-[-0.015em]">{attackName(a.label)}</h2>
        {plain && <p className="mt-3 max-w-[68ch] text-[16px]">{a.description}.</p>}
        {info && <p className="mt-3 max-w-[68ch] text-[16px] text-ink-2">{info.what}</p>}
        <div role="radiogroup" aria-label="Status of this alert" className="mt-5 flex flex-wrap gap-2">
          {STATUS.map((s) => (
            <button key={s.value} role="radio" aria-checked={a.status === s.value} onClick={() => void mark(s.value)}
              className={clsx("btn h-9 px-4 text-[14px]", a.status === s.value ? "btn-main" : "btn-line")}>
              {a.status === s.value && <Check className="size-4" />}{s.label}
            </button>
          ))}
        </div>
        <div className="mt-3"><ErrorNote message={failed} /></div>
        <div className="mt-6 border-t border-line pt-5"><Facts items={[
        ["From", a.src_ip ? <span className="ip">{endpoint(a.src_ip, a.src_port)}</span> : "Many sources"],
        ["To", a.dst_ip ? <><span className="ip">{endpoint(a.dst_ip, a.dst_port)}</span>{a.dst_port && SERVICES[a.dst_port] ? ` (${SERVICES[a.dst_port]})` : ""}</> : "Many hosts"],
        ["Time", fmtTime(a.time, true)],
        ["Found by", DETECTOR[a.detector]],
        ...(a.confidence != null ? [["Confidence", fmtPct(a.confidence, 1)] as [string, string]] : []),
        ...(info?.mitre ? [["MITRE ATT&CK", `${info.mitre.id}, ${info.mitre.name}`] as [string, string]] : []),
        ]} /></div>
      </header>

      <Pipeline alert={a} />

      <Section title={plain ? "The evidence" : "Why it was flagged"} icon={<SearchCheck />} tone="pink">
        <Reasons reasons={a.reasons} kind={reasonKind(a.detector)} label={a.label} />
      </Section>
      {trap && !(lab.loading && !lab.data) && (
        <Section title="What they did on the trap"
          note={trapped.length ? `${trapped.length} ${trapped.length === 1 ? "connection" : "connections"} from ${a.src_ip}. In pink: what the attacker sent.` : undefined}>
          {trapped.length
            ? <TrapLog sessions={trapped} />
            : <p className="text-[14px] text-ink-2">The trap keeps its record only for the latest attack lab, and this alert is from an earlier one.</p>}
        </Section>
      )}
      {a.flow && <Section title="What each model said" icon={<Brain />} tone="indigo"><Opinions v={a.flow.verdict} /></Section>}

      {info && (
        <Section title="What to do" icon={<ListChecks />} tone="aqua">
          <ol className="max-w-[68ch] list-decimal space-y-1.5 pl-5 marker:text-ink-2">{info.steps.map((s) => <li key={s} className="pl-1">{s}</li>)}</ol>
        </Section>
      )}
      <div className="flex flex-wrap gap-2">
        {a.flow && <button className="btn btn-line" onClick={() => setFlow(a.flow_id)}>Open this conversation</button>}
        {ip && <Link className="btn btn-line" to={`/traffic?ip=${encodeURIComponent(ip)}`}>All traffic of {ip}</Link>}
      </div>
      {flow !== null && <FlowDrawer id={flow} onClose={() => setFlow(null)} />}
    </article>
  );
}
