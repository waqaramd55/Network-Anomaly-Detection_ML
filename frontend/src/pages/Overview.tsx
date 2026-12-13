import { ArrowRight, Loader2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import FlowMap from "../components/FlowMap";
import { useStart } from "../components/Layout";
import TrafficChart from "../components/TrafficChart";
import { Bars, bySeverity, ErrorNote, Section, SeverityMark } from "../components/ui";
import { api } from "../lib/api";
import { endpoint, fmtBits, fmtBytes, fmtCompact, fmtDuration, fmtInt, fmtTime, SERVICES } from "../lib/format";
import { useAsync, useDebounced } from "../lib/hooks";
import { attackName } from "../lib/knowledge";
import { useLive } from "../lib/live";
import type { Session, Stats } from "../lib/types";

const list = (xs: string[]) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
// Sentence case that leaves DoS, DDoS and SYN as they are written.
const sentence = (s: string) => {
  const t = s.replace(/\b[A-Z][a-z]+\b/g, w => w.toLowerCase());
  return t.charAt(0).toUpperCase() + t.slice(1);
};

/** The finding, as a headline. */
function headline(session: Session, stats: Stats | null, busy: boolean): string {
  if (session.state === "failed") return "The analysis could not finish";
  const labels = Object.entries(stats?.alert_labels ?? {}).sort((a, b) => b[1] - a[1]).map(([l]) => l);
  const attacks = labels.filter((l) => l !== "Unknown anomaly");
  if (attacks.length > 3) return `${attacks.length} kinds of attack detected`;
  if (attacks.length) return sentence(`${list(attacks.map(attackName))} detected`);
  if (labels.length) return "Some unusual traffic, no known attack";
  if (busy) return stats?.flows ? "All clear so far" : "Listening for traffic";
  return stats?.flows ? "No attacks found" : "No traffic was recorded";
}

export default function Overview() {
  const { status, stats, alerts } = useLive();
  const session = status?.session ?? null;
  if (!status) return <div className="min-h-[60vh] bg-sky" />;
  if (!session) return <Welcome />;
  return <Result session={session} stats={stats} busy={status.busy} alerts={alerts} />;
}

function Result({ session, stats, busy, alerts }: {
  session: Session; stats: Stats | null; busy: boolean; alerts: ReturnType<typeof useLive>["alerts"];
}) {
  const navigate = useNavigate();
  const version = useDebounced(`${session.id}:${session.state}:${stats?.flows ?? 0}`, busy ? 800 : 100);
  const graph = useAsync(() => api.graph(), [version]).data;
  const source = session.kind === "live" ? `Live on ${session.source}` : session.kind === "demo" ? "Demo recording" : session.kind === "lab" ? "Attack lab, inside this computer" : session.source;
  const targets = alerts.reduce<Record<string, number>>((m, a) => (a.dst_ip ? { ...m, [a.dst_ip]: (m[a.dst_ip] ?? 0) + 1 } : m), {});
  const victim = Object.entries(targets).sort((a, b) => b[1] - a[1])[0]?.[0];

  return (
    <>
      <section className="bg-sky">
        <div className="wrap grid items-center gap-x-10 gap-y-8 pt-6 pb-10 lg:grid-cols-[minmax(0,5fr)_minmax(0,8fr)]">
          <div className="min-w-0">
            <h1 className="text-[clamp(34px,3.6vw,52px)] leading-[1.04] tracking-[-0.025em]">{headline(session, stats, busy)}</h1>
            <p className="mt-4 max-w-[44ch] text-[17px] text-ink-2">
              {session.error ?? (
                <>
                  {source}. {fmtInt(stats?.alerts ?? 0)} {stats?.alerts === 1 ? "alert" : "alerts"} in {fmtInt(stats?.flows ?? 0)} conversations
                  {stats?.span_s ? ` over ${fmtDuration(stats.span_s)}` : ""}.
                  {victim && <> Most targeted: <span className="ip text-ink">{victim}</span>.</>}
                </>
              )}
            </p>
            <dl className="mt-7 grid max-w-[420px] grid-cols-2 gap-x-8 gap-y-5">
              {([
                ["Packets", fmtCompact(stats?.packets ?? 0)],
                ["Data", fmtBytes(stats?.ip_bytes ?? 0)],
                ["Average speed", fmtBits(stats?.bits_per_s ?? 0)],
                ["Hosts seen", fmtCompact(graph?.hosts ?? 0)],
              ] as const).map(([k, v]) => (
                <div key={k} className="flex flex-col-reverse">
                  <dt className="text-[14px] text-ink-2">{k}</dt>
                  <dd className="font-display text-[22px] leading-tight whitespace-nowrap sm:text-[26px] font-medium tabular-nums">{v}</dd>
                </div>
              ))}
            </dl>
            {alerts.length > 0 && (
              <Link to="/alerts" className="btn btn-main mt-8">Review {alerts.length === 1 ? "the alert" : "the alerts"}<ArrowRight className="size-4" /></Link>
            )}
          </div>
          <div className="min-w-0">
            {graph?.links.length
              ? <FlowMap links={graph.links} live={busy} onPick={(ip) => navigate(`/traffic?ip=${encodeURIComponent(ip)}`)} />
              : <p className="grid h-[300px] place-items-center text-ink-2">{busy ? "The map appears when the first conversations end." : "Nothing to map."}</p>}
          </div>
        </div>
      </section>

      {stats && stats.flows > 0 && (
        <div className="wrap space-y-14 py-12">
          <div className="grid gap-x-14 gap-y-12 lg:grid-cols-[minmax(0,8fr)_minmax(0,5fr)]">
            <TrafficChart stats={stats} />
            <Section title="Most serious alerts" action={alerts.length > 0 && <Link to="/alerts" className="text-[14px] text-traffic underline-offset-4 hover:underline">All alerts</Link>}>
              {alerts.length === 0 ? <p className="text-ink-2">None in this session.</p> : (
                <ul className="border-t border-line">
                  {[...alerts].sort(bySeverity).slice(0, 4).map((a) => (
                    <li key={a.id} className="border-b border-line">
                      <Link to={`/alerts?id=${a.id}`} className="-mx-3 block rounded-md px-3 py-3 hover:bg-sunk">
                        <span className="flex items-center justify-between gap-4">
                          <span className="font-medium">{attackName(a.label)}</span><SeverityMark severity={a.severity} />
                        </span>
                        <span className="mt-0.5 block truncate text-[14px] text-ink-2">
                          <span className="ip">{endpoint(a.src_ip, a.src_port).replace("*", "many sources")}</span> to <span className="ip">{endpoint(a.dst_ip, a.dst_port).replace("*", "many hosts")}</span>, {fmtTime(a.time)}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          </div>
          <div className="grid gap-x-14 gap-y-12 md:grid-cols-3">
            <Section title="What the models decided">
              <Bars labelWidth="44%" rows={Object.entries(stats.flow_labels).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({
                key: k, label: attackName(k), value: n, text: fmtInt(n), attack: !["Benign", "Unscored"].includes(k),
              }))} />
              {stats.flow_labels.Unscored > 0 && (
                <p className="mt-3 text-[14px] text-ink-2">Not scored: single packets with no duration. The cross-flow rules check those.</p>
              )}
            </Section>
            <Section title="Busiest senders">
              <Bars labelWidth="48%" rows={stats.sources.slice(0, 6).map((s) => ({
                key: s.ip, label: <span className="ip">{s.ip}</span>, value: s.bytes, text: fmtBytes(s.bytes),
                onClick: () => navigate(`/traffic?ip=${encodeURIComponent(s.ip)}`),
              }))} />
            </Section>
            <Section title="Services used">
              <Bars labelWidth="44%" rows={stats.ports.slice(0, 6).map((p) => ({
                key: p.service, label: serviceName(p.service), value: p.flows, text: `${fmtInt(p.flows)}`,
              }))} />
              <p className="mt-3 text-[14px] text-ink-2">Number of conversations per destination port.</p>
            </Section>
          </div>
        </div>
      )}
    </>
  );
}

export function serviceName(s: string): string {
  const [proto, port] = s.split("/");
  return SERVICES[Number(port)] ? `${SERVICES[Number(port)]} (${port})` : `${proto} ${port}`;
}

function Welcome() {
  const openStart = useStart();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const demo = () => {
    setBusy(true);
    setError(null);
    api.startDemo().catch((e: Error) => setError(e.message)).finally(() => setBusy(false));
  };
  return (
    <>
      <section className="relative overflow-hidden bg-sky">
        <Ribbons />
        <div className="wrap relative flex min-h-[min(620px,72vh)] flex-col justify-center py-16">
          <h1 className="max-w-[13ch] text-[clamp(42px,6vw,76px)] leading-[0.98] tracking-[-0.035em]">See the attack inside the traffic</h1>
          <p className="mt-6 max-w-[46ch] text-[18px] text-ink-2">
            FlowSentinel groups packets into conversations, scores each one with two machine-learning models, and shows you why it raised an alert.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <button className="btn btn-main h-12 px-6" onClick={demo} disabled={busy}>{busy && <Loader2 className="size-4 animate-spin" />}Run the demo</button>
            <button className="btn btn-line h-12 px-6" onClick={openStart}>Use my own traffic</button>
          </div>
          <div className="mt-4 max-w-[520px]"><ErrorNote message={error} /></div>
        </div>
      </section>
      <div className="wrap grid gap-x-14 gap-y-8 py-12 md:grid-cols-3">
        {[
          ["Known attacks", "XGBoost learned normal traffic and six kinds of attack, from port scans to botnets, on 1.7 million labelled flows."],
          ["Unfamiliar traffic", "An autoencoder learned only what normal looks like, and flags flows it cannot reproduce."],
          ["Patterns across flows", "Scans and SYN floods look harmless one packet at a time. Rules over ten-second windows catch them."],
        ].map(([t, d]) => <div key={t}><h2>{t}</h2><p className="mt-2 text-ink-2">{d}</p></div>)}
      </div>
    </>
  );
}

/** Opening picture: many calm streams towards one server, and one that does not belong. */
function Ribbons() {
  return (
    <svg viewBox="0 0 900 620" preserveAspectRatio="xMaxYMid slice" className="absolute inset-y-0 right-0 h-full [mask-image:linear-gradient(to_right,transparent_8%,black_45%)] w-full opacity-25 md:w-[66%] md:opacity-100" aria-hidden fill="none">
      {[[-40, 26, 0.5], [40, 10, 0.3], [105, 44, 0.36], [190, 14, 0.5], [250, 30, 0.24], [330, 8, 0.4], [400, 20, 0.3]].map(([y, w, o], i) => (
        <path key={y} d={`M${120 + i * 14} ${y}C470 ${y} 520 ${215 + i * 26} 900 ${215 + i * 26}`} stroke="var(--traffic)" strokeWidth={w} opacity={o} />
      ))}
      <path d="M60 640C430 640 480 300 900 300" stroke="var(--attack)" strokeWidth="34" />
      <path className="travel" d="M60 640C430 640 480 300 900 300" stroke="#fff" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}
