import { ArrowRight, Layers, Loader2, Network, Radar, ShieldAlert } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import FlowMap, { MapKey } from "../components/FlowMap";
import { useStart } from "../components/Layout";
import Timeline from "../components/Timeline";
import TrafficChart from "../components/TrafficChart";
import { Bars, bySeverity, ErrorNote, PageHead, Section, SeverityMark, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { endpoint, fmtBits, fmtBytes, fmtCompact, fmtDuration, fmtInt, fmtTime, SERVICES } from "../lib/format";
import { useAsync, useCountUp, useDebounced } from "../lib/hooks";
import { attackName } from "../lib/knowledge";
import { useLive } from "../lib/live";
import type { Alert, Session, Stats } from "../lib/types";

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
  if (!status) return <Loading />;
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
      <PageHead large title={headline(session, stats, busy)}
        action={alerts.length > 0 && <Link to="/alerts" className="btn btn-main">Review {alerts.length === 1 ? "the alert" : "the alerts"}<ArrowRight className="size-4" /></Link>}>
        {session.error ?? (
          <>
            {source}. {fmtInt(stats?.alerts ?? 0)} {stats?.alerts === 1 ? "alert" : "alerts"} in {fmtInt(stats?.flows ?? 0)} conversations
            {stats?.span_s ? ` over ${fmtDuration(stats.span_s)}` : ""}.
            {victim && <> Most targeted: <span className="ip text-ink">{victim}</span>.</>}
          </>
        )}
      </PageHead>
      <div className="page">
        <dl className="panel grid grid-cols-2 gap-y-5 py-5! lg:grid-cols-4 lg:divide-x lg:divide-line">
          <Stat label="Packets" value={stats?.packets ?? 0} show={fmtCompact} />
          <Stat label="Data" value={stats?.ip_bytes ?? 0} show={fmtBytes} />
          <Stat label="Average speed" value={stats?.bits_per_s ?? 0} show={fmtBits} />
          <Stat label="Hosts seen" value={graph?.hosts ?? 0} show={fmtCompact} />
        </dl>
        <Section title="Who is talking to whom" icon={<Network />} note="Each band is a group of conversations. Wider means more data. Select a host to see its traffic."
          action={<MapKey />}>
          {graph?.links.length
            ? <FlowMap links={graph.links} live={busy} onPick={(ip) => navigate(`/traffic?ip=${encodeURIComponent(ip)}`)} />
            : graph === null ? <Skeleton className="h-[300px] w-full" />
            : <p className="grid h-[300px] place-items-center text-ink-2">{busy ? "The map appears when the first conversations end." : "Nothing to map."}</p>}
        </Section>
        {alerts.length > 0 && stats?.first_ts != null && (
          <Timeline alerts={alerts} live={busy} start={stats.first_ts}
            end={Math.max(stats.last_ts ?? stats.first_ts, ...alerts.map((a) => a.time))} />
        )}

      {stats && stats.flows > 0 && (
        <>
          <div className="grid gap-6 lg:grid-cols-[minmax(0,8fr)_minmax(0,5fr)]">
            <TrafficChart stats={stats} />
            <Section title="Most serious alerts" icon={<ShieldAlert />} tone="pink" action={alerts.length > 0 && <Link to="/alerts" className="text-[14px] text-traffic underline-offset-4 hover:underline">All alerts</Link>}>
              {alerts.length === 0 ? <p className="text-ink-2">None in this session.</p> : (
                <ul className="-my-2">
                  {[...alerts].sort(bySeverity).slice(0, 4).map((a) => (
                    <li key={a.id} className="border-b border-line last:border-b-0">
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
          <Breakdown stats={stats} alerts={alerts} onPick={(ip) => navigate(`/traffic?ip=${encodeURIComponent(ip)}`)} />
        </>
      )}
      </div>
    </>
  );
}

/** One headline number that glides to each new value. */
function Stat({ label, value, show }: { label: string; value: number; show: (n: number) => string }) {
  const shown = useCountUp(value);
  return (
    <div className="min-w-0 lg:px-6 lg:first:pl-0">
      <dt className="text-[13.5px] text-ink-2">{label}</dt>
      <dd className="mt-0.5 text-[26px] leading-tight font-semibold whitespace-nowrap tabular-nums">{show(shown)}</dd>
    </div>
  );
}

const plural = (n: number, one: string, many: string) => `${fmtInt(n)} ${n === 1 ? one : many}`;

/** The session in three columns: what was found, who sent most, which services were used.
 *  One panel with hairlines between the columns, so short lists leave no empty boxes. */
function Breakdown({ stats, alerts, onPick }: { stats: Stats; alerts: Alert[]; onPick: (ip: string) => void }) {
  // attackers: sources named in this session's alerts, with the attack they are blamed for
  const blamed = new Map<string, string>();
  for (const a of alerts) if (a.src_ip && !blamed.has(a.src_ip)) blamed.set(a.src_ip, attackName(a.label).toLowerCase());
  const top = stats.sources.slice(0, 5);
  const extra = stats.sources.slice(5).filter((x) => blamed.has(x.ip)).slice(0, 2);   // an attacker below the top 5 still gets a row

  return (
    <section className="panel">
      <h2 className="mb-5">Breakdown of this session</h2>
      <div className="grid gap-x-8 gap-y-8 lg:grid-cols-3 lg:gap-x-0 lg:divide-x lg:divide-line">
        <Column title="What the detectors found"><Findings stats={stats} alerts={alerts} /></Column>
        <Column title="Busiest senders">
          <Bars labelWidth="minmax(0,46%)" max={top[0]?.bytes} rows={[...top, ...extra].map((x) => ({
            key: x.ip, label: <span className="ip">{x.ip}</span>, tag: blamed.get(x.ip), attack: blamed.has(x.ip),
            value: x.bytes, text: fmtBytes(x.bytes), onClick: () => onPick(x.ip),
          }))} />
        </Column>
        <Column title="Services"><Services stats={stats} /></Column>
      </div>
    </section>
  );
}

function Column({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="min-w-0 lg:px-7 lg:first:pl-0 lg:last:pr-0">
      <h3 className="mb-2 text-[14px] font-medium text-ink-2">{title}</h3>
      {children}
    </div>
  );
}

/** Attacks first, in one sentence, then one bar for how all conversations were judged. Scans and
 *  floods only show up in the rules' counts, so both detectors are reported together here. */
function Findings({ stats, alerts }: { stats: Stats; alerts: Alert[] }) {
  const byRules = alerts.filter((a) => a.detector === "correlator")
    .reduce<Record<string, number>>((m, a) => ({ ...m, [a.label]: (m[a.label] ?? 0) + 1 }), {});
  const byTrap = alerts.filter((a) => a.detector === "honeypot").length;
  const flagged = Object.entries(stats.flow_labels).filter(([k]) => !["Benign", "Unscored"].includes(k)).sort((a, b) => b[1] - a[1]);
  const normal = stats.flow_labels.Benign ?? 0, unscored = stats.flow_labels.Unscored ?? 0;
  const flaggedN = flagged.reduce((t, [, n]) => t + n, 0);
  const total = Math.max(1, normal + unscored + flaggedN);
  const found = [
    ...(byTrap ? [{ k: "Honeypot", name: attackName("Honeypot"), how: `trap, ${plural(byTrap, "alert", "alerts")}` }] : []),
    ...Object.entries(byRules).map(([k, n]) => ({ k, name: attackName(k), how: `rules, ${plural(n, "alert", "alerts")}` })),
    ...flagged.map(([k, n]) => ({ k, name: attackName(k), how: `models, ${plural(n, "conversation", "conversations")}` })),
  ];
  return (
    <div>
      {found.length ? (
        <ul className="divide-y divide-line">
          {found.map((f) => (
            <li key={`${f.k}-${f.how}`} className="flex items-baseline justify-between gap-4 py-2.5 text-[14px]">
              <span className="font-medium text-attack-text">{f.name}</span>
              <span className="text-right text-ink-2">{f.how}</span>
            </li>
          ))}
        </ul>
      ) : <p className="py-2.5 text-[14px] text-ink-2">Nothing suspicious.</p>}

      <div className="mt-4 flex h-1.5 overflow-hidden rounded-full bg-sunk" role="img"
        aria-label={`${fmtInt(normal)} normal, ${fmtInt(unscored)} too short to score, ${fmtInt(flaggedN)} flagged by the models`}>
        <span className="bg-traffic/75" style={{ width: `${(normal / total) * 100}%` }} />
        <span className="bg-line-strong" style={{ width: `${(unscored / total) * 100}%` }} />
        <span className="bg-attack" style={{ width: `${(flaggedN / total) * 100}%` }} />
      </div>
      <p className="mt-2 text-[13px] leading-relaxed text-ink-2">
        Of {fmtInt(total)} conversations the models judged <span className="text-ink">{fmtInt(normal)} normal</span>
        {flaggedN > 0 && <>, <span className="text-attack-text">{fmtInt(flaggedN)} suspicious</span></>}
        {unscored > 0 && <>; {fmtInt(unscored)} were single packets, too short to score, so only the rules saw them</>}.
      </p>
    </div>
  );
}

/** Ports in use. A scan touches dozens of ports once each; those become one closing line instead
 *  of crowding out the real services. */
function Services({ stats }: { stats: Stats }) {
  const oneOff = stats.one_off_ports ?? 0;
  const probing = oneOff >= 5;
  const rows = (probing ? stats.ports.filter((p) => p.flows > 2) : stats.ports).slice(0, 5);
  return (
    <>
      {rows.length > 0 && <Bars labelWidth="minmax(0,46%)" rows={rows.map((p) => ({
        key: p.service, label: serviceName(p.service), value: p.flows, text: fmtInt(p.flows),
      }))} />}
      {probing
        ? <p className="border-t border-line py-2.5 text-[14px] text-attack-text">{fmtInt(oneOff)} other ports, 1–2 conversations each: the pattern a port scan leaves</p>
        : <p className="mt-2 text-[13px] text-ink-2">Conversations per destination port.</p>}
    </>
  );
}

/** While the first answer from the server is on its way: the page's shape, shimmering. */
function Loading() {
  return (
    <>
      <PageHead large title="Overview" />
      <div className="page" aria-busy="true" aria-label="Loading">
        <div className="panel grid grid-cols-2 gap-6 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => <div key={i} className="space-y-2"><Skeleton className="h-3.5 w-16" /><Skeleton className="h-7 w-24" /></div>)}
        </div>
        <div className="panel space-y-4"><Skeleton className="h-6 w-56" /><Skeleton className="h-[300px] w-full" /></div>
      </div>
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
      <PageHead large title="See the attack inside the traffic">
        FlowSentinel groups packets into conversations, scores each one with two machine-learning models, and shows you why it raised an alert.
      </PageHead>
      <div className="page">
        <section className="panel relative overflow-hidden">
          <Ribbons />
          <div className="relative flex min-h-[320px] flex-col justify-center sm:px-4">
            <h2 className="max-w-[18ch] text-[32px] leading-[1.1] tracking-[-0.02em] sm:text-[40px]">Start with the demo, or use your own traffic</h2>
            <p className="mt-4 max-w-[46ch] text-[16px] text-ink-2">The demo is a made-up recording with a port scan and a SYN flood. Nothing is sent on your network.</p>
            <div className="mt-7 flex flex-wrap gap-3">
              <button className="btn btn-main h-12 px-6" onClick={demo} disabled={busy}>{busy && <Loader2 className="size-4 animate-spin" />}Run the demo</button>
              <button className="btn btn-line h-12 px-6" onClick={openStart}>Use my own traffic</button>
            </div>
            <div className="mt-4 max-w-[520px] empty:hidden"><ErrorNote message={error} /></div>
          </div>
        </section>
        <div className="grid gap-6 md:grid-cols-3">
          {([
            ["Known attacks", "XGBoost learned normal traffic and six kinds of attack, from port scans to botnets, on 1.7 million labelled flows.", <ShieldAlert />, "pink"],
            ["Unfamiliar traffic", "An autoencoder learned only what normal looks like, and flags flows it cannot reproduce.", <Radar />, "amber"],
            ["Patterns across flows", "Scans and SYN floods look harmless one packet at a time. Rules over ten-second windows catch them.", <Layers />, "aqua"],
          ] as const).map(([t, d, icon, tone]) => <Section key={t} title={t} icon={icon} tone={tone}><p className="text-ink-2">{d}</p></Section>)}
        </div>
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
