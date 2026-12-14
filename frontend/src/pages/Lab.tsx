// The attack lab: launch a real attack against a victim inside this computer, and see whether it is caught.
import { Check, Crosshair, KeyRound, Lightbulb, Loader2, Network, Play, Radar, Server, ShieldCheck, Snail, Target, Users, Waves, X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import FlowMap, { MapKey } from "../components/FlowMap";
import { Chip, Empty, ErrorNote, PageHead, Section } from "../components/ui";
import { api } from "../lib/api";
import { fmtInt, fmtTime } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { attackName, DETECTOR } from "../lib/knowledge";
import { useLive } from "../lib/live";
import type { AttackName, AttackRun } from "../lib/types";

const ATTACKS: { id: AttackName; name: string; icon: ReactNode; text: string; takes: string }[] = [
  { id: "port_scan", name: "Port scan", icon: <Radar />, text: "Tries 200 ports on the victim to see which services answer.", takes: "2 seconds" },
  { id: "password_guessing", name: "Password guessing", icon: <KeyRound />, text: "Tries 72 common passwords on the victim’s login server.", takes: "5 seconds" },
  { id: "web_flood", name: "Web flood", icon: <Waves />, text: "Asks the web server for pages as fast as 30 clients can.", takes: "6 seconds" },
  { id: "slow_connections", name: "Slow connections", icon: <Snail />, text: "Opens 40 connections and never finishes a request, so the server keeps waiting.", takes: "15 seconds" },
];
const nameOf = (id: AttackName) => ATTACKS.find((a) => a.id === id)!.name;

export default function Lab() {
  const { status } = useLive();
  const navigate = useNavigate();
  const [tick, setTick] = useState(0);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const session = status?.session;
  const isLab = session?.kind === "lab";
  const on = isLab && (status?.busy ?? false);

  useEffect(() => {
    if (!on) return;
    const t = window.setInterval(() => setTick((n) => n + 1), 1000);
    return () => window.clearInterval(t);
  }, [on]);
  const key = `${session?.id}:${session?.state}:${tick}`;
  const lab = useAsync(() => api.attacks(), [key]).data;
  const graph = useAsync(() => (isLab ? api.graph() : Promise.resolve(null)), [key, isLab]).data;

  const act = async (what: string, call: () => Promise<unknown>) => {
    setPending(what);
    setError(null);
    try {
      await call();
      setTick((n) => n + 1);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setPending(null);
    }
  };

  const runs = lab?.runs ?? [];
  const decided = runs.filter((r) => r.state === "detected" || r.state === "missed");
  const caught = runs.filter((r) => r.state === "detected").length;
  const problem = status?.capture_problem;

  return (
    <>
          <PageHead title="Attack lab"
            action={!on && <button className="btn btn-main" disabled={pending !== null || status?.busy || !!problem} onClick={() => act("start", api.startLab)}>
                  {pending === "start" ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}{runs.length ? "Start a new lab" : "Start the lab"}
                </button>}>
            Launch a real attack and watch whether it is caught. All of it happens inside this computer, on addresses that start with 127. Nothing reaches the network.
          </PageHead>
      <div className="page">
        <Section title={graph?.links.length ? "Who is talking to whom" : "Who takes part"} icon={<Network />} action={!!graph?.links.length && <MapKey />}>
          <div className="mb-5 empty:hidden"><ErrorNote message={error ?? problem ?? (status?.busy && !isLab ? "Another analysis is running. Stop it first to start the lab." : null)} /></div>
          {graph?.links.length
            ? <FlowMap links={graph.links} height={320} live={on} onPick={(ip) => navigate(`/traffic?ip=${encodeURIComponent(ip)}`)} />
            : on ? <p className="grid h-[320px] place-items-center text-ink-2">Four users are starting to browse the victim’s web server…</p>
            : (
              <dl className="grid gap-x-10 gap-y-5 sm:grid-cols-3">
                {([["The victim", "127.0.0.10", "Runs a small web server and a login server.", <Server />, "indigo"],
                  ["Ordinary users", "127.0.0.21 to 24", "Load pages the whole time, so there is normal traffic to tell apart.", <Users />, "blue"],
                  ["The attacker", "127.0.0.61 and up", "Gets a new address for every attack, so each alert can be traced.", <Crosshair />, "pink"]] as const).map(([k, ip, t, icon, tone]) => (
                  <div key={k} className="flex gap-3.5"><Chip icon={icon} tone={tone} /><div><dt className="font-display text-[18px] font-medium">{k}</dt><dd className="mt-0.5"><span className="ip">{ip}</span><span className="mt-1 block text-ink-2">{t}</span></dd></div></div>
                ))}
              </dl>
            )}
        </Section>

      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="Choose an attack" icon={<Target />} tone="indigo" note={on ? undefined : "Start the lab first."}>
          <ul className="-my-4">
            {ATTACKS.map((a) => {
              const running = on && runs.some((r) => r.attack === a.id && r.ended === null);
              return (
                <li key={a.id} className="flex items-center gap-4 border-b border-line py-4 last:border-b-0">
                  <Chip icon={a.icon} tone="pink" />
                  <div className="min-w-0 flex-1">
                    <h3>{a.name}</h3>
                    <p className="text-[14px] text-ink-2">{a.text} Takes about {a.takes}.</p>
                  </div>
                  <button className="btn btn-line max-sm:w-10 max-sm:px-0" disabled={!on || running || pending !== null} onClick={() => act(a.id, () => api.launchAttack(a.id))} aria-label={`Launch: ${a.name}`}>
                    {running ? <Loader2 className="size-4 animate-spin" /> : <Crosshair className="size-4" />}<span className="max-sm:sr-only">{running ? "Running" : "Launch"}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </Section>

        <Section title="Was it caught?" icon={<ShieldCheck />} tone="aqua" note={lab && (runs.length > 0 || on)
          ? `${decided.length ? `${caught} of ${decided.length} attacks detected. ` : ""}${fmtInt(lab.visits)} ordinary page visits, ${fmtInt(lab.false_alarms)} false ${lab.false_alarms === 1 ? "alarm" : "alarms"}.`
          : undefined}>
          {runs.length === 0
            ? <Empty title="No attacks yet">Each attack you launch is listed here with the time it took to notice it, and which detector did.</Empty>
            : <ul className="-my-4" aria-live="polite">{runs.map((r) => <Run key={r.id} r={r} />)}</ul>}
        </Section>
      </div>

        <Section title="What real traffic taught us" icon={<Lightbulb />} tone="amber">
          <div className="grid gap-x-10 gap-y-4 lg:grid-cols-2">
          <p className="text-ink-2">
            The models judge one conversation at a time. One login attempt or one page request is perfectly normal, so on this real traffic they let most of them pass,
            although they recognise the same kinds of attack in the test dataset. What gives the attack away is repetition, and the rules count exactly that.
            Their limits were set by hand, partly after watching these four attacks, so this page shows that the system works. It does not measure its accuracy.
          </p>
          <p className="text-ink-2">
            About 1 in 300 ordinary visits is wrongly called an attack, when the page happens to be about 11.6 KB. In the training data, 83% of DoS flows
            received a reply of that size, because the same page was attacked every time. The model partly learned the size of one page.
          </p>
          </div>
        </Section>
      </div>
    </>
  );
}

function Run({ r }: { r: AttackRun }) {
  const first = r.detections[0];
  const by = [...new Set(r.detections.map((d) => DETECTOR[d.detector] ?? d.detector))].join(" and ");
  return (
    <li className="border-b border-line py-4 last:border-b-0">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
        <h3>{nameOf(r.attack)}</h3>
        {r.state === "detected" ? <p className="flex items-center gap-2 font-medium text-ok"><Check className="size-4" />Detected {first.after_s < 0.1 ? "at once" : `after ${first.after_s.toFixed(1)} s`}</p>
          : r.state === "missed" ? <p className="flex items-center gap-2 font-medium text-attack-text"><X className="size-4" />Not detected</p>
          : r.state === "stopped" ? <p className="text-ink-2">Stopped early</p>
          : <p className="flex items-center gap-2 text-ink-2"><Loader2 className="size-4 animate-spin" />Watching</p>}
      </div>
      <p className="mt-1 text-[14px] text-ink-2">From <span className="ip">{r.source}</span> at {fmtTime(r.started)}. {r.result && `${r.result}.`}</p>
      {first && (
        <p className="mt-1 text-[14px]">
          Reported as <Link className="font-medium text-traffic underline underline-offset-4" to={`/alerts?id=${first.alert_id}`}>{attackName(first.label)}</Link> by: {by}
        </p>
      )}
    </li>
  );
}
