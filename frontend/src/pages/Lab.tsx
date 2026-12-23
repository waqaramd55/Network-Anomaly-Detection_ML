// The attack lab: launch a real attack against a victim inside this computer, and see whether it is caught.
import { Bug, Check, Crosshair, Ghost, KeyRound, Lightbulb, Loader2, Network, Play, Radar, Server, ShieldCheck, Snail, Target, Users, Waves, X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import FlowMap, { MapKey } from "../components/FlowMap";
import TrapLog from "../components/TrapLog";
import { Chip, Empty, ErrorNote, PageHead, Section } from "../components/ui";
import { api } from "../lib/api";
import { fmtInt, fmtTime } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { attackName, DETECTOR } from "../lib/knowledge";
import { useLive } from "../lib/live";
import type { AttackName, AttackRun, Honeypot } from "../lib/types";

const ATTACKS: { id: AttackName; name: string; icon: ReactNode; text: string; takes: string }[] = [
  { id: "port_scan", name: "Port scan", icon: <Radar />, text: "Tries 200 ports on the victim, the common ones included, to see which services answer.", takes: "2 seconds" },
  { id: "password_guessing", name: "Password guessing", icon: <KeyRound />, text: "Tries 72 common passwords on the victim’s login server.", takes: "5 seconds" },
  { id: "web_flood", name: "Web flood", icon: <Waves />, text: "Asks the web server for pages as fast as 30 clients can.", takes: "6 seconds" },
  { id: "slow_connections", name: "Slow connections", icon: <Snail />, text: "Opens 40 connections and never finishes a request, so the server keeps waiting.", takes: "15 seconds" },
  { id: "telnet_bot", name: "Botnet login", icon: <Bug />, text: "An infected device tries 12 factory-default passwords on Telnet, the way the Mirai botnet spread in 2016.", takes: "4 seconds" },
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
            Launch a real attack and watch whether it is caught, by the models, the rules or the honeypot further down. All of it happens inside this computer, on addresses that start with 127. Nothing reaches the network.
          </PageHead>
      <div className="page">
        <Section title={graph?.links.length ? "Who is talking to whom" : "Who takes part"} icon={<Network />} action={!!graph?.links.length && <MapKey />}>
          <div className="mb-5 empty:hidden"><ErrorNote message={error ?? problem ?? (status?.busy && !isLab ? "Another analysis is running. Stop it first to start the lab." : null)} /></div>
          {graph?.links.length
            ? <FlowMap links={graph.links} height={320} live={on} onPick={(ip) => navigate(`/traffic?ip=${encodeURIComponent(ip)}`)} />
            : on ? <p className="grid h-[320px] place-items-center text-ink-2">Four users are starting to browse the victim’s web server…</p>
            : (
              <dl className="grid gap-x-10 gap-y-5 sm:grid-cols-2 xl:grid-cols-4">
                {([["The victim", "127.0.0.10", "Runs a small web server and a login server.", <Server />, "indigo"],
                  ["Ordinary users", "127.0.0.21 to 24", "Load pages the whole time, so there is normal traffic to tell apart.", <Users />, "blue"],
                  ["The attacker", "127.0.0.61 and up", "Gets a new address for every attack, so each alert can be traced.", <Crosshair />, "pink"],
                  ["The trap", "127.0.0.10, ports 22 and 23", "Fake SSH and Telnet services. Nothing links to them, so whoever connects is an attacker.", <Ghost />, "amber"]] as const).map(([k, ip, t, icon, tone]) => (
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
              const noTrap = a.id === "telnet_bot" && on && !!lab && !lab.honeypot.ports.some((p) => p.port === 23);
              return (
                <li key={a.id} className="flex items-center gap-4 border-b border-line py-4 last:border-b-0">
                  <Chip icon={a.icon} tone="pink" />
                  <div className="min-w-0 flex-1">
                    <h3>{a.name}</h3>
                    <p className="text-[14px] text-ink-2">{noTrap ? "Port 23 is used by another program on this computer, so the trap could not open." : `${a.text} Takes about ${a.takes}.`}</p>
                  </div>
                  <button className="btn btn-line max-sm:w-10 max-sm:px-0" disabled={!on || running || noTrap || pending !== null} onClick={() => act(a.id, () => api.launchAttack(a.id))} aria-label={`Launch: ${a.name}`}>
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

        <Trap honeypot={lab?.honeypot ?? null} on={on} />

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

/** The honeypot: how often it was touched, and by whom, beside what the attackers did there. */
function Trap({ honeypot: h, on }: { honeypot: Honeypot | null; on: boolean }) {
  const closed = h !== null && h.ports.length === 0;
  const numbers: [string, number, boolean][] = h ? [["Connections to the trap", h.touches, false], ["Attackers", h.attackers, false],
    ["Ordinary users", h.from_users, true]] : [];
  return (
    <Section title="The honeypot">
      <div className="grid gap-x-12 gap-y-6 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <div>
          <p className="max-w-[60ch] text-ink-2">
            The victim also runs fake SSH and Telnet services. Nothing links to them and the ordinary users never use them, so anyone who
            connects is exploring where they should not. The alert comes the moment they connect, with no model and no threshold, and the
            trap keeps what they typed. Big companies buy the same idea as “canary” devices.
          </p>
          {closed && <p className="mt-3 text-[14px] text-attack-text">Ports 22 and 23 are used by other programs on this computer, so the trap is closed for this lab.</p>}
          {numbers.length > 0 && (
            <dl className="mt-6 grid grid-cols-3 divide-x divide-line">
              {numbers.map(([k, n, zero]) => (
                <div key={k} className="flex flex-col-reverse px-4 first:pl-0">
                  <dt className="mt-1.5 text-[13.5px] text-ink-2">{k}</dt>
                  <dd className={`font-display text-[30px] leading-none font-medium tabular-nums ${!zero && n > 0 ? "text-attack-text" : ""}`}>{fmtInt(n)}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>
        <div className="min-w-0">
          {h?.sessions.length
            ? <TrapLog sessions={h.sessions} />
            : <Empty title="Nothing has touched the trap yet">{on ? "Launch the port scan or the botnet login: both walk into it." : "Start the lab, then launch the port scan or the botnet login."}</Empty>}
        </div>
      </div>
    </Section>
  );
}

function Run({ r }: { r: AttackRun }) {
  const first = r.detections[0];
  // name the attack by what it did; "Honeypot touched" only says that someone attacked
  const named = r.detections.find((d) => d.label !== "Honeypot") ?? first;
  // each detector's first alert: the trap answers at once, the rules and models need the conversations
  const firsts = r.detections.filter((d, i) => r.detections.findIndex((x) => x.detector === d.detector) === i);
  const when = (s: number) => (s < 0.1 ? "at once" : `after ${s.toFixed(1)} s`);
  const settled = r.ended !== null && Date.now() / 1000 - r.ended > 15;      // the backend's grace period is over
  return (
    <li className="border-b border-line py-4 last:border-b-0">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
        <h3>{nameOf(r.attack)}</h3>
        {r.state === "detected" ? <p className="flex items-center gap-2 font-medium text-ok"><Check className="size-4" />Detected {when(first.after_s)}</p>
          : r.state === "missed" ? <p className="flex items-center gap-2 font-medium text-attack-text"><X className="size-4" />Not detected</p>
          : r.state === "stopped" ? <p className="text-ink-2">Stopped early</p>
          : <p className="flex items-center gap-2 text-ink-2"><Loader2 className="size-4 animate-spin" />Watching</p>}
      </div>
      <p className="mt-1 text-[14px] text-ink-2">From <span className="ip">{r.source}</span> at {fmtTime(r.started)}. {r.result && `${r.result}.`}</p>
      {named && (
        <p className="mt-1 text-[14px]">
          Reported as <Link className="font-medium text-traffic underline underline-offset-4" to={`/alerts?id=${named.alert_id}`}>{attackName(named.label)}</Link>
          <span className="text-ink-2"> by </span>
          {firsts.map((d, i) => (
            <span key={d.detector}>{i > 0 && <span className="text-ink-3"> · </span>}
              <Link className="underline decoration-line-strong underline-offset-4 hover:decoration-current" to={`/alerts?id=${d.alert_id}`}>{DETECTOR[d.detector] ?? d.detector}</Link>
              <span className="text-ink-2"> {when(d.after_s)}</span>
            </span>
          ))}
        </p>
      )}
      {settled && firsts.length === 1 && firsts[0].detector === "honeypot" && (
        <p className="mt-1 text-[14px] text-ink-2">Only the trap caught it: to the models and the rules these few logins looked normal.</p>
      )}
    </li>
  );
}
