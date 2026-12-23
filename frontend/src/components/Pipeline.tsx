// "How this alert was decided": the detection pipeline as a short list of steps on one line,
// with the step that raised the alert in pink. Per-flow alerts go packets → conversation →
// 40 measurements → model; cross-flow rules skip the measurements and count many conversations;
// the honeypot needs neither: one connection to a trap is enough.
import clsx from "clsx";
import type { ReactNode } from "react";
import { fmtPct, SERVICES } from "../lib/format";
import { attackName } from "../lib/knowledge";
import type { Alert, Verdict } from "../lib/types";
import { Section } from "./ui";

type AlertWithFlow = Alert & { flow?: { verdict: Verdict } | null };
type State = "done" | "skipped" | "fired";

const DOT: Record<State, string> = {
  done: "bg-traffic",
  skipped: "border border-line-strong bg-raised",
  fired: "bg-attack",
};

function Step({ state, title, children }: { state: State; title: string; children?: ReactNode }) {
  return (
    <li className="relative pb-4 pl-6 last:pb-0">
      <span className={clsx("absolute top-[7px] left-0 size-2.5 rounded-full", DOT[state])} aria-hidden />
      <p className={clsx("text-[14.5px]", state === "fired" ? "font-medium text-attack-text" : state === "skipped" ? "text-ink-3" : "text-ink")}>
        {title}{state === "skipped" && <span className="sr-only"> (skipped)</span>}
      </p>
      {children && <div className={clsx("mt-0.5 text-[13.5px]", state === "skipped" ? "text-ink-3" : "text-ink-2")}>{children}</div>}
    </li>
  );
}

// the line that joins the steps
const LINE = "relative before:absolute before:top-2 before:bottom-2 before:left-[4.5px] before:w-px before:bg-line";

/** One detector's answer: the one that fired is pink, the others muted. */
const Said = ({ name, fired, children }: { name: string; fired: boolean; children: ReactNode }) => (
  <span className={fired ? "text-attack-text" : "text-ink-3"}><span className="font-medium">{name}</span> {children}</span>
);

function TrapSteps({ a }: { a: Alert }) {
  const service = (a.dst_port != null && SERVICES[a.dst_port]) || "fake";
  return (
    <Section title="How this alert was decided" note="The models estimate how likely an attack is. The trap does not need to: only an attacker goes there.">
      <ol className={LINE}>
        <Step state="done" title="A trap was waiting">A fake {service} service on port {a.dst_port}. Nothing links to it, so ordinary users never connect.</Step>
        <Step state="done" title="Someone connected"><span className="ip">{a.src_ip}</span> completed the TCP handshake with it (SYN, SYN-ACK, ACK).</Step>
        <Step state="skipped" title="Measurements and models">Not needed: the connection alone is the evidence, so nothing waits for the conversation to end.</Step>
        <Step state="fired" title="Honeypot alert raised at once">Severity: {a.severity}.</Step>
      </ol>
    </Section>
  );
}

export default function Pipeline({ alert: a }: { alert: AlertWithFlow }) {
  if (a.detector === "honeypot") return <TrapSteps a={a} />;
  const v = a.flow?.verdict;
  const rules = a.detector === "correlator";
  const xgb = a.detector === "classifier" || v?.source === "both";
  const ae = a.detector === "autoencoder" || v?.source === "both";
  const score = a.anomaly_score ?? v?.anomaly_score ?? null;
  const limit = v?.anomaly_threshold ?? null;

  return (
    <Section title="How this alert was decided"
      note={rules ? "No single conversation looked wrong; the pattern only shows when many are counted together."
        : xgb && ae ? "Both models agreed, so the severity was raised one level." : undefined}>
      <ol className={LINE}>
        <Step state="done" title="Packets captured">Only headers are read: addresses, ports, TCP flags and sizes.</Step>
        <Step state="done" title={rules ? "Many conversations grouped" : "Grouped into one conversation"}>
          {rules ? "Conversations from the same host, counted over a short time window." : "All packets with the same source, destination, ports and protocol."}
        </Step>
        <Step state={rules ? "skipped" : "done"} title="Turned into 40 measurements">
          {rules ? "Skipped: the rules count conversations instead of measuring one." : "Duration, packet sizes, rates, gaps between packets, TCP window."}
        </Step>
        <Step state="done" title="Checked by three detectors">
          <span className="flex flex-col gap-0.5">
            <Said name="XGBoost" fired={xgb}>{xgb ? (a.confidence != null ? `was ${fmtPct(a.confidence, 1)} sure it is ${attackName(a.label)}` : "recognised a known attack") : "saw nothing it knew"}</Said>
            <Said name="Autoencoder" fired={ae}>{ae && score != null ? `found it unusual (${score.toFixed(3)}${limit != null ? `, limit ${limit.toFixed(3)}` : ""})` : ae ? "could not rebuild it" : "found it familiar"}</Said>
            <Said name="Cross-flow rules" fired={rules}>{rules ? "saw a count cross its limit" : "were not involved"}</Said>
          </span>
        </Step>
        <Step state="fired" title={`${attackName(a.label)} alert raised`}>Severity: {a.severity}.</Step>
      </ol>
    </Section>
  );
}
