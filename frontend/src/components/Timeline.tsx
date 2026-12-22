// The session as a story: one strip from the first packet to the last, with every alert placed
// at the moment it was raised. Alerts of the same kind that land close together share one marker.
import clsx from "clsx";
import { Link } from "react-router-dom";
import { fmtDuration, fmtTime } from "../lib/format";
import { attackName } from "../lib/knowledge";
import type { Alert, Severity } from "../lib/types";
import { Section } from "./ui";

const RANK: Record<Severity, number> = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
const DOT: Record<Severity, string> = {
  none: "bg-sev-none", low: "bg-sev-low", medium: "bg-sev-medium", high: "bg-sev-high", critical: "bg-sev-critical",
};
const NEAR = 0.04;          // alerts of one kind within 4% of the strip are one marker
const LABEL_ROOM = 0.22;    // labels in the same row keep at least 22% of the width apart
const ROW = 26;             // px between label rows

interface Marker {
  label: string;
  at: number;               // 0..1 along the strip
  time: number;
  count: number;
  severity: Severity;
  id: number;               // the most serious alert of the group, opened on click
  row: number;
}

function group(alerts: Alert[], start: number, span: number): Marker[] {
  const pos = (t: number) => (span > 0 ? Math.min(1, Math.max(0, (t - start) / span)) : 0.5);
  const markers: Marker[] = [];
  for (const a of [...alerts].sort((x, y) => x.time - y.time)) {
    const at = pos(a.time);
    const same = markers.find((m) => m.label === a.label && Math.abs(m.at - at) < NEAR);
    if (same) {
      same.count++;
      if (RANK[a.severity] > RANK[same.severity]) Object.assign(same, { severity: a.severity, id: a.id });
    } else {
      markers.push({ label: a.label, at, time: a.time, count: 1, severity: a.severity, id: a.id, row: 0 });
    }
  }
  // stack labels into rows so none overlap: each goes to the first row with room for it
  const rows: number[] = [];
  for (const m of markers) {
    let r = rows.findIndex((last) => m.at - last >= LABEL_ROOM);
    if (r === -1) r = rows.push(m.at) - 1;
    else rows[r] = m.at;
    m.row = r;
  }
  return markers;
}

export default function Timeline({ alerts, start, end, live }: { alerts: Alert[]; start: number; end: number; live: boolean }) {
  const span = Math.max(0, end - start);
  const markers = group(alerts, start, span);
  const rows = Math.max(1, ...markers.map((m) => m.row + 1));
  const first = markers[0];
  const line = rows * ROW + 12;          // where the time line runs
  return (
    <Section title="Attack timeline"
      note={first
        ? `First alert ${fmtDuration(Math.max(0, first.time - start))} after the session started. Select one to open it.`
        : "Alerts appear here at the moment they are raised."}>
      <div className="relative mx-2 sm:mx-4" style={{ height: line + 30 }}>
        <div className="absolute inset-x-0 h-px bg-line-strong" style={{ top: line }} />
        {/* start and end ticks */}
        <span className="absolute left-0 h-2 w-px bg-line-strong" style={{ top: line - 3.5 }} />
        <span className="absolute right-0 h-2 w-px bg-line-strong" style={{ top: line - 3.5 }} />
        {live && <span className="blink absolute right-0 size-2 translate-x-1/2 rounded-full bg-ok" style={{ top: line - 3.5 }} title="Still running" />}
        {markers.map((m) => {
          const align = m.at > 0.85 ? "right-0" : m.at < 0.15 ? "left-0" : "left-1/2 -translate-x-1/2";
          return (
            <Link key={`${m.label}-${m.time}`} to={`/alerts?id=${m.id}`}
              aria-label={`${attackName(m.label)}${m.count > 1 ? `, ${m.count} alerts` : ""} at ${fmtTime(m.time)}, ${m.severity} severity`}
              className="group absolute" style={{ left: `${m.at * 100}%`, top: m.row * ROW }}>
              <span className={clsx("absolute top-0 text-[13.5px] whitespace-nowrap group-hover:underline group-hover:underline-offset-4", align)}>
                <span className="font-medium text-ink group-hover:text-attack-text">{attackName(m.label)}</span>
                {m.count > 1 && <span className="text-ink-3"> ×{m.count}</span>}
                <span className="ml-1.5 text-[12.5px] text-ink-3 tabular-nums">{fmtTime(m.time)}</span>
              </span>
              <span className="absolute left-0 w-px bg-line-strong group-hover:bg-attack" style={{ top: 21, height: line - m.row * ROW - 21 }} />
              <span className={clsx("absolute left-0 size-2.5 -translate-x-1/2 rounded-full ring-[3px] ring-raised", DOT[m.severity])}
                style={{ top: line - m.row * ROW - 5 }} />
            </Link>
          );
        })}
        <div className="absolute inset-x-0 flex justify-between text-[12.5px] text-ink-3 tabular-nums" style={{ top: line + 10 }}>
          <span>{fmtTime(start)}</span>
          {span > 0 && <span className="max-sm:hidden">{fmtDuration(span)}</span>}
          <span>{live ? "now" : fmtTime(end)}</span>
        </div>
      </div>
    </Section>
  );
}
