// Building blocks shared by every page.
import clsx from "clsx";
import type { ReactNode } from "react";
import type { Severity } from "../lib/types";

const LEVEL: Record<Severity, number> = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
const SEV_COLOUR: Record<Severity, string> = {
  none: "bg-sev-none", low: "bg-sev-low", medium: "bg-sev-medium", high: "bg-sev-high", critical: "bg-sev-critical",
};

/** Most serious first, then newest first. */
export const bySeverity = (a: { severity: Severity; id: number }, b: { severity: Severity; id: number }) =>
  LEVEL[b.severity] - LEVEL[a.severity] || b.id - a.id;

/** Severity as 1 to 4 filled bars plus the word, so it never depends on colour alone. */
export function SeverityMark({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap" title={`${severity} severity`}>
      <span className="flex h-3.5 items-end gap-[2px]" aria-hidden>
        {[1, 2, 3, 4].map((i) => (
          <span key={i} className={clsx("w-[3.5px] rounded-[1px]", i <= LEVEL[severity] ? SEV_COLOUR[severity] : "bg-line-strong/60")}
            style={{ height: `${25 * i}%` }} />
        ))}
      </span>
      <span className="text-[13.5px] text-ink-2 capitalize">{severity}</span>
    </span>
  );
}

export type Tone = "blue" | "aqua" | "pink" | "amber" | "indigo";
const CHIP: Record<Tone, string> = { blue: "chip-blue", aqua: "chip-aqua", pink: "chip-pink", amber: "chip-amber", indigo: "chip-indigo" };

export function Chip({ icon, tone = "blue" }: { icon: ReactNode; tone?: Tone }) {
  return <span className={clsx("chip", CHIP[tone])} aria-hidden>{icon}</span>;
}

/** A white panel with a heading. (`icon` and `tone` are accepted for older callers and ignored:
 *  decorative icons beside every title added noise, not meaning.) */
export function Section({ title, note, action, children, className }: {
  title?: ReactNode; note?: ReactNode; action?: ReactNode; icon?: ReactNode; tone?: Tone; children: ReactNode; className?: string;
}) {
  return (
    <section className={clsx("panel", className)}>
      {(title || action) && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <div className="min-w-0">
            {title && <h2>{title}</h2>}
            {note && <p className="mt-0.5 max-w-[95ch] text-[14px] text-pretty text-ink-2">{note}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

/** The title band. Every page starts with it, so titles, buttons and content sit in the same place everywhere. */
export function PageHead({ title, children, action, large }: { title: string; children?: ReactNode; action?: ReactNode; large?: boolean }) {
  return (
    <header className="head relative overflow-hidden">
      <Streams />
      {/* the Overview keeps the tall band; every other page gets a slim one, so its content starts higher */}
      <div className={clsx("wrap relative flex flex-wrap content-start items-start justify-between gap-x-10 gap-y-4",
        large ? "min-h-[208px] pt-10 pb-12" : "min-h-[140px] pt-8 pb-10")}>
        <div className="min-w-0 lg:flex-1">
          <h1 className={clsx("leading-[1.12] tracking-[-0.02em]", large ? "text-[30px] sm:text-[38px]" : "text-[28px] sm:text-[32px]")}>{title}</h1>
          {children && <p className="mt-2 max-w-[88ch] text-[16px] text-pretty text-ink-2">{children}</p>}
        </div>
        {action && <div className="max-w-full lg:pt-0.5">{action}</div>}
      </div>
    </header>
  );
}

/** Calm streams of traffic and one that does not belong: the picture behind every title. */
const STREAMS = [
  // start y, width, colour, opacity, light pulse (dash length), seconds per pulse cycle, seconds per sway
  [-30, 22, "var(--traffic)", 0.2, 90, 9, 13],
  [28, 9, "var(--aqua)", 0.3, 50, 6.5, 11],
  [74, 30, "var(--traffic)", 0.13, 140, 12, 17],
  [128, 12, "var(--aqua)", 0.24, 60, 7.5, 12],
  [176, 24, "var(--stream-light)", 0.55, 110, 10, 15],
  [250, 16, "var(--traffic)", 0.16, 70, 8, 14],
] as const;

/** A stream that sways slowly between two shapes, forever. */
function swaying(from: string, to: string, seconds: number, still: boolean) {
  return still ? null : (
    <animate attributeName="d" values={`${from};${to};${from}`} dur={`${seconds}s`} repeatCount="indefinite"
      calcMode="spline" keyTimes="0;0.5;1" keySplines="0.45 0 0.55 1;0.45 0 0.55 1" />
  );
}

/** Calm streams of traffic and one that does not belong: the picture behind every title. The streams
 *  sway and carry pulses of light, like packets flowing; the pink one carries dots, like the attacks
 *  on the network map. All of it stops for people who turn motion off in their system settings. */
function Streams() {
  const still = typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const attackA = "M0 290C380 290 470 70 900 70", attackB = "M0 300C400 286 450 84 900 62";
  return (
    <svg viewBox="0 0 900 232" preserveAspectRatio="xMaxYMid slice" fill="none" aria-hidden
      className="absolute inset-y-0 right-0 h-full w-full opacity-40 [mask-image:linear-gradient(to_right,transparent_15%,black_80%)] md:w-[68%] md:opacity-100">
      {STREAMS.map(([y, w, c, o, dash, pulse, sway], i) => {
        const end = 96 + i * 20;
        const a = `M0 ${y}C380 ${y} 460 ${end} 900 ${end}`;
        const b = `M0 ${y + 10}C350 ${y - 8} 500 ${end + 12} 900 ${end - 4}`;   // the same stream, bent a little
        return (
          <g key={y}>
            <path d={a} stroke={c} strokeWidth={w} opacity={o}>{swaying(a, b, sway, still)}</path>
            {/* a soft pulse of light running along the stream; dash + gap is always 400, so the loop is seamless */}
            <path className="stream" d={a} stroke="var(--stream-light)" strokeWidth={w * 0.55} strokeLinecap="round"
              strokeDasharray={`${dash} ${400 - dash}`} style={{ animationDuration: `${pulse}s`, animationDelay: `${-i * 1.7}s` }}>
              {swaying(a, b, sway, still)}
            </path>
          </g>
        );
      })}
      <path d={attackA} stroke="var(--attack)" strokeWidth="9" opacity="0.5">{swaying(attackA, attackB, 10, still)}</path>
      <path className="travel" d={attackA} stroke="#fff" strokeWidth="2.5" strokeLinecap="round" opacity="0.85">{swaying(attackA, attackB, 10, still)}</path>
    </svg>
  );
}

/** A grey block with a light sweeping across it, shown while data loads. */
export function Skeleton({ className }: { className?: string }) {
  return <div className={clsx("skeleton", className)} aria-hidden />;
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="py-8">
      <p className="font-display text-[18px] font-medium">{title}</p>
      {children && <p className="mt-1 max-w-[60ch] text-ink-2">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorNote({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="rounded-lg bg-attack/10 px-4 py-3 text-[14px] text-attack-text">{message}</p>
  );
}

export function Progress({ value }: { value: number }) {
  return (
    <div className="h-1.5 overflow-hidden rounded-full bg-line" role="progressbar" aria-label="Progress"
      aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(value * 100)}>
      <div className="h-full rounded-full bg-traffic transition-[width] duration-300" style={{ width: `${Math.max(2, value * 100)}%` }} />
    </div>
  );
}

/** One choice out of a few. */
export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T; options: { value: T; label: string }[]; onChange: (v: T) => void; label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex max-w-full overflow-x-auto rounded-full border border-line bg-sunk p-1 [scrollbar-width:none]">
      {options.map((o) => (
        <button key={o.value} role="radio" aria-checked={value === o.value} onClick={() => onChange(o.value)}
          className={clsx("h-8 shrink-0 rounded-full px-4 text-[14px] font-medium whitespace-nowrap transition-colors",
            value === o.value ? "bg-btn text-white" : "text-ink-2 hover:text-ink")}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export interface BarRow {
  key: string;
  label: ReactNode;
  tag?: ReactNode;            // a quiet word after the label, e.g. "port scan" beside an attacker's address
  value: number;
  text: string;
  attack?: boolean;
  onClick?: () => void;
}

/** Horizontal bars on one shared scale, value at the tip. */
export function Bars({ rows, max, labelWidth = "40%" }: { rows: BarRow[]; max?: number; labelWidth?: string }) {
  const top = max ?? Math.max(...rows.map((r) => r.value), 1e-9);
  return (
    <ul className="divide-y divide-line">
      {rows.map((r) => {
        const body = (
          <>
            <span className={clsx("truncate text-left text-[14px]", r.attack && "text-attack-text")}>
              {r.label}{r.tag && <span className="ml-2 text-[12.5px] text-attack-text/80">{r.tag}</span>}
            </span>
            <span className="h-1.5 min-w-0 rounded-full bg-sunk">
              <span className={clsx("block h-full min-w-[3px] rounded-full", r.attack ? "bg-attack" : "bg-traffic/75")}
                style={{ width: `${(r.value / top) * 100}%` }} />
            </span>
            <span className={clsx("min-w-[64px] text-right text-[14px] tabular-nums", r.attack ? "text-attack-text" : "text-ink")}>{r.text}</span>
          </>
        );
        const style = { gridTemplateColumns: `${labelWidth} minmax(0, 1fr) auto` };
        return (
          <li key={r.key}>
            {r.onClick ? (
              <button onClick={r.onClick} style={style}
                className="-mx-2 grid w-[calc(100%+16px)] items-center gap-4 rounded-md px-2 py-2.5 hover:bg-sunk">{body}</button>
            ) : <div className="grid items-center gap-4 py-2.5" style={style}>{body}</div>}
          </li>
        );
      })}
    </ul>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-[14px]">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-ink-2">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
