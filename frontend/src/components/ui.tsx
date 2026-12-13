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

export function Section({ title, note, action, children, className }: {
  title?: ReactNode; note?: ReactNode; action?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={clsx("min-w-0", className)}>
      {(title || action) && (
        <div className="mb-4 flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
          <div className="min-w-0">
            {title && <h2>{title}</h2>}
            {note && <p className="mt-1 max-w-[65ch] text-[14px] text-ink-2">{note}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export function PageTitle({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-[34px] leading-[1.08] tracking-[-0.02em]">{title}</h1>
        {children && <p className="mt-2 max-w-[68ch] text-[16px] text-ink-2">{children}</p>}
      </div>
      {action}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-xl bg-sunk px-6 py-10">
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
    <div role="radiogroup" aria-label={label} className="inline-flex max-w-full overflow-x-auto rounded-full bg-sunk p-1">
      {options.map((o) => (
        <button key={o.value} role="radio" aria-checked={value === o.value} onClick={() => onChange(o.value)}
          className={clsx("h-8 shrink-0 rounded-full px-4 text-[14px] font-medium whitespace-nowrap transition-colors",
            value === o.value ? "bg-raised text-ink shadow-[0_1px_3px_rgb(28_43_90/0.18)]" : "text-ink-2 hover:text-ink")}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export interface BarRow {
  key: string;
  label: ReactNode;
  value: number;
  text: string;
  attack?: boolean;
  onClick?: () => void;
}

/** Horizontal bars on one shared scale, value at the tip. */
export function Bars({ rows, max, labelWidth = "40%" }: { rows: BarRow[]; max?: number; labelWidth?: string }) {
  const top = max ?? Math.max(...rows.map((r) => r.value), 1e-9);
  return (
    <ul className="space-y-1">
      {rows.map((r) => {
        const body = (
          <>
            <span className="truncate text-left text-[14px]">{r.label}</span>
            <span className="flex min-w-0 items-center gap-2">
              <span className={clsx("h-3.5 min-w-[3px] shrink-0 rounded-r-[4px]", r.attack ? "bg-attack" : "bg-traffic")}
                // the same room is kept for every number, so bar lengths stay exactly proportional
                style={{ width: `calc((100% - 72px) * ${r.value / top})` }} />
              <span className="shrink-0 text-[13.5px] text-ink-2 tabular-nums">{r.text}</span>
            </span>
          </>
        );
        const style = { gridTemplateColumns: `${labelWidth} minmax(0, 1fr)` };
        return (
          <li key={r.key}>
            {r.onClick ? (
              <button onClick={r.onClick} style={style}
                className="-mx-2 grid w-[calc(100%+16px)] items-center gap-3 rounded-md px-2 py-1.5 hover:bg-sunk">{body}</button>
            ) : <div className="grid items-center gap-3 py-1.5" style={style}>{body}</div>}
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
