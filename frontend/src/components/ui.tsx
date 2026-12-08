// Small reusable building blocks, so every page shares the same look.
import clsx from "clsx";
import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { Severity } from "../lib/types";

export const SEV_TEXT: Record<Severity, string> = {
  none: "text-sev-none", low: "text-sev-low", medium: "text-sev-medium", high: "text-sev-high",
  critical: "text-sev-critical",
};
export const SEV_BG: Record<Severity, string> = {
  none: "bg-sev-none", low: "bg-sev-low", medium: "bg-sev-medium", high: "bg-sev-high", critical: "bg-sev-critical",
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={clsx(
        "inline-flex h-5 items-center gap-1.5 rounded-md border px-1.5 text-[11px] font-semibold tracking-wide uppercase",
        {
          none: "border-sev-none/30 bg-sev-none/10 text-sev-none",
          low: "border-sev-low/30 bg-sev-low/10 text-sev-low",
          medium: "border-sev-medium/30 bg-sev-medium/10 text-sev-medium",
          high: "border-sev-high/30 bg-sev-high/10 text-sev-high",
          critical: "border-sev-critical/40 bg-sev-critical/15 text-sev-critical",
        }[severity],
        className,
      )}
    >
      <span className={clsx("size-1.5 rounded-full", SEV_BG[severity])} />
      {severity}
    </span>
  );
}

export function Card({ title, action, children, className, bodyClassName }: {
  title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string;
}) {
  return (
    <section className={clsx("card flex flex-col", className)}>
      {(title || action) && (
        <header className="flex min-h-12 items-center justify-between gap-3 border-b border-line px-4 py-2">
          {title && <h2 className="card-title">{title}</h2>}
          {action}
        </header>
      )}
      <div className={clsx("min-h-0 flex-1", bodyClassName ?? "p-4")}>{children}</div>
    </section>
  );
}

export function StatTile({ label, value, sub, icon: Icon, tone = "accent" }: {
  label: string; value: ReactNode; sub?: ReactNode; icon: LucideIcon;
  tone?: "accent" | "critical" | "ok" | "muted";
}) {
  const toneClass = {
    accent: "text-accent bg-accent/10", critical: "text-sev-critical bg-sev-critical/10",
    ok: "text-ok bg-ok/10", muted: "text-ink-2 bg-panel-2",
  }[tone];
  return (
    <div className="card flex items-start gap-3.5 p-4">
      <div className={clsx("grid size-10 shrink-0 place-items-center rounded-lg", toneClass)}>
        <Icon className="size-5" strokeWidth={2} />
      </div>
      <div className="min-w-0">
        <p className="text-[12.5px] font-medium text-ink-2">{label}</p>
        <p className="mt-0.5 truncate text-2xl font-semibold tracking-tight tabular-nums">{value}</p>
        {sub && <p className="mt-0.5 truncate text-xs text-ink-3">{sub}</p>}
      </div>
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children }: { icon: LucideIcon; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-10 text-center">
      <div className="mb-3 grid size-11 place-items-center rounded-xl bg-panel-2 text-ink-3">
        <Icon className="size-5" />
      </div>
      <p className="text-sm font-medium text-ink">{title}</p>
      {children && <div className="mt-1 max-w-sm text-[13px] text-ink-3">{children}</div>}
    </div>
  );
}

export function ProgressBar({ value, className }: { value: number; className?: string }) {
  return (
    <div className={clsx("h-1.5 overflow-hidden rounded-full bg-line", className)} role="progressbar"
      aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(value * 100)}>
      <div className="h-full rounded-full bg-accent transition-[width] duration-300"
        style={{ width: `${Math.max(2, value * 100)}%` }} />
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-ink-2">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function ErrorNote({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-[13px] text-sev-critical">
      {message}
    </p>
  );
}
