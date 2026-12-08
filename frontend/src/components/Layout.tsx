import clsx from "clsx";
import {
  Activity, BrainCircuit, FileSearch, LayoutDashboard, Loader2, Settings, ShieldAlert, ShieldCheck, Square, UserCog,
} from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { api } from "../lib/api";
import { fmtDuration } from "../lib/format";
import { useLive, type Connection } from "../lib/live";
import type { Session } from "../lib/types";
import { ProgressBar } from "./ui";

const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/traffic", label: "Live Traffic", icon: Activity },
  { to: "/alerts", label: "Alerts", icon: ShieldAlert },
  { to: "/analyzer", label: "PCAP Analyzer", icon: FileSearch },
  { to: "/model", label: "Model Lab", icon: BrainCircuit },
  { to: "/settings", label: "Settings", icon: Settings },
];

function Sidebar() {
  const { newAlerts, connection, status } = useLive();
  return (
    <aside className="flex w-60 shrink-0 flex-col border-r border-line bg-panel/60">
      <div className="flex h-16 items-center gap-2.5 border-b border-line px-5">
        <div className="grid size-8 place-items-center rounded-lg bg-accent/12 text-accent">
          <ShieldCheck className="size-[18px]" strokeWidth={2.2} />
        </div>
        <div className="leading-tight">
          <p className="text-[15px] font-semibold tracking-tight">FlowSentinel</p>
          <p className="text-[11px] text-ink-3">Network anomaly detection</p>
        </div>
      </div>

      <nav className="flex-1 space-y-0.5 p-3" aria-label="Main">
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <NavLink key={to} to={to} end={end}
            className={({ isActive }) => clsx(
              "group flex h-9 items-center gap-3 rounded-lg px-3 text-sm font-medium transition-colors",
              isActive ? "bg-accent/10 text-accent" : "text-ink-2 hover:bg-panel-2 hover:text-ink",
            )}>
            <Icon className="size-4" />
            <span className="flex-1">{label}</span>
            {to === "/alerts" && newAlerts > 0 && (
              <span className="min-w-5 rounded-full bg-sev-critical px-1.5 text-center text-[11px] leading-5 font-semibold text-white">
                {newAlerts > 99 ? "99+" : newAlerts}
              </span>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="space-y-2 border-t border-line p-4 text-xs text-ink-3">
        <ConnectionDot connection={connection} />
        <p>Model: <span className="text-ink-2">{status?.settings.model ?? "–"}</span></p>
      </div>
    </aside>
  );
}

function ConnectionDot({ connection }: { connection: Connection }) {
  const label = { open: "Connected to engine", connecting: "Connecting…", closed: "Engine offline: retrying" }[connection];
  return (
    <p className="flex items-center gap-2" aria-live="polite">
      <span className={clsx("size-2 rounded-full", {
        open: "bg-ok", connecting: "bg-sev-medium pulse-dot", closed: "bg-sev-critical pulse-dot",
      }[connection])} />
      {label}
    </p>
  );
}

const KIND_LABEL = { live: "Live capture", pcap: "PCAP file", demo: "Demo capture" } as const;

function SessionPill({ session }: { session: Session | null }) {
  if (!session) return <span className="text-sm text-ink-3">No analysis yet: start one from the Overview</span>;
  const running = ["starting", "running", "stopping"].includes(session.state);
  const elapsed = (session.ended ?? Date.now() / 1000) - session.started;
  return (
    <div className="flex min-w-0 items-center gap-3">
      <span className={clsx("size-2.5 shrink-0 rounded-full", running ? "bg-ok pulse-dot" : {
        finished: "bg-accent", stopped: "bg-ink-3", failed: "bg-sev-critical",
      }[session.state as "finished" | "stopped" | "failed"])} />
      <div className="min-w-0 leading-tight">
        <p className="truncate text-sm font-medium">
          {KIND_LABEL[session.kind]} <span className="text-ink-3">·</span> <span className="mono text-ink-2">{session.source}</span>
        </p>
        <p className="text-xs text-ink-3">
          {session.state}{running && session.kind === "live" ? ` · ${fmtDuration(elapsed)}` : ""}
          {session.error ? ` · ${session.error}` : ""}
        </p>
      </div>
      {running && session.progress != null && (
        <div className="flex w-40 items-center gap-2">
          <ProgressBar value={session.progress} className="flex-1" />
          <span className="w-9 text-right text-xs text-ink-2 tabular-nums">{Math.round(session.progress * 100)}%</span>
        </div>
      )}
    </div>
  );
}

function Topbar() {
  const { status } = useLive();
  const [stopping, setStopping] = useState(false);
  const stop = async () => {
    setStopping(true);
    try {
      await api.stop();
    } catch {
      /* the status message from the server shows the outcome */
    } finally {
      setStopping(false);
    }
  };
  return (
    <header className="flex h-16 shrink-0 items-center justify-between gap-4 border-b border-line bg-canvas/80 px-6 backdrop-blur">
      <SessionPill session={status?.session ?? null} />
      <div className="flex shrink-0 items-center gap-3">
        {status && (
          <span title={status.admin ? "Live capture available" : "Live capture needs the backend to run as Administrator"}
            className={clsx("hidden items-center gap-1.5 rounded-md border px-2 py-1 text-xs md:flex",
              status.admin ? "border-ok/30 text-ok" : "border-line-2 text-ink-3")}>
            <UserCog className="size-3.5" />
            {status.admin ? "Administrator" : "Standard user"}
          </span>
        )}
        {status?.busy && (
          <button className="btn btn-danger" onClick={stop} disabled={stopping}>
            {stopping ? <Loader2 className="size-4 animate-spin" /> : <Square className="size-3.5 fill-current" />}
            Stop
          </button>
        )}
      </div>
    </header>
  );
}

export default function Layout() {
  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <main className="min-h-0 flex-1 overflow-y-auto px-6 py-6">
          <div className="mx-auto max-w-[1400px]">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
