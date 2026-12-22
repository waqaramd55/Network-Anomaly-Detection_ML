import clsx from "clsx";
import { Activity, BellRing, Brain, Crosshair, FolderOpen, LayoutDashboard, Loader2, Moon, Plus, SlidersHorizontal, Square, Sun } from "lucide-react";
import { useCallback, useState } from "react";
import { Link, NavLink, Outlet, useOutletContext } from "react-router-dom";
import { api } from "../lib/api";
import { fmtDuration } from "../lib/format";
import { useLive } from "../lib/live";
import StartDialog from "./StartDialog";

const NAV = [
  { to: "/", label: "Overview", Icon: LayoutDashboard, end: true },
  { to: "/traffic", label: "Traffic", Icon: Activity },
  { to: "/alerts", label: "Alerts", Icon: BellRing },
  { to: "/lab", label: "Attack lab", Icon: Crosshair },
  { to: "/recordings", label: "Recordings", Icon: FolderOpen },
  { to: "/model", label: "Model", Icon: Brain },
  { to: "/settings", label: "Settings", Icon: SlidersHorizontal },
];

function Logo() {
  return (
    <Link to="/" className="flex shrink-0 items-center gap-2.5 text-ink" aria-label="FlowSentinel, overview">
      <svg viewBox="0 0 32 32" className="size-8" aria-hidden fill="none" strokeWidth="3.4" strokeLinecap="round">
        <path d="M3 8c11 0 13 8 26 8M3 16h26" stroke="var(--traffic)" />
        <path d="M3 25c11 0 13-9 26-9" stroke="var(--attack)" />
      </svg>
      <span className="font-display text-[17px] sm:text-[19px] font-medium tracking-[-0.01em]">FlowSentinel</span>
    </Link>
  );
}

function SessionControl({ onStart }: { onStart: () => void }) {
  const { status, connection } = useLive();
  const [stopping, setStopping] = useState(false);
  const s = status?.session;
  if (connection !== "open") {
    return (
      <p className="flex items-center gap-2 text-[14px] text-ink" aria-live="polite">
        <span className="blink size-2 rounded-full bg-attack" />
        {connection === "connecting" ? "Connecting…" : "Server offline, retrying"}
      </p>
    );
  }
  if (!status?.busy || !s) {
    return <button className="btn btn-main" onClick={onStart}><Plus className="size-4" /><span><span className="max-sm:sr-only">New </span><span className="max-sm:capitalize">analysis</span></span></button>;
  }
  return (
    <div className="flex min-w-0 items-center gap-4">
      <p className="hidden min-w-0 items-center gap-2 text-[14px] text-ink sm:flex lg:max-xl:hidden">
        <span className="blink size-2 shrink-0 rounded-full bg-ok" />
        <span className="max-w-[240px] truncate xl:max-2xl:max-w-[150px]">
          {s.kind === "lab" ? "Attack lab running" : s.kind === "live"
            ? `Watching ${s.source} for ${fmtDuration(Math.max(1, Math.round(Date.now() / 1000 - s.started)))}`
            : `Reading ${s.source}${s.progress ? `, ${Math.round(s.progress * 100)}%` : ""}`}
        </span>
      </p>
      <button className="btn btn-line" disabled={stopping}
        onClick={() => { setStopping(true); api.stop().catch(() => undefined).finally(() => setStopping(false)); }}>
        {stopping ? <Loader2 className="size-4 animate-spin" /> : <Square className="size-3 fill-current" />}Stop
      </button>
    </div>
  );
}

/** Light or dark. Remembered in the browser; the first choice follows the computer's own setting. */
function ThemeToggle() {
  const [dark, setDark] = useState(() => document.documentElement.dataset.theme === "dark");
  const flip = () => {
    const next = !dark;
    setDark(next);
    if (next) document.documentElement.dataset.theme = "dark";
    else delete document.documentElement.dataset.theme;
    try { localStorage.setItem("theme", next ? "dark" : "light"); } catch { /* private mode: not remembered */ }
  };
  return (
    <button onClick={flip} className="grid size-10 shrink-0 place-items-center rounded-full text-ink-2 transition-colors hover:bg-sunk hover:text-ink"
      aria-label={dark ? "Switch to light mode" : "Switch to dark mode"} title={dark ? "Light mode" : "Dark mode"}>
      {dark ? <Sun className="size-[18px]" /> : <Moon className="size-[18px]" />}
    </button>
  );
}

/** Opens the "Start an analysis" dialog from any page. */
export const useStart = () => useOutletContext<() => void>();

export default function Layout() {
  const { newAlerts } = useLive();
  const [starting, setStarting] = useState(false);
  const open = useCallback(() => setStarting(true), []);
  return (
    <div className="flex min-h-full flex-col">
      <header className="z-30 border-b border-line bg-raised lg:sticky lg:top-0">
        <div className="wrap flex flex-wrap items-center gap-x-3 gap-y-1 py-3 sm:gap-x-6 lg:flex-nowrap lg:max-xl:gap-x-3">
          <Logo />
          <nav aria-label="Main" className="order-last -mx-3 flex w-[calc(100%+24px)] gap-0.5 overflow-x-auto [scrollbar-width:none] lg:order-none lg:mx-0 lg:w-auto lg:flex-1">
            {NAV.map(({ to, label, Icon, end }) => (
              <NavLink key={to} to={to} end={end} className={({ isActive }) => clsx(
                "flex h-10 shrink-0 items-center gap-2 rounded-full px-3.5 text-[15px] transition-colors lg:max-xl:px-2.5",
                isActive ? "bg-sky font-medium text-(--nav-active)" : "text-ink-2 hover:bg-sunk hover:text-ink")}>
                <Icon className="size-4 max-[1399px]:hidden" aria-hidden />{label}
                {to === "/alerts" && newAlerts > 0 && (
                  <span className="rounded-full bg-attack px-1.5 text-[12.5px] leading-5 font-semibold text-white" aria-label={`${newAlerts} new`}>
                    {newAlerts > 99 ? "99+" : newAlerts}
                  </span>
                )}
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex min-w-0 items-center gap-2">
            <ThemeToggle />
            <SessionControl onStart={open} />
          </div>
        </div>
      </header>
      <main className="flex-1"><Outlet context={open} /></main>
      {starting && <StartDialog onClose={() => setStarting(false)} />}
    </div>
  );
}
