import clsx from "clsx";
import { Loader2, Moon, Plus, Square, Sun } from "lucide-react";
import { useCallback, useState } from "react";
import { Link, NavLink, Outlet, useOutletContext } from "react-router-dom";
import { api } from "../lib/api";
import { fmtDuration } from "../lib/format";
import { useLive } from "../lib/live";
import { setTheme, useTheme } from "../lib/theme";
import StartDialog from "./StartDialog";

const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/traffic", label: "Traffic" },
  { to: "/alerts", label: "Alerts" },
  { to: "/recordings", label: "Recordings" },
  { to: "/model", label: "Model" },
  { to: "/settings", label: "Settings" },
];

function Logo() {
  return (
    <Link to="/" className="flex shrink-0 items-center gap-2.5 text-ice" aria-label="FlowSentinel, overview">
      <svg viewBox="0 0 32 32" className="size-8" aria-hidden fill="none" strokeWidth="3.4" strokeLinecap="round">
        <path d="M3 8c11 0 13 8 26 8M3 16h26" stroke="#9fd6ea" />
        <path d="M3 25c11 0 13-9 26-9" stroke="#ff4d8d" />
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
      <p className="flex items-center gap-2 text-[14px] text-ice" aria-live="polite">
        <span className="blink size-2 rounded-full bg-hot" />
        {connection === "connecting" ? "Connecting…" : "Server offline, retrying"}
      </p>
    );
  }
  if (!status?.busy || !s) {
    return <button className="btn btn-ice" onClick={onStart}><Plus className="size-4" /><span><span className="max-sm:sr-only">New </span><span className="max-sm:capitalize">analysis</span></span></button>;
  }
  return (
    <div className="flex min-w-0 items-center gap-4">
      <p className="hidden min-w-0 items-center gap-2 text-[14px] text-ice sm:flex">
        <span className="blink size-2 shrink-0 rounded-full bg-[#5fe0b0]" />
        <span className="max-w-[240px] truncate">
          {s.kind === "live"
            ? `Watching ${s.source} for ${fmtDuration(Math.max(1, Math.round(Date.now() / 1000 - s.started)))}`
            : `Reading ${s.source}${s.progress ? `, ${Math.round(s.progress * 100)}%` : ""}`}
        </span>
      </p>
      <button className="btn btn-deep" disabled={stopping}
        onClick={() => { setStopping(true); api.stop().catch(() => undefined).finally(() => setStopping(false)); }}>
        {stopping ? <Loader2 className="size-4 animate-spin" /> : <Square className="size-3 fill-current" />}Stop
      </button>
    </div>
  );
}

/** Opens the "Start an analysis" dialog from any page. */
export const useStart = () => useOutletContext<() => void>();

export default function Layout() {
  const { newAlerts } = useLive();
  const theme = useTheme();
  const [starting, setStarting] = useState(false);
  const open = useCallback(() => setStarting(true), []);
  return (
    <div className="flex min-h-full flex-col">
      <header className="on-deep bg-deep">
        <div className="wrap flex flex-wrap items-center gap-x-3 gap-y-1 py-3 sm:gap-x-8 lg:flex-nowrap">
          <Logo />
          <nav aria-label="Main" className="order-last -mx-3 flex w-[calc(100%+24px)] overflow-x-auto [scrollbar-width:none] lg:order-none lg:mx-0 lg:w-auto lg:flex-1">
            {NAV.map(({ to, label, end }) => (
              <NavLink key={to} to={to} end={end} className={({ isActive }) => clsx(
                "relative flex h-11 shrink-0 items-center px-3.5 text-[15px] transition-colors",
                isActive ? "font-medium text-white after:absolute after:inset-x-3.5 after:bottom-1 after:h-[2px] after:bg-ice" : "text-ice-2 hover:text-white")}>
                {label}
                {to === "/alerts" && newAlerts > 0 && (
                  <span className="ml-2 rounded-full bg-hot px-1.5 text-[12.5px] leading-5 font-semibold text-deep" aria-label={`${newAlerts} new`}>
                    {newAlerts > 99 ? "99+" : newAlerts}
                  </span>
                )}
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex min-w-0 items-center gap-2">
            <SessionControl onStart={open} />
            <button className="grid size-10 shrink-0 place-items-center rounded-full text-ice-2 hover:bg-deep-2 hover:text-white"
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")} aria-label={theme === "dark" ? "Use light theme" : "Use dark theme"}>
              {theme === "dark" ? <Sun className="size-[18px]" /> : <Moon className="size-[18px]" />}
            </button>
          </div>
        </div>
      </header>
      <main className="flex-1"><Outlet context={open} /></main>
      {starting && <StartDialog onClose={() => setStarting(false)} />}
    </div>
  );
}
