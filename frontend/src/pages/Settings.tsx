import clsx from "clsx";
import { Check, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { ErrorNote, Facts, PageTitle, Section, Segmented } from "../components/ui";
import { api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useLive } from "../lib/live";
import { setTheme, useTheme, type Theme } from "../lib/theme";
import type { FullSettings } from "../lib/types";

const MODELS = [
  { value: "behaviour" as const, name: "Behaviour only", text: "37 measurements of timing, size and rate. Best for real networks, because it ignores clues that only held in the training lab." },
  { value: "full" as const, name: "All measurements", text: "Adds the port number and TCP window sizes. Scores higher on the test dataset, but can be fooled on other networks." },
];

export default function Settings() {
  const { status, connection, refresh } = useLive();
  const theme = useTheme();
  const loaded = useAsync(() => api.settings(), []);
  const [s, setS] = useState<FullSettings | null>(null);
  const [limit, setLimit] = useState(0);
  const [idle, setIdle] = useState(30);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const take = (v: FullSettings) => {
    setS(v);
    setLimit(v.effective_threshold);
    setIdle(v.live_idle_timeout);
  };
  useEffect(() => { if (loaded.data) take(loaded.data); }, [loaded.data]);
  useEffect(() => {
    if (!saved) return;
    const t = window.setTimeout(() => setSaved(false), 2500);
    return () => window.clearTimeout(t);
  }, [saved]);

  const save = async (body: Parameters<typeof api.putSettings>[0]) => {
    setError(null);
    try {
      take(await api.putSettings(body));
      setSaved(true);
      void refresh().catch(() => undefined);
    } catch (e) {
      setError((e as Error).message);
      if (s) take(s);
    }
  };

  if (!s) return <div className="wrap py-10"><PageTitle title="Settings" /><ErrorNote message={loaded.error} /></div>;
  const ratio = limit / s.default_threshold;
  const changed = Math.abs(ratio - 1) > 0.005;

  return (
    <div className="wrap max-w-[980px]! py-10">
      <PageTitle title="Settings" action={<p aria-live="polite" className="flex h-10 items-center gap-2 text-ok">{saved && <><Check className="size-4" />Saved</>}</p>}>
        Changes are saved as you make them and last until the server restarts.
      </PageTitle>
      <div className="mb-6"><ErrorNote message={error} /></div>
      <div className="space-y-12">
        <Section title="Detection model" note={status?.busy ? "Stop the running analysis to switch models." : "Applies to the next analysis."}>
          <div role="radiogroup" aria-label="Detection model" className="grid gap-3 sm:grid-cols-2">
            {MODELS.map((m) => {
              const on = s.model === m.value;
              return (
                <button key={m.value} role="radio" aria-checked={on} disabled={status?.busy} onClick={() => !on && void save({ model: m.value })}
                  className={clsx("flex flex-col justify-start rounded-xl p-5 text-left outline-2 -outline-offset-2 disabled:cursor-not-allowed disabled:opacity-60", on ? "bg-sunk outline-ink" : "outline-line hover:bg-sunk")}>
                  <span className="flex items-center justify-between font-display text-[18px] font-medium">{m.name}{on && <Check className="size-5" aria-label="Selected" />}</span>
                  <span className="mt-1 block text-[14px] text-ink-2">{m.text}</span>
                </button>
              );
            })}
          </div>
        </Section>

        <Section title="Sensitivity to unusual traffic" note="How odd a flow must look before the anomaly model raises an alert. Takes effect at once, even while watching."
          action={changed && <button className="btn btn-line h-9" onClick={() => void save({ reset_threshold: true })}><RotateCcw className="size-4" />Recommended</button>}>
          <label htmlFor="limit" className="sr-only">Anomaly limit</label>
          <input id="limit" type="range" min={-1} max={1} step={0.01} value={Math.max(-1, Math.min(1, Math.log10(ratio)))}
            onChange={(e) => setLimit(s.default_threshold * 10 ** Number(e.target.value))}
            onPointerUp={() => void save({ threshold: limit })} onKeyUp={() => void save({ threshold: limit })}
            className="h-10 w-full accent-[var(--traffic)]" aria-valuetext={limit.toFixed(3)} />
          <div className="flex justify-between text-[14px] text-ink-2"><span>More alerts</span><span>Fewer alerts</span></div>
          <p className="mt-3">Limit <b className="tabular-nums">{limit.toFixed(3)}</b>{changed
            ? <span className="text-ink-2">, {ratio < 1 ? "more sensitive" : "less sensitive"} than the recommended {s.default_threshold.toFixed(3)}</span>
            : <span className="text-ink-2">, recommended. About 1 in 1,000 normal flows crosses it.</span>}</p>
        </Section>

        <Section title="When a quiet conversation counts as finished" note="Live watching only. Shorter shows results sooner; training used 120 seconds, so longer is closer to how the models learned.">
          <Segmented label="Seconds of silence" value={String(idle)} onChange={(v) => void save({ live_idle_timeout: Number(v) })}
            options={[15, 30, 60, 120].map((n) => ({ value: String(n), label: `${n} seconds` }))} />
        </Section>

        <Section title="Appearance">
          <Segmented<Theme> label="Theme" value={theme} onChange={setTheme} options={[{ value: "light", label: "Light" }, { value: "dark", label: "Dark" }]} />
        </Section>

        <Section title="System">
          <Facts items={[
            ["Server", connection === "open" ? "Connected" : "Offline"],
            ["Live watching", status?.admin ? "Available" : "Needs the server to be started as administrator"],
            ["Live messages skipped", `${status?.dropped_events ?? 0} (the full result is always loaded when an analysis ends)`],
            ["Privacy", "Only packet headers and sizes are analysed. Nothing leaves this computer."],
          ]} />
        </Section>
      </div>
    </div>
  );
}
