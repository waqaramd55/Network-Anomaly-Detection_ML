// Line / area chart drawn at its real pixel size, with a crosshair and tooltip.
import { useState, type ReactNode } from "react";
import { useWidth } from "../lib/hooks";

export interface Series {
  name: string;
  colour: string;             // a CSS variable
  values: number[];
}

function niceTicks(max: number, count = 4): number[] {
  if (max <= 0) return [0, 1];
  const raw = max / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw)!;
  return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
}

function logTicks(min: number, max: number): number[] {
  const a = Math.floor(Math.log10(min)), b = Math.ceil(Math.log10(max));
  return Array.from({ length: b - a + 1 }, (_, i) => 10 ** (a + i));
}

export default function LineChart({ series, x, xLabel, yLabel, height = 240, area, log, marks, tip, name }: {
  series: Series[]; x: number[]; xLabel: (v: number) => string; yLabel: (v: number) => string; height?: number;
  area?: boolean; log?: boolean; name: string;
  marks?: { i: number; text: string }[];               // attack markers at data index i
  tip?: (i: number) => ReactNode;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const n = x.length;
  const left = 66, right = 12, top = 14, bottom = 28;
  const w = Math.max(0, width - left - right), h = height - top - bottom;
  const all = series.flatMap((s) => s.values);
  const ticks = log ? logTicks(Math.min(...all.filter((v) => v > 0)), Math.max(...all)) : niceTicks(Math.max(...all, 0));
  const yMax = ticks[ticks.length - 1], yMin = ticks[0];
  const px = (i: number) => left + (n < 2 ? w / 2 : (i / (n - 1)) * w);
  const py = (v: number) => {
    const share = log ? Math.log10(Math.max(v, yMin) / yMin) / (Math.log10(yMax / yMin) || 1) : v / yMax;
    return top + h - share * h;
  };
  const path = (vals: number[]) => vals.map((v, i) => `${i ? "L" : "M"}${px(i).toFixed(1)},${py(v).toFixed(1)}`).join("");
  const wanted = Math.min(n, Math.max(2, Math.floor(w / 110)));
  const xTicks = n < 2 ? [0] : [...new Set(Array.from({ length: wanted }, (_, k) => Math.round((k / (wanted - 1)) * (n - 1))))];
  const at = hover !== null && hover < n ? hover : null;

  return (
    <div>
      {series.length > 1 && (
        <div className="mb-2 flex flex-wrap gap-5 text-[13.5px] text-ink-2">
          {series.map((s) => (
            <span key={s.name} className="flex items-center gap-2">
              <span className="h-[3px] w-4 rounded-full" style={{ background: s.colour }} />{s.name}
            </span>
          ))}
        </div>
      )}
      <div ref={ref} className="relative" style={{ height }}>
        {width > 0 && n > 0 && (
          <svg width={width} height={height} role="img" aria-label={name} onPointerLeave={() => setHover(null)}
            onPointerMove={(e) => {
              const x0 = e.clientX - e.currentTarget.getBoundingClientRect().left - left;
              setHover(Math.min(n - 1, Math.max(0, Math.round((x0 / Math.max(w, 1)) * (n - 1)))));
            }}>
            {ticks.map((t) => (
              <g key={t}>
                <line x1={left} x2={width - right} y1={py(t)} y2={py(t)} stroke="var(--line)" />
                <text x={left - 10} y={py(t) + 4} textAnchor="end" fontSize="12.5" fill="var(--ink-3)">{yLabel(t)}</text>
              </g>
            ))}
            {xTicks.map((i, k) => (
              <text key={i} x={px(i)} y={height - 7} fontSize="12.5" fill="var(--ink-3)"
                textAnchor={k === 0 ? "start" : k === xTicks.length - 1 ? "end" : "middle"}>{xLabel(x[i])}</text>
            ))}
            {area && (
              <>
                <defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={series[0].colour} stopOpacity="0.32" /><stop offset="1" stopColor={series[0].colour} stopOpacity="0.03" /></linearGradient></defs>
                <path d={`${path(series[0].values)}L${px(n - 1)},${top + h}L${px(0)},${top + h}Z`} fill="url(#area)" />
              </>
            )}
            {series.map((s) => (
              <path key={s.name} d={path(s.values)} fill="none" stroke={s.colour} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
            ))}
            {marks?.map((m) => (
              <g key={m.i}>
                <line x1={px(m.i)} x2={px(m.i)} y1={top} y2={top + h} stroke="var(--attack)" strokeWidth="1.5" />
                <circle cx={px(m.i)} cy={py(series[0].values[m.i])} r="5" fill="var(--attack)" stroke="var(--raised)" strokeWidth="2" />
              </g>
            ))}
            {at !== null && (
              <g pointerEvents="none">
                <line x1={px(at)} x2={px(at)} y1={top} y2={top + h} stroke="var(--ink-3)" />
                {series.map((s) => (
                  <circle key={s.name} cx={px(at)} cy={py(s.values[at])} r="4.5" fill={s.colour} stroke="var(--raised)" strokeWidth="2" />
                ))}
              </g>
            )}
          </svg>
        )}
        {at !== null && (
          <div className="pointer-events-none absolute top-1 z-10 rounded-lg border border-line bg-raised px-3 py-2 text-[13px] whitespace-nowrap shadow-lg"
            style={px(at) > width / 2 ? { right: width - px(at) + 12 } : { left: px(at) + 12 }}>
            {tip ? tip(at) : (
              <>
                <p className="text-ink-2">{xLabel(x[at])}</p>
                {series.map((s) => <p key={s.name}>{s.name}: <b className="tabular-nums">{yLabel(s.values[at])}</b></p>)}
              </>
            )}
            {marks?.filter((m) => m.i === at).map((m) => <p key={m.i} className="text-attack-text">{m.text}</p>)}
          </div>
        )}
      </div>
    </div>
  );
}
