// The network map: sources on the left, destinations on the right, one band per conversation.
// Band thickness grows with the square root of the traffic, so small attacks stay visible beside
// large downloads. Blue is traffic, orange is unusual, pink is a recognised attack.
import { useMemo, useState } from "react";
import { fmtBytes, fmtInt } from "../lib/format";
import { useWidth } from "../lib/hooks";
import { attackName } from "../lib/knowledge";
import type { GraphLink } from "../lib/types";

interface Node { id: string; label: string; ip: string | null; size: number; y: number; rank: number }
type Side = "source" | "target";

const COLOUR = ["var(--traffic)", "var(--second)", "var(--attack)"];           // by rank: normal, unusual, attack
const rankOf = (l: GraphLink) => (!l.attack ? 0 : l.attack === "Unknown anomaly" ? 1 : 2);
const shorten = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const keyOf = (l: GraphLink) => `${l.source}>${l.target}`;

function sourceLabel(l: GraphLink): string {
  if (l.source_kind === "host") return l.source_ip!;
  if (l.source_kind === "flood") return `${fmtInt(l.source_hosts)} one-off sources`;
  return "Other sources";
}

function layout(links: GraphLink[], height: number) {
  const max = Math.max(...links.map((l) => l.bytes), 1);
  const thick = (l: GraphLink) => Math.max(rankOf(l) === 2 ? 9 : 2, 30 * Math.sqrt(l.bytes / max));

  const column = (side: Side) => {
    const nodes = new Map<string, Node>();
    for (const l of links) {
      const id = l[side];
      const n = nodes.get(id) ?? {
        id, size: 0, y: 0, rank: 0,
        label: side === "source" ? sourceLabel(l) : l.target_ip ?? "Other hosts",
        ip: side === "source" ? l.source_ip : l.target_ip,
      };
      n.size += thick(l);
      n.rank = Math.max(n.rank, rankOf(l));
      nodes.set(id, n);
    }
    // attacks first, then the busiest; every host gets room for its label
    const list = [...nodes.values()].sort((a, b) => Number(b.rank === 2) - Number(a.rank === 2) || b.size - a.size);
    const rows = list.map((n) => Math.max(n.size, 18));
    const used = rows.reduce((a, b) => a + b, 0);
    const squeeze = Math.min(1, (height - 6 * list.length) / used);
    const gap = Math.min(30, (height - used * squeeze) / Math.max(1, list.length));
    let y = Math.max(0, (height - used * squeeze - gap * (list.length - 1)) / 2);
    list.forEach((n, i) => {
      n.size *= squeeze;
      n.y = y + (rows[i] * squeeze - n.size) / 2;
      y += rows[i] * squeeze + gap;
    });
    return { nodes, squeeze };
  };

  const src = column("source"), dst = column("target");
  const order = [...links].sort((a, b) =>
    src.nodes.get(a.source)!.y - src.nodes.get(b.source)!.y || dst.nodes.get(a.target)!.y - dst.nodes.get(b.target)!.y);
  const usedS = new Map<string, number>(), usedT = new Map<string, number>();
  const bands = order.map((link) => {
    const ts = thick(link) * src.squeeze, tt = thick(link) * dst.squeeze;
    const os = usedS.get(link.source) ?? 0, ot = usedT.get(link.target) ?? 0;
    usedS.set(link.source, os + ts);
    usedT.set(link.target, ot + tt);
    return {
      link, t: Math.min(ts, tt),
      y1: src.nodes.get(link.source)!.y + os + ts / 2,
      y2: dst.nodes.get(link.target)!.y + ot + tt / 2,
    };
  });
  return { sources: [...src.nodes.values()], targets: [...dst.nodes.values()], bands };
}

/** What the three band colours mean. */
export function MapKey() {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1 text-[13.5px] text-ink-2">
      {["Ordinary", "Unusual", "Attack"].map((t, i) => (
        <li key={t} className="flex items-center gap-2"><span className="h-2.5 w-5 rounded-[3px]" style={{ background: COLOUR[i] }} />{t}</li>
      ))}
    </ul>
  );
}

export default function FlowMap({ links, height = 440, live, onPick }: {
  links: GraphLink[]; height?: number; live?: boolean; onPick: (ip: string) => void;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<string | null>(null);          // id of a band or of a host
  const { sources, targets, bands } = useMemo(() => layout(links, height - 40), [links, height]);
  const narrow = width < 520;
  const lw = narrow ? 104 : 158;
  const x1 = lw, x2 = width - lw, mid = (x1 + x2) / 2;
  const shown = (l: GraphLink) => !hover || hover === keyOf(l) || hover === l.source || hover === l.target;
  const active = bands.find((b) => keyOf(b.link) === hover)?.link;

  // on a phone the tags share one column, so each sits at least one tag height below the last
  let lastTag = -Infinity;

  const host = (n: Node, side: Side) => {
    const left = side === "source";
    const on = bands.some((b) => b.link[side] === n.id && shown(b.link));
    return (
      <g key={n.id} opacity={on ? 1 : 0.3} onPointerEnter={() => setHover(n.id)}
        onClick={() => n.ip && onPick(n.ip)} style={{ cursor: n.ip ? "pointer" : "default" }}>
        <rect x={left ? 0 : x2} y={n.y - 4} width={lw} height={Math.max(n.size + 8, 20)} fill="transparent" />
        <rect x={left ? x1 - 4 : x2} y={n.y} width="4" height={Math.max(n.size, 3)} rx="1.5" fill={COLOUR[n.rank]} />
        <text x={left ? x1 - 12 : x2 + 12} y={n.y + n.size / 2 + 4.5} textAnchor={left ? "end" : "start"}
          fontSize={narrow ? 11 : 13} fill="var(--ink)" style={{ fontFamily: n.ip ? "var(--font-mono)" : undefined }}>
          {shorten(n.label, narrow ? 14 : 20)}<title>{n.label}</title>
        </text>
      </g>
    );
  };

  return (
    <div ref={ref} className="relative w-full" style={{ height }} onPointerLeave={() => setHover(null)}>
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label={`Network map with ${links.length} groups of conversations`}>
          <text x={x1} y="13" textAnchor="end" fontSize="13" fill="var(--ink-2)">Sources</text>
          <text x={x2} y="13" fontSize="13" fill="var(--ink-2)">Destinations</text>
          <g transform="translate(0 32)">
            {bands.map(({ link, t, y1, y2 }) => {
              const d = `M${x1},${y1}C${mid},${y1} ${mid},${y2} ${x2},${y2}`;
              const on = shown(link);
              return (
                <g key={keyOf(link)} onPointerEnter={() => setHover(keyOf(link))}>
                  <path d={d} fill="none" strokeWidth={t} stroke={COLOUR[rankOf(link)]}
                    opacity={!on ? 0.1 : rankOf(link) === 2 ? 0.82 : hover ? 0.75 : 0.42} style={{ transition: "opacity .15s" }} />
                  {(rankOf(link) === 2 || live) && on && (
                    <path className="travel" d={d} fill="none" strokeWidth={rankOf(link) === 2 ? 2.5 : 1.5} strokeLinecap="round"
                      stroke="#fff" opacity={rankOf(link) === 2 ? 0.95 : 0.5} />
                  )}
                  <path d={d} fill="none" stroke="transparent" strokeWidth={Math.max(t, 14)} />
                </g>
              );
            })}
            {bands.filter((b) => rankOf(b.link) === 2).map(({ link, y1, y2 }, i) => {
              // a point early on the curve, stepped sideways so neighbouring tags do not touch
              const u = narrow ? 0.5 : 0.26 + (i % 3) * 0.17, v = 1 - u;
              const x = v ** 3 * x1 + 3 * v * u * mid + u ** 3 * x2;
              let y = (v ** 3 + 3 * v * v * u) * y1 + (3 * v * u * u + u ** 3) * y2;
              if (narrow) lastTag = y = Math.max(y, lastTag + 27);
              const text = attackName(link.attack!);
              const tw = text.length * 7.4 + 20;
              return (
                <g key={keyOf(link)} pointerEvents="none" opacity={shown(link) ? 1 : 0.25}>
                  <rect x={x - tw / 2} y={y - 12} width={tw} height="24" rx="12" fill="var(--raised)" stroke="var(--attack)" strokeWidth="1" />
                  <text x={x} y={y + 4.5} textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--attack-text)">{text}</text>
                </g>
              );
            })}
            {sources.map((n) => host(n, "source"))}
            {targets.map((n) => host(n, "target"))}
          </g>
        </svg>
      )}
      {active && (
        <p className="pointer-events-none absolute bottom-0 left-1/2 max-w-full -translate-x-1/2 truncate rounded-lg bg-ink px-3 py-1.5 text-[13px] text-raised">
          {sourceLabel(active)} to {active.target_ip ?? "other hosts"}: <b>{fmtInt(active.flows)}</b> flows, <b>{fmtBytes(active.bytes)}</b>
        </p>
      )}
    </div>
  );
}
