import { Activity } from "lucide-react";
import { useState } from "react";
import { fmtBits, fmtCompact, fmtInt, fmtTime } from "../lib/format";
import type { Stats } from "../lib/types";
import LineChart from "./LineChart";
import { Section, Segmented } from "./ui";

type Metric = "packets" | "bits" | "flows";

export default function TrafficChart({ stats, height = 250 }: { stats: Stats; height?: number }) {
  const [metric, setMetric] = useState<Metric>("packets");
  const { points, bucket_s: b } = stats.timeline;
  const value = (p: (typeof points)[number]) =>
    metric === "packets" ? p.packets / b : metric === "bits" ? (p.bytes * 8) / b : p.flows / b;
  const show = (v: number) => (metric === "bits" ? fmtBits(v) : v > 0 && v < 10 && !Number.isInteger(v) ? v.toFixed(1) : fmtCompact(v));
  const alertBuckets = points.map((p, i) => ({ i, n: p.alerts })).filter((m) => m.n > 0);
  return (
    <Section title="Traffic over time" icon={<Activity />}
      note={`Per second${alertBuckets.length ? ". Pink lines mark the moments alerts were raised." : "."}`}
      action={<Segmented label="Measure" value={metric} onChange={setMetric}
        options={[{ value: "packets", label: "Packets" }, { value: "bits", label: "Speed" }, { value: "flows", label: "Flows" }]} />}>
      <LineChart name="Traffic over time" height={height} area x={points.map((p) => p.t)}
        xLabel={(t) => fmtTime(t)} yLabel={show}
        series={[{ name: "Traffic", colour: "var(--traffic)", values: points.map(value) }]}
        marks={alertBuckets.map((m) => ({ i: m.i, text: `${m.n} ${m.n === 1 ? "alert" : "alerts"}` }))}
        tip={(i) => (
          <>
            <p className="text-ink-2">{fmtTime(points[i].t)}{b > 1 && ` + ${b} s`}</p>
            <p><b>{fmtInt(points[i].packets)}</b> packets</p>
            <p><b>{fmtBits((points[i].bytes * 8) / b)}</b></p>
            <p><b>{fmtInt(points[i].flows)}</b> flows ended</p>
          </>
        )} />
    </Section>
  );
}
