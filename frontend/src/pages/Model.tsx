import { ChartBar, ChartPie, Eraser, Grid3x3, Layers, Radar, TrendingDown, Trophy } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import LineChart from "../components/LineChart";
import TestBench from "../components/TestBench";
import { Bars, ErrorNote, PageHead, Section, Segmented } from "../components/ui";
import { api } from "../lib/api";
import { fmtCompact, fmtInt, fmtPct } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { attackName } from "../lib/knowledge";

type Tab = "try" | "results" | "features" | "training" | "data";
const TABS: { value: Tab; label: string }[] = [
  { value: "try", label: "Try it" }, { value: "results", label: "Results" }, { value: "features", label: "Feature study" },
  { value: "training", label: "Training" }, { value: "data", label: "Dataset" },
];
const cls = (c: string) => (c === "Benign" ? "Normal" : c);

interface Rates { "detection rate": number; "false-positive rate": number; "missed attacks": number; "false alarms": number }
interface Deployed { hybrid_test: Record<string, Rates>; zero_day: Record<string, Record<string, number>>; autoencoder_history: Epoch[]; xgboost_test_macro_f1: number }
interface Epoch { epoch: number; train_loss: number; val_loss: number }
interface Scores { macro_f1: number; detection_rate: number; false_positive_rate: number }
interface Test { test_set_size: number; xgboost: Scores; confusion_matrix: { labels: string[]; matrix: number[][] } }
type Ablation = Record<string, Scores & { features: number; f1: Record<string, number> }>;
type Train = Record<string, Scores & { train_seconds: number; inference_us_per_flow: number }>;
interface Prep { cleaning_log: { step: string; removed: number; remaining: number }[]; split_sizes: Record<string, number>; class_counts: Record<string, Record<string, number>> }

export default function Model() {
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((t) => t.value === params.get("tab"))?.value ?? "try") as Tab;
  return (
    <>
      <PageHead title="Model" action={<Segmented label="Section" value={tab} options={TABS} onChange={(t) => setParams(t === "try" ? {} : { tab: t }, { replace: true })} />}>Test the models on real recorded attacks, and see how they were trained and measured.</PageHead>
      <div className="page">
      {tab === "try" && <TestBench />}
      {tab === "results" && <Results />}
      {tab === "features" && <Features />}
      {tab === "training" && <Training />}
      {tab === "data" && <Dataset />}
      </div>
    </>
  );
}

function useReport<T>(name: string) {
  return useAsync(() => api.report<T>(name), [name]);
}

function Results() {
  const dep = useReport<Deployed>("deployed"), test = useReport<Test>("test");
  if (dep.error || test.error) return <ErrorNote message={dep.error ?? test.error} />;
  if (!dep.data || !test.data) return <div className="panel min-h-[400px]" />;
  const both = dep.data.hybrid_test["Hybrid (OR)"];
  const { labels, matrix } = test.data.confusion_matrix;
  const benign = matrix[0].reduce((a, b) => a + b, 0);
  const attacks = test.data.test_set_size - benign;
  return (
    <div className="space-y-6">
      <section className="panel">
        <h2 className="max-w-[60ch] text-[24px] leading-[1.15] tracking-[-0.015em] sm:text-[30px]">
          It catches {fmtPct(both["detection rate"], 1)} of known attacks, with {Math.round(both["false-positive rate"] * 1000)} false alarms per 1,000 normal flows
        </h2>
        <p className="mt-3 max-w-[100ch] text-[16px] text-ink-2">
          Measured once, at the end, on {fmtInt(test.data.test_set_size)} flows the models never saw in training. Of {fmtInt(attacks)} attacks
          it missed {fmtInt(both["missed attacks"])}; of {fmtInt(benign)} normal flows it wrongly flagged {fmtInt(both["false alarms"])}.
        </p>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="Attack types it had never seen" icon={<Radar />} tone="amber" note="Infiltration and Heartbleed were kept out of training completely, to test for unknown attacks. There are only 42 such flows, so treat these as rough.">
          <Bars max={1} labelWidth="52%" rows={["XGBoost", "Autoencoder", "Hybrid"].map((m) => ({
            key: m, label: { XGBoost: "Known-attack model alone", Autoencoder: "Anomaly model alone", Hybrid: "Both together" }[m],
            value: dep.data!.zero_day.ALL[m], text: fmtPct(dep.data!.zero_day.ALL[m], 1),
          }))} />
          <p className="mt-3 max-w-[60ch] text-[14px] text-ink-2">
            This is the hardest case in intrusion detection and the main limit of this system. The anomaly model finds some of what the known-attack model cannot.
          </p>
        </Section>
        <Section title="What each model contributes" icon={<Layers />} tone="aqua" note="Deployed models on the test set.">
          <table className="grid-table">
            <thead><tr><th>Model</th><th className="num">Attacks caught</th><th className="num">False alarms</th></tr></thead>
            <tbody>
              {Object.entries(dep.data.hybrid_test).map(([k, r]) => (
                <tr key={k}><td>{k === "Hybrid (OR)" ? "Both together" : k}</td><td className="num">{fmtPct(r["detection rate"], 2)}</td><td className="num">{fmtPct(r["false-positive rate"], 2)}</td></tr>
              ))}
            </tbody>
          </table>
        </Section>
      </div>

      <Section title="Where the known-attack model gets confused" icon={<Grid3x3 />} tone="pink"
        note="Each row is the true type, each column the model’s answer. Blue is correct, pink is a mistake. These counts are for the full 40-feature XGBoost model.">
        <Confusion labels={labels} matrix={matrix} />
      </Section>
    </div>
  );
}

function Confusion({ labels, matrix }: { labels: string[]; matrix: number[][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] table-fixed border-separate border-spacing-[3px] text-[14px] tabular-nums">
        <thead><tr><td className="w-28" />{labels.map((l) => <th key={l} className="pb-1 text-[13px] font-medium text-ink-2">{cls(l)}</th>)}</tr></thead>
        <tbody>
          {matrix.map((row, i) => {
            const sum = row.reduce((a, b) => a + b, 0);
            return (
              <tr key={labels[i]}>
                <th className="pr-3 text-right text-[13px] font-medium whitespace-nowrap text-ink-2">{cls(labels[i])}</th>
                {row.map((n, j) => {
                  const share = n / sum;
                  const strong = i === j;
                  const pct = strong ? 100 : Math.min(60, 12 + Math.sqrt(share) * 120);
                  return (
                    <td key={j} title={`${cls(labels[i])} called ${cls(labels[j])}: ${fmtInt(n)} (${fmtPct(share, 2)})`}
                      className="h-12 rounded-[5px] text-center"
                      style={{ background: n === 0 ? "var(--sunk)" : `color-mix(in oklab, var(${strong ? "--traffic" : "--attack"}) ${pct}%, var(--raised))`, color: n === 0 ? "var(--ink-3)" : strong ? "var(--btn-ink)" : "var(--ink)" }}>
                      {fmtInt(n)}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Features() {
  const { data, error } = useReport<Ablation>("ablation");
  if (error) return <ErrorNote message={error} />;
  if (!data) return <div className="panel min-h-[400px]" />;
  const names = ["All 40 measurements", "Without the port number", "Without TCP window sizes", "Behaviour only (default)"];
  const rows = Object.values(data);
  const classes = Object.keys(rows[0].f1);
  return (
    <div className="space-y-6">
      <section className="panel">
        <h2 className="max-w-[60ch] text-[24px] leading-[1.15] tracking-[-0.015em] sm:text-[30px]">The best test score was partly a shortcut, so the default model avoids it</h2>
        <p className="mt-3 max-w-[100ch] text-[16px] text-ink-2">
          The explanations showed the model leaning on the TCP window size, which mostly reveals the attacker’s operating system in this dataset,
          and on the port number. Both would mislead it on another network. Removing them costs some accuracy on the test set,
          but what remains describes how the traffic behaves.
        </p>
      </section>
      <Section title="Overall score by measurements used" icon={<ChartBar />} note="Macro F1 on the validation set: the average over all seven types, so rare attacks count as much as common ones. 1 is perfect.">
        <Bars max={1} labelWidth="min(38%, 280px)" rows={rows.map((r, i) => ({ key: names[i], label: names[i], value: r.macro_f1, text: r.macro_f1.toFixed(3) }))} />
      </Section>
      <Section title="Which attacks suffer" icon={<Grid3x3 />} tone="amber" note="F1 score per type. Darker cells are further from perfect. The botnet class is hit hardest: it is rare and relied most on those clues.">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] border-separate border-spacing-[3px] text-[14px] tabular-nums">
            <thead><tr><td />{classes.map((c) => <th key={c} className="pb-1 text-[13px] font-medium text-ink-2">{cls(c)}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => (
              <tr key={names[i]}>
                <th className="pr-3 text-left text-[14px] font-normal whitespace-nowrap">{names[i]}</th>
                {classes.map((c) => (
                  <td key={c} className="h-11 rounded-[5px] text-center" style={{ background: `color-mix(in oklab, var(--second) ${Math.min(60, (1 - r.f1[c]) * 100)}%, var(--sunk))` }}>{r.f1[c].toFixed(3)}</td>
                ))}
              </tr>
            ))}</tbody>
          </table>
        </div>
      </Section>
    </div>
  );
}

function Training() {
  const train = useReport<Train>("train"), dep = useReport<Deployed>("deployed"), model = useAsync(() => api.model(), []);
  if (train.error || dep.error) return <ErrorNote message={train.error ?? dep.error} />;
  if (!train.data || !dep.data) return <div className="panel min-h-[400px]" />;
  const h = dep.data.autoencoder_history;
  return (
    <div className="space-y-6">
      <Section title="Three classifiers, one winner" icon={<Trophy />} tone="amber" note="Same training data, compared on the validation set with all 40 measurements.">
        <div className="overflow-x-auto">
          <table className="grid-table min-w-[640px]">
            <thead><tr><th>Model</th><th className="num">Macro F1</th><th className="num">Attacks caught</th><th className="num">False alarms</th><th className="num">Training time</th><th className="num">Time per flow</th></tr></thead>
            <tbody>
              {Object.entries(train.data).map(([k, m]) => (
                <tr key={k} className={k === "XGBoost" ? "font-medium" : undefined}>
                  <td>{k}</td><td className="num">{m.macro_f1.toFixed(3)}</td><td className="num">{fmtPct(m.detection_rate, 2)}</td>
                  <td className="num">{fmtPct(m.false_positive_rate, 3)}</td><td className="num">{Math.round(m.train_seconds)} s</td><td className="num">{m.inference_us_per_flow.toFixed(1)} µs</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-4 max-w-[70ch] text-ink-2">
          XGBoost builds decision trees one after another, each correcting the mistakes of those before it. Training stops when the validation score stops improving
          {model.data && <>: the model in use now has {fmtInt(model.data.n_trees)} rounds of trees</>}.
        </p>
      </Section>
      <Section title={`The anomaly model learning what normal looks like, over ${h.length} rounds`} icon={<TrendingDown />}
        note="Average reconstruction error, on a logarithmic scale. Both lines falling together means it is learning general patterns, not memorising.">
        <LineChart name="Autoencoder training" log height={300} x={h.map((e) => e.epoch)} xLabel={(v) => `Round ${v}`} yLabel={(v) => (v >= 0.01 ? v.toFixed(v >= 0.1 ? 1 : 2) : String(Number(v.toPrecision(2))))}
          tip={(i) => <><p className="text-ink-2">Round {h[i].epoch}</p><p>Training <b>{h[i].train_loss.toFixed(4)}</b></p><p>Validation <b>{h[i].val_loss.toFixed(4)}</b></p></>}
          series={[{ name: "Training flows", colour: "var(--traffic)", values: h.map((e) => e.train_loss) }, { name: "Validation flows", colour: "var(--second)", values: h.map((e) => e.val_loss) }]} />
      </Section>
    </div>
  );
}

function Dataset() {
  const { data, error } = useReport<Prep>("preprocessing");
  if (error) return <ErrorNote message={error} />;
  if (!data) return <div className="panel min-h-[400px]" />;
  const counts = Object.entries(data.class_counts.train).filter(([k]) => k !== "TOTAL");
  const total = data.class_counts.train.TOTAL;
  const split = data.split_sizes;
  const log = data.cleaning_log;
  const friendly: Record<string, string> = {
    Loaded: "Loaded from CIC-IDS2017", "1": "Broken values (infinite or missing)", "2": "Impossible negative values",
    "3": "Useless or duplicate columns dropped", "4": "Rare attacks set aside for the unknown-attack test", "5": "Duplicate flows", "6": "Same measurements, conflicting labels",
  };
  return (
    <div className="space-y-6">
      <section className="panel">
        <h2 className="max-w-[60ch] text-[24px] leading-[1.15] tracking-[-0.015em] sm:text-[30px]">{(log[0].remaining / 1e6).toFixed(2)} million flows, cleaned to {(log[log.length - 1].remaining / 1e6).toFixed(2)} million</h2>
        <p className="mt-3 max-w-[100ch] text-[16px] text-ink-2">
          CIC-IDS2017 was recorded by the Canadian Institute for Cybersecurity over five days, with real attack tools run against a test network.
          Duplicates had to go: the same flow in both training and test data would make the score look better than it is.
        </p>
      </section>
      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="What cleaning removed" icon={<Eraser />} tone="aqua">
          <table className="grid-table">
            <thead><tr><th>Step</th><th className="num">Removed</th><th className="num">Left</th></tr></thead>
            <tbody>{log.map((l) => <tr key={l.step}><td>{friendly[l.step.split(".")[0]] ?? l.step}</td><td className="num">{l.removed ? fmtInt(l.removed) : "–"}</td><td className="num">{fmtInt(l.remaining)}</td></tr>)}</tbody>
          </table>
        </Section>
        <Section title="Training flows by type" icon={<ChartBar />} note={`Very uneven: ${fmtPct(counts.find(([k]) => k === "Benign")![1] / total)} are normal. Rare types get extra weight in training.`}>
          <Bars labelWidth="38%" rows={counts.map(([k, n]) => ({ key: k, label: attackName(k), value: n, text: fmtInt(n), attack: k !== "Benign" }))} />
        </Section>
      </div>
      <Section title="How it was divided" icon={<ChartPie />} tone="indigo" note="Every type keeps the same share in each part.">
        <div className="flex h-16 gap-[2px] text-[14px] font-medium text-white">
          {([["Training", split.train, "#2456e6"], ["Validation", split.val, "#0f7f8c"], ["Test", split.test, "#7a3fd0"]] as const).map(([k, n, c]) => (
            <div key={k} className="min-w-0 overflow-hidden rounded-[4px] px-3 py-2.5 leading-tight" style={{ flex: n, background: c }}>{k}<br /><span className="font-normal">{fmtCompact(n)}</span></div>
          ))}
        </div>
      </Section>
    </div>
  );
}
