// Interactive model test: draw a real labelled flow from the test set, see the verdict, then
// change its measurements and watch the decision move.
import clsx from "clsx";
import { Dices, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { fmtPct } from "../lib/format";
import { useAsync, useDebounced } from "../lib/hooks";
import { attackName, featureName, featureValue } from "../lib/knowledge";
import type { LabDraw, Verdict } from "../lib/types";
import { Opinions, reasonKind, Reasons } from "./Explain";
import { Empty, ErrorNote, Section } from "./ui";

const ORDER = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot", "Zero-day"];
const COMMON = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Flow IAT Max"];
const className = (c: string) => (c === "Zero-day" ? "Never seen before" : attackName(c));

const isRight = (d: LabDraw) => (d.truth.class === "Zero-day" ? d.verdict.is_alert : d.verdict.label === d.truth.class);

export default function TestBench() {
  const classes = useAsync(() => api.labClasses(), []);
  const model = useAsync(() => api.model(), []).data;
  const [draw, setDraw] = useState<LabDraw | null>(null);
  const [edit, setEdit] = useState<Record<string, number>>({});
  const [what, setWhat] = useState<Verdict | null>(null);
  const [score, setScore] = useState({ right: 0, total: 0 });
  const [error, setError] = useState<string | null>(null);
  const first = useRef(true);

  const pick = async (cls: string) => {
    setError(null);
    try {
      const d = await api.labDraw(cls);
      setDraw(d);
      setEdit({});
      setWhat(null);
      setScore((s) => ({ right: s.right + Number(isRight(d)), total: s.total + 1 }));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  useEffect(() => {
    if (classes.data && first.current) {
      first.current = false;
      void pick("DDoS");
    }
  }, [classes.data]);

  // re-score shortly after the last change
  const changes = useDebounced(edit, 250);
  useEffect(() => {
    if (!draw || !Object.keys(changes).length) return setWhat(null);
    let stale = false;
    api.labScore({ ...draw.features, ...changes })
      .then((v) => { if (!stale) { setWhat(v); setError(null); } })
      .catch((e: Error) => !stale && setError(e.message));
    return () => { stale = true; };
  }, [changes, draw]);

  if (classes.error) return <Empty title="The test flows are not on this computer">{classes.error}</Empty>;
  if (!classes.data) return <div className="min-h-[400px]" />;

  const v = what ?? draw?.verdict;
  const usable = new Set(model?.features ?? []);
  const fields = draw ? [...new Set([...draw.verdict.reasons.map((r) => r.feature), ...COMMON])].filter((f) => usable.has(f)).slice(0, 8) : [];

  return (
    <div className="space-y-10">
      <div>
        <p className="mb-3 text-ink-2">Draw a random flow whose true type is known:</p>
        <div className="flex flex-wrap gap-2">
          {ORDER.filter((c) => classes.data![c]).map((c) => (
            <button key={c} onClick={() => void pick(c)} className={clsx("btn", draw?.truth.class === c ? "btn-main" : "btn-line")}>
              {draw?.truth.class === c && <Dices className="size-4" />}{className(c)}
            </button>
          ))}
        </div>
      </div>
      <ErrorNote message={error} />

      {draw && v && (
        <>
          <div className="grid gap-px overflow-hidden rounded-2xl bg-deep-line text-ice sm:grid-cols-3">
            {([
              ["It really was", className(draw.truth.class), `Recorded as ${draw.truth.label.replace(/�/g, "-")} on ${draw.truth.day}`],
              [what ? "With your changes, the models say" : "The models say", attackName(v.label),
                v.label === "Unknown anomaly" ? "Flagged by the anomaly model" : `${fmtPct(v.confidence, 1)} sure`],
              ["Your draws so far", `${score.right} of ${score.total} right`, what ? "Changed flows are not counted" : isRight(draw) ? "This one was right" : "This one was wrong"],
            ] as const).map(([k, big, sub]) => (
              <div key={k} className="bg-deep p-6" aria-live="polite">
                <p className="text-[14px] text-ice-2">{k}</p>
                <p className="mt-1 font-display text-[26px] leading-tight font-medium text-white">{big}</p>
                <p className="mt-1 text-[14px] text-ice-2">{sub}</p>
              </div>
            ))}
          </div>

          <div className="grid gap-x-14 gap-y-12 lg:grid-cols-2">
            <div className="min-w-0 space-y-10">
              <Opinions v={v} />
              {v.reasons.length > 0
                ? <Section title="Why"><Reasons reasons={v.reasons} kind={reasonKind(v.source)} label={v.label} /></Section>
                : <p className="text-ink-2">Neither model raised an alarm, so there is nothing to explain.</p>}
            </div>
            <Section title="What if it were different?" note="Change a measurement and both models score the flow again. Values are changed one at a time, so some combinations could not occur on a real network."
              action={Object.keys(edit).length > 0 && <button className="btn btn-line h-9" onClick={() => setEdit({})}><RotateCcw className="size-4" />Reset</button>}>
              <div className="border-t border-line">
                {fields.map((f) => {
                  const original = draw.features[f];
                  const changed = edit[f] !== undefined;
                  return (
                    <div key={f} className="grid grid-cols-[minmax(0,1fr)_150px] items-center gap-4 border-b border-line py-2.5">
                      <label htmlFor={`f-${f}`} className="min-w-0 text-[14px]">
                        <span className={clsx("block", changed && "font-medium")}>{featureName(f)}</span>
                        <span className="text-[13.5px] text-ink-2">{changed ? `Was ${featureValue(f, original)}, now ${featureValue(f, edit[f])}` : featureValue(f, original)}</span>
                      </label>
                      <input id={`f-${f}`} type="number" min={0} className="field w-full text-right tabular-nums"
                        value={edit[f] ?? Number(original.toFixed(2))}
                        onChange={(e) => {
                          const n = e.target.valueAsNumber;
                          setEdit((cur) => {
                            const next = { ...cur };
                            if (Number.isFinite(n) && n >= 0) next[f] = n;
                            else delete next[f];
                            return next;
                          });
                        }} />
                    </div>
                  );
                })}
              </div>
              <p className="mt-3 text-[14px] text-ink-2">Times are entered in microseconds and sizes in bytes, the units the models use.</p>
            </Section>
          </div>
        </>
      )}
    </div>
  );
}
