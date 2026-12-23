// Why the detector decided what it decided.
import { api } from "../lib/api";
import { fmtPct } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { attackName, featureName, featureValue } from "../lib/knowledge";
import type { Reason, Verdict } from "../lib/types";

type Kind = "classifier" | "autoencoder" | "correlator";

// honeypot evidence is a few plain facts, laid out like the rules' counts
export const reasonKind = (source: string): Kind =>
  source === "correlator" || source === "honeypot" ? "correlator" : source === "autoencoder" ? "autoencoder" : "classifier";

export function Reasons({ reasons, kind, label }: { reasons: Reason[]; kind: Kind; label: string }) {
  const typical = useAsync(() => api.model(), []).data?.typical_benign;
  if (!reasons.length) return null;

  if (kind === "correlator") {
    return (
      <dl className="grid gap-x-8 gap-y-3 sm:grid-cols-2">
        {reasons.map((r) => (
          <div key={r.feature} className={Array.isArray(r.value) ? "sm:col-span-2" : undefined}>
            <dt className="text-[14px] text-ink-2">{featureName(r.feature)}</dt>
            <dd className={Array.isArray(r.value) ? "ip mt-0.5" : "font-display text-[22px] font-medium tabular-nums"}>
              {featureValue(r.feature, r.value)}
            </dd>
          </div>
        ))}
      </dl>
    );
  }

  const max = Math.max(...reasons.map((r) => Math.abs(r.contribution ?? 0)), 1e-9);
  const shap = kind === "classifier";
  return (
    <div>
      <p className="mb-4 max-w-[65ch] text-[14px] text-ink-2">
        {shap
          ? `The five measurements that mattered most (SHAP values). Pink (+) pushed the model towards “${attackName(label)}”, blue (−) pushed it away.`
          : "The measurements the anomaly model could not reproduce, with their share of the total error."}
      </p>
      <ul className="space-y-4">
        {reasons.map((r) => {
          const c = r.contribution ?? 0;
          const normal = typical?.[r.feature];
          return (
            <li key={r.feature}>
              <div className="flex items-baseline justify-between gap-4 text-[14px]">
                <span className="font-medium" title={r.feature}>{featureName(r.feature)}</span>
                <span className="shrink-0 tabular-nums">{shap ? `${c > 0 ? "+" : "−"}${Math.abs(c).toFixed(2)}` : fmtPct(c)}</span>
              </div>
              <div className="mt-1.5 h-3 rounded-r-[4px] bg-sunk">
                <div className={`h-full rounded-r-[4px] ${c >= 0 ? "bg-attack" : "bg-traffic"}`} style={{ width: `${(Math.abs(c) / max) * 100}%` }} />
              </div>
              <p className="mt-1 text-[13.5px] text-ink-2">
                {featureValue(r.feature, r.value)} here
                {normal !== undefined && `, around ${featureValue(r.feature, Math.round(normal * 100) / 100)} in normal traffic`}
              </p>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Two independent opinions: the classifier's best classes, and the anomaly score against its limit. */
export function Opinions({ v }: { v: Verdict }) {
  const probs = Object.entries(v.class_probs).sort((a, b) => b[1] - a[1]).slice(0, 3);
  if (!probs.length || v.anomaly_score == null || v.anomaly_threshold == null) {
    return (
      <p className="text-[14px] text-ink-2">
        This flow has no duration, so there are no rates or gaps for the models to score. The cross-flow rules still count it.
      </p>
    );
  }
  const ratio = v.anomaly_score / v.anomaly_threshold;
  const over = ratio > 1;
  return (
    <div className="grid gap-8 sm:grid-cols-2">
      <div>
        <h3 className="mb-2">Known-attack model</h3>
        <ul className="space-y-1.5">
          {probs.map(([c, p]) => (
            <li key={c} className="grid grid-cols-[7.5em_minmax(0,1fr)_3.6em] items-center gap-2 text-[14px]">
              <span className="truncate" title={attackName(c)}>{attackName(c)}</span>
              <span className="h-2.5 rounded-r-[4px] bg-sunk">
                <span className={`block h-full rounded-r-[4px] ${c === "Benign" ? "bg-traffic" : "bg-attack"}`} style={{ width: `${p * 100}%` }} />
              </span>
              <span className="text-right tabular-nums">{fmtPct(p, 1)}</span>
            </li>
          ))}
        </ul>
      </div>
      <div>
        <h3 className="mb-2">Anomaly model</h3>
        <div className="relative mt-3.5 h-2.5 rounded-r-[4px] bg-sunk">
          <div className={`h-full rounded-r-[4px] ${over ? "bg-attack" : "bg-traffic"}`} style={{ width: `${Math.min(100, ratio * 50)}%` }} />
          <div className="absolute -top-1 left-1/2 h-[18px] w-[2px] bg-ink" title="Limit" />
        </div>
        <p className="mt-3 text-[14px] text-ink-2">
          Score {v.anomaly_score.toFixed(3)}, {over ? `${ratio.toFixed(1)} times the limit` : "below the limit"} of {v.anomaly_threshold.toFixed(3)} (the vertical line).
        </p>
      </div>
    </div>
  );
}
