import { X } from "lucide-react";
import { useEffect, useRef } from "react";
import { api } from "../lib/api";
import { endpoint, fmtBytes, fmtDuration, fmtInt, fmtTime, SERVICES } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { attackName, END_REASON, featureName, featureValue } from "../lib/knowledge";
import { Opinions, reasonKind, Reasons } from "./Explain";
import { ErrorNote, Facts, SeverityMark } from "./ui";

export default function FlowDrawer({ id, onClose }: { id: number; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const { data: f, error } = useAsync(() => api.flow(id), [id]);
  useEffect(() => {
    if (!ref.current?.open) ref.current?.showModal();       // <dialog>: focus trap and Esc key built in
  }, []);
  const flags = f ? Object.entries(f.tcp_flags).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(", ") : "";

  return (
    <dialog ref={ref} onClose={onClose} onClick={(e) => e.target === ref.current && ref.current.close()} aria-label="Flow details"
      className="drawer mr-0 h-full max-h-none w-full max-w-[640px] overflow-y-auto bg-raised p-0 text-ink">
      <div className="min-h-full p-6 sm:p-8">
        <div className="mb-6 flex items-start justify-between gap-4">
          <div>
            <p className="text-ink-2">Flow {id}</p>
            <h2 className="mt-1 text-[28px]">{f ? attackName(f.verdict.label) : "Loading…"}</h2>
            {f?.verdict.is_alert && <div className="mt-2"><SeverityMark severity={f.verdict.severity} /></div>}
          </div>
          <button className="btn btn-line w-10 px-0" onClick={() => ref.current?.close()} aria-label="Close"><X className="size-4" /></button>
        </div>
        <ErrorNote message={error} />
        {f && (
          <div className="space-y-9">
            <Facts items={[
              ["From", <span className="ip">{endpoint(f.src_ip, f.src_port)}</span>],
              ["To", <><span className="ip">{endpoint(f.dst_ip, f.dst_port)}</span>{SERVICES[f.dst_port] && ` (${SERVICES[f.dst_port]})`}</>],
              ["Protocol", flags ? `${f.protocol}, flags: ${flags}` : f.protocol],
              ["When", `${fmtTime(f.start, true)}, lasted ${fmtDuration(f.duration_s)}`],
              ["Packets", `${fmtInt(f.packets_fwd)} sent, ${fmtInt(f.packets_bwd)} received`],
              ["Content size", fmtBytes(f.payload_bytes)],
              ["Ended", END_REASON[f.end_reason] ?? f.end_reason],
            ]} />
            <Opinions v={f.verdict} />
            {f.verdict.reasons.length > 0 && (
              <section>
                <h2 className="mb-2">Why it was flagged</h2>
                <Reasons reasons={f.verdict.reasons} kind={reasonKind(f.verdict.source)} label={f.verdict.label} />
              </section>
            )}
            {f.features && (
              <details>
                <summary className="font-display text-[17px] font-medium">All 40 measurements of this flow</summary>
                <table className="grid-table mt-3">
                  <tbody>
                    {Object.entries(f.features).map(([k, v]) => (
                      <tr key={k} title={k}><td className="text-ink-2">{featureName(k)}</td><td className="num">{featureValue(k, v)}</td></tr>
                    ))}
                  </tbody>
                </table>
              </details>
            )}
          </div>
        )}
      </div>
    </dialog>
  );
}
