// What attackers did on the honeypot: one row per connection, newest first. The usernames and
// passwords they tried are shown at once; the full conversation with the fake service on demand.
import { useState } from "react";
import { fmtTime } from "../lib/format";
import type { TrapSession } from "../lib/types";

export function trapSummary(s: TrapSession): string {
  if (s.logins.length) return `Tried ${s.logins.length} ${s.logins.length === 1 ? "login" : "logins"}, all refused`;
  if (s.client) return `Its program introduced itself as ${s.client}`;
  if (s.lines.some((l) => l.who === "attacker")) return "Typed something, then left";
  return s.ended === null ? "Connected, the trap is answering…" : "Connected and left at once: a scan checking what answers";
}

/** The conversation as a terminal shows it: what the attacker typed after a prompt stays on the prompt's line. */
function terminal(lines: TrapSession["lines"]) {
  const rows: { text: string; attacker: boolean }[][] = [];
  for (const l of lines) {
    const text = l.text.replace(/\r/g, "");
    const last = rows[rows.length - 1];
    if (l.who === "trap") for (const part of text.split("\n")) rows.push([{ text: part, attacker: false }]);
    else if (last?.length === 1 && /[:>$#]$/.test(last[0].text)) last.push({ text: ` ${text}`, attacker: true });
    else rows.push([{ text, attacker: true }]);
  }
  return rows;
}

export default function TrapLog({ sessions, limit = 8 }: { sessions: TrapSession[]; limit?: number }) {
  const [all, setAll] = useState(false);
  const shown = all ? sessions : sessions.slice(0, limit);
  return (
    <div>
      <ul className="divide-y divide-line" aria-live="polite">
        {shown.map((s) => <Row key={s.id} s={s} />)}
      </ul>
      {sessions.length > limit && (
        <button className="mt-3 text-[14px] font-medium text-traffic underline underline-offset-4" onClick={() => setAll((v) => !v)}>
          {all ? "Show fewer" : `Show all ${sessions.length}`}
        </button>
      )}
    </div>
  );
}

function Row({ s }: { s: TrapSession }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="py-3.5 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5">
        <p className="min-w-0">
          <span className="ip">{s.src_ip}</span><span className="px-1.5 text-ink-3" aria-hidden>→</span>
          <span className="font-medium">{s.service}</span><span className="text-ink-2"> on port {s.port}</span>
        </p>
        <span className="text-[13.5px] text-ink-2 tabular-nums">{fmtTime(s.time)}</span>
      </div>
      <p className="mt-0.5 text-[14px] text-ink-2">{trapSummary(s)}</p>
      {s.logins.length > 0 && (
        <p className="ip mt-1.5 flex flex-wrap gap-x-5 gap-y-1 text-attack-text" aria-label="Usernames and passwords tried">
          {s.logins.map(([user, password], i) => <span key={i}>{user} <span className="text-ink-3">/</span> {password}</span>)}
        </p>
      )}
      {s.lines.length > 0 && (
        <>
          <button className="mt-1.5 text-[13.5px] font-medium text-traffic underline underline-offset-4" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
            {open ? "Hide the conversation" : "Show the conversation"}
          </button>
          {open && (
            <div className="ip mt-2 border-l border-line-strong pl-3 text-[13px] leading-relaxed" aria-label="Conversation with the trap">
              {terminal(s.lines).map((row, i) => (
                <div key={i} className="whitespace-pre-wrap text-ink-2">
                  {row.map((seg, j) => seg.attacker
                    ? <span key={j} className="font-medium text-attack-text"><span className="sr-only"> attacker typed: </span>{seg.text}</span>
                    : <span key={j}>{seg.text || " "}</span>)}
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </li>
  );
}
