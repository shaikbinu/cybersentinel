import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { fmtDateTime } from "../time";

// Compliance: ISO/IEC 27001:2022 Annex A controls that Cyber Sentinel can show technical evidence for, with what
// supports each one and what points to a gap. Read-only and indicative: not a certification or a full audit.

type State = "met" | "partial" | "gap" | "unknown";
interface Finding { code: string | null; severity: string; title: string; link: string | null }
interface Control { id: string; title: string; theme: string; covers: string; state: State; evidence: string; findings: Finding[]; more: number; link: string | null }
interface Result { standard: string; annex_a_total: number; controls: Control[]; counts: Record<State, number>; score: number | null; checked_at: string }

const STATE_TEXT: Record<State, string> = { met: "Evidence OK", partial: "Partly", gap: "Gap", unknown: "No data" };
const STATE_CHIP: Record<State, string> = { met: "good", partial: "warn", gap: "bad", unknown: "idle" };
const FILTERS: (State | "all")[] = ["all", "gap", "partial", "met", "unknown"];

export function Compliance() {
  const [r, setR] = useState<Result | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<State | "all">("all");
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => { api<Result>("/compliance/iso27001").then(setR).catch((x: Error) => setError(x.message)); }, []);
  const rows = r ? r.controls.filter((c) => filter === "all" || c.state === filter) : [];
  return (
    <>
      <h1>Compliance</h1>
      <p className="muted small">
        ISO/IEC 27001:2022 Annex A controls that Cyber Sentinel can show technical evidence for, from what it already monitors.
        This is an indication to prepare for an audit, not a certification: policies, people and physical controls need evidence from elsewhere.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {r && (
        <>
          <div className="kpis">
            <div className="kpi"><span className="kpi-label">Evidence score</span><span className="kpi-value">{r.score === null ? "–" : `${r.score}%`}</span><small className="muted">of the controls with data</small></div>
            <div className="kpi"><span className="kpi-label">Gaps</span><span className="kpi-value">{r.counts.gap}</span><small className="muted">high or critical findings</small></div>
            <div className="kpi"><span className="kpi-label">Partly met</span><span className="kpi-value">{r.counts.partial}</span><small className="muted">medium or low findings</small></div>
            <div className="kpi"><span className="kpi-label">Controls covered</span><span className="kpi-value">{r.controls.length}</span><small className="muted">of {r.annex_a_total} in Annex A; {r.counts.unknown} without data yet</small></div>
          </div>
          <div className="row" role="group" aria-label="Show controls" style={{ margin: "0.75rem 0" }}>
            {FILTERS.map((f) => (
              <button key={f} className={filter === f ? "" : "ghost"} aria-pressed={filter === f} onClick={() => setFilter(f)}>
                {f === "all" ? "All" : STATE_TEXT[f]}{f !== "all" && ` (${r.counts[f]})`}
              </button>
            ))}
          </div>
          <div className="table-wrap">
            <table aria-label="ISO 27001 controls">
              <thead><tr><th>Control</th><th>Theme</th><th>State</th><th>Evidence</th></tr></thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.id} className={open === c.id ? "selected" : ""}>
                    <td><strong className="mono">{c.id}</strong> {c.title}<br /><small className="muted">{c.covers}</small></td>
                    <td className="small">{c.theme}</td>
                    <td><span className={`chip ${STATE_CHIP[c.state]}`}>{STATE_TEXT[c.state]}</span></td>
                    <td className="small">
                      {c.evidence}
                      {c.findings.length > 0 && (
                        <>
                          {" "}<button className="linklike" onClick={() => setOpen(open === c.id ? null : c.id)} aria-expanded={open === c.id}>
                            {open === c.id ? "Hide findings" : `Show ${c.findings.length + c.more} finding(s)`}
                          </button>
                          {open === c.id && (
                            <ul className="compact-list">
                              {c.findings.map((f, i) => (
                                <li key={i}><span className={`sev sev-${f.severity}`}>{f.severity}</span> {f.code && <span className="mono">{f.code}</span>} {f.link ? <Link to={f.link}>{f.title}</Link> : f.title}</li>
                              ))}
                              {c.more > 0 && <li className="muted">and {c.more} more</li>}
                            </ul>
                          )}
                        </>
                      )}
                      {c.findings.length === 0 && c.link && <> {" "}<Link to={c.link}>Open</Link></>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small">Checked {fmtDateTime(r.checked_at)}. Evidence is read live from the other pages each time this page opens.</p>
        </>
      )}
    </>
  );
}
