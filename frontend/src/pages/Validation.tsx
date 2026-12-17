import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Security Validation: a read-only MITRE ATT&CK coverage map. For each technique: detected (alerts in the last 90
// days), covered (a connected source can see it, nothing fired) or blind (no connected source can see it).
// Nothing is simulated or run on any system.

type State = "detected" | "covered" | "blind";
interface Technique { id: string; name: string; tactic: string; state: State; alerts: number; last_seen: string | null; seen_by: string[]; sources: string[]; connected: string[]; missing: string[]; hunts: string[]; url: string }
interface Coverage { techniques: Technique[]; tactics: string[]; counts: Record<State, number>; visibility: number; connected: string[]; best_next: { source: string; closes: number } | null; window_days: number; checked_at: string }

const STATE_TEXT: Record<State, string> = { detected: "Detected", covered: "Visible", blind: "Blind spot" };

export function Validation() {
  const [c, setC] = useState<Coverage | null>(null);
  const [error, setError] = useState("");
  const [sel, setSel] = useState<string | null>(null);
  useEffect(() => { api<Coverage>("/validation/coverage").then(setC).catch((x: Error) => setError(x.message)); }, []);
  const t = c?.techniques.find((x) => x.id === sel) ?? null;
  return (
    <>
      <h1>Security Validation</h1>
      <p className="muted small">
        MITRE ATT&amp;CK coverage: for the techniques most used against organisations like yours, whether Cyber Sentinel can see them,
        from the sources connected and the alerts of the last 90 days. Read-only: nothing is simulated or run on any system.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {c && (
        <>
          <div className="kpis" aria-label="Coverage summary">
            <div className="kpi"><span className="kpi-label">Visibility</span><span className="kpi-value">{c.visibility}%</span>
              <span className="kpi-sub">of {c.techniques.length} techniques</span></div>
            <div className="kpi"><span className="kpi-label">Detected</span><span className="kpi-value">{c.counts.detected}</span>
              <span className="kpi-sub">alerts in the last {c.window_days} days</span></div>
            <div className="kpi"><span className="kpi-label">Visible, not yet seen</span><span className="kpi-value">{c.counts.covered}</span>
              <span className="kpi-sub">a source can see them</span></div>
            <div className={`kpi${c.counts.blind ? "" : " kpi-off"}`}><span className="kpi-label">Blind spots</span><span className="kpi-value">{c.counts.blind}</span>
              <span className="kpi-sub">no connected source</span></div>
          </div>
          <p className="small">
            Connected: {c.connected.length ? c.connected.join(", ") : <span className="muted">none yet</span>}.
            {c.best_next && <> Connecting <strong>{c.best_next.source}</strong> would close {c.best_next.closes} blind spot(s).</>}
          </p>
          <div className="row small" aria-hidden="true" style={{ gap: "1rem", margin: "0.5rem 0" }}>
            {(Object.keys(STATE_TEXT) as State[]).map((s) => <span key={s}><span className={`attack-key attack-${s}`} /> {STATE_TEXT[s]}</span>)}
          </div>
          <div className="attack-map" role="list" aria-label="ATT&CK coverage map">
            {c.tactics.map((tac) => (
              <div key={tac} className="attack-col" role="listitem">
                <h3>{tac}</h3>
                {c.techniques.filter((x) => x.tactic === tac).map((x) => (
                  <button key={x.id} className={`attack-cell attack-${x.state}${sel === x.id ? " attack-sel" : ""}`} aria-pressed={sel === x.id}
                    title={`${x.id} ${x.name}: ${STATE_TEXT[x.state]}`} onClick={() => setSel(sel === x.id ? null : x.id)}>
                    <span className="mono">{x.id}</span> {x.name}{x.alerts > 0 && <small> · {x.alerts}</small>}
                  </button>
                ))}
              </div>
            ))}
          </div>
          {t && (
            <section className="card" aria-label={`Technique ${t.id}`}>
              <h2 style={{ marginTop: 0 }}><span className="mono">{t.id}</span> {t.name}</h2>
              <p><span className={`chip ${t.state === "detected" ? "good" : t.state === "covered" ? "warn" : "bad"}`}>{STATE_TEXT[t.state]}</span> {t.tactic}</p>
              {t.state === "detected" && <p>{t.alerts} alert(s) in the last {c.window_days} days from {t.seen_by.join(", ")}{t.last_seen && <>, last {ago(t.last_seen)} ({fmtDateTime(t.last_seen)})</>}.</p>}
              {t.state === "covered" && <p>{t.connected.join(", ")} can see this, but nothing has fired in {c.window_days} days. That is visibility, not proof: a rule may still be missing.</p>}
              {t.state === "blind" && <p>No connected source can see this. It needs {t.sources.join(" or ")}.</p>}
              {t.missing.length > 0 && t.state !== "blind" && <p className="small muted">Not connected yet that would also see it: {t.missing.join(", ")}.</p>}
              {t.hunts.length > 0 && <p className="small">Threat Hunting: {t.hunts.join(", ")}.</p>}
              <p className="small"><a href={t.url} target="_blank" rel="noreferrer noopener">About this technique on attack.mitre.org</a></p>
            </section>
          )}
          <p className="muted small">Checked {fmtDateTime(c.checked_at)}.</p>
        </>
      )}
    </>
  );
}
