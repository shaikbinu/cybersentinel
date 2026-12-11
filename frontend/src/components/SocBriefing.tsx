import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";

// Daily SOC briefing, written by the local AI once a day when it is idle (or on request): the last 24 hours and
// what to work on first. Advisory and labelled as AI-written; the incidents it names link to their evidence.

interface Priority { incident_id: number | null; action: string; title: string | null; severity: string | null; open: boolean }
export interface BriefingState {
  enabled?: boolean; running: boolean; error: string | null;
  briefing: null | { id: number; created_at: string; model: string | null; trigger: string; username: string;
    headline: string; summary: string; priorities: Priority[]; watch: string[] };
}

export function SocBriefing() {
  const { me } = useAuth();
  const [s, setS] = useState<BriefingState | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => { api<BriefingState>("/ai/briefing").then(setS).catch(() => setS(null)); }, []);
  useEffect(() => load(), [load]);
  useEffect(() => {
    if (!s?.running) return;
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [s?.running, load]);

  if (!s || s.enabled === false) return null;
  const b = s.briefing;
  const ask = async () => {
    setError("");
    try { setS(await api<BriefingState>("/ai/briefing", { method: "POST" })); } catch (e) { setError((e as Error).message); }
  };
  return (
    <section className="panel span-3 briefing" aria-label="Daily SOC briefing">
      <header className="panel-head">
        <h2>Daily SOC briefing <span className="ai-badge">Local AI · verify before acting</span></h2>
        {can(me, "ai.investigate") && (
          <button className="ghost small" disabled={s.running} onClick={() => void ask()}>{s.running ? "Writing…" : b ? "Write a new briefing" : "Write the briefing now"}</button>
        )}
      </header>
      <div className="panel-body">
        {error && <p role="alert" className="error">{error}</p>}
        {s.error && <p className="muted small">The last attempt failed: {s.error}</p>}
        {!b ? (
          <p className="muted">{s.running ? "The local model is writing today's briefing; this takes a minute or two." : "No briefing yet. It is written automatically once a day when the local AI is idle."}</p>
        ) : (
          <>
            <p className="briefing-headline"><strong>{b.headline}</strong></p>
            {b.summary && <p>{b.summary}</p>}
            {b.priorities.length > 0 && (
              <>
                <h3 className="small">Work on first</h3>
                <ol className="briefing-list">
                  {b.priorities.map((p, n) => (
                    <li key={n}>
                      {p.incident_id ? <Link to={`/incidents?id=${p.incident_id}`}>#{p.incident_id} {p.title}</Link> : null}
                      {p.incident_id && !p.open ? <span className="muted small"> (closed since)</span> : null}
                      {p.incident_id ? ": " : ""}{p.action}
                    </li>
                  ))}
                </ol>
              </>
            )}
            {b.watch.length > 0 && (
              <>
                <h3 className="small">Keep an eye on</h3>
                <ul className="briefing-list">{b.watch.map((w, n) => <li key={n}>{w}</li>)}</ul>
              </>
            )}
            <p className="muted small" title={fmtDateTime(b.created_at)}>
              Written {ago(b.created_at)}{b.model ? ` by ${b.model}` : ""}{b.trigger === "user" ? ` at the request of ${b.username}` : " automatically"}, from the last 24 hours of alerts and incidents. Every request is in the AI audit trail.
            </p>
          </>
        )}
      </div>
    </section>
  );
}
