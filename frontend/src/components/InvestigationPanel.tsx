import { Fragment, useCallback, useEffect, useState } from "react";
import { api, type AiRequestRow, type AiStatus, type CheckStatus, type Investigation } from "../api";
import { can, useAuth } from "../auth";
import { fmtDateTime } from "../time";

// The automatic investigation of one incident (backend investigation.py): who is involved, what they did across every
// source 24 hours either side, attack-chain patterns and the checklist for this kind of incident. Read-only.

const CHECK: Record<CheckStatus, { label: string; cls: string }> = {
  found: { label: "Found", cls: "bad" }, clear: { label: "Clear", cls: "good" }, unknown: { label: "Not known", cls: "muted" },
};

function AiWriteUp({ id }: { id: number }) {
  const { me } = useAuth();
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [req, setReq] = useState<AiRequestRow | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setReq(await api<AiRequestRow | null>(`/incidents/${id}/ai-investigation`)); } catch { /* AI is optional */ }
  }, [id]);
  useEffect(() => {
    api<AiStatus>("/ai/status").then(setStatus).catch(() => undefined);
    void load();
  }, [load]);
  const running = req?.status === "running";
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(() => void load(), 4000);
    return () => window.clearInterval(t);
  }, [running, load]);
  if (!status?.enabled) return null;
  const ask = async () => {
    setError("");
    try { setReq(await api<AiRequestRow>(`/incidents/${id}/ai-investigation`, { method: "POST" })); } catch (e) { setError((e as Error).message); }
  };
  return (
    <div className="ai-summary" aria-label="AI investigation write-up">
      <div className="row-between">
        <h4>AI write-up <span className="ai-badge">Local model · verify before acting</span></h4>
        {can(me, "ai.investigate") && status.available && (
          <button className="ghost" disabled={running} onClick={() => void ask()}>
            {running ? "Writing…" : req ? "Write up again" : "Write up with local AI"}
          </button>
        )}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {running && <p className="muted small">The local model is reading the investigation. On this server that can take a few minutes.</p>}
      {req?.status === "error" && <p role="alert" className="error">AI write-up failed: {req.error}</p>}
      {req?.status === "ok" && (
        <>
          <div className="ai-text">{req.response}</div>
          <p className="muted small">{req.model} · asked by {req.username} · {fmtDateTime(req.finished_at ?? req.created_at)} · AI-generated from the investigation below</p>
        </>
      )}
    </div>
  );
}

export function InvestigationPanel({ id }: { id: number }) {
  const [inv, setInv] = useState<Investigation | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    setBusy(true);
    try {
      setInv(await api<Investigation>(`/incidents/${id}/investigation`));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, [id]);
  useEffect(() => void load(), [load]);

  const e = inv?.entities;
  const involved = e ? [
    ["Computers", e.computers], ["Internal addresses", e.internal_addresses],
    ["Outside addresses", e.outside_addresses], ["Accounts", e.accounts],
  ].filter(([, v]) => (v as string[]).length > 0) as [string, string[]][] : [];

  return (
    <section className="investigation" aria-label="Investigation">
      <div className="row-between">
        <h3>Investigation <span className="muted small">automatic, read-only</span></h3>
        <button className="ghost" disabled={busy} onClick={() => void load()}>{busy ? "Checking…" : "Check again"}</button>
      </div>
      {error && <p className="error">Investigation not available: {error}</p>}
      {!inv && !error && <p className="muted small">Looking at everything around this incident…</p>}
      {inv && (
        <>
          <p className="muted small">
            {inv.summary.found} found · {inv.summary.clear} clear · {inv.summary.unknown} not known ·
            {" "}{inv.timeline.total_alerts.toLocaleString()} alerts from {fmtDateTime(inv.timeline.start)} to {fmtDateTime(inv.timeline.end)}
            {Object.keys(inv.timeline.by_source).length > 0 && ` (${Object.entries(inv.timeline.by_source).map(([k, v]) => `${k} ${v.toLocaleString()}`).join(", ")})`}
          </p>
          {involved.length > 0 && (
            <dl className="facts">
              {involved.map(([k, v]) => (<Fragment key={k}><dt>{k}</dt><dd className="mono small">{v.join(", ")}</dd></Fragment>))}
            </dl>
          )}

          <h4>Checklist</h4>
          <ul className="checklist" aria-label="Investigation checklist">
            {inv.checks.map((c) => (
              <li key={c.id}>
                <span className={`pill ${CHECK[c.status].cls}`}>{CHECK[c.status].label}</span> <strong>{c.question}</strong>
                <div className="small">{c.answer}</div>
              </li>
            ))}
          </ul>

          <h4>Attack chains</h4>
          {inv.chains.length === 0
            ? <p className="muted small">No attack-chain pattern matched around this incident.</p>
            : (
              <ul className="chains" aria-label="Attack chains">
                {inv.chains.map((c) => (
                  <li key={c.id} className={`chain-${c.severity}`}>
                    <strong>{c.name}</strong> <span className={`sev sev-${c.severity}`}>{c.severity}</span>
                    <div className="small">{c.meaning}</div>
                    <ol className="small">
                      {c.steps.map((s, n) => <li key={n}>{fmtDateTime(s.ts)} · {s.source}: {s.text}</li>)}
                    </ol>
                  </li>
                ))}
              </ul>
            )}

          <details>
            <summary><strong>Timeline</strong> <span className="muted small">({inv.timeline.groups.length} kinds of activity{inv.timeline.truncated ? ", the most serious shown" : ""})</span></summary>
            <div className="table-wrap">
              <table className="compact" aria-label="Investigation timeline">
                <thead><tr><th>First</th><th>Last</th><th>Source</th><th>Activity</th><th>Host</th><th>Account</th><th>Count</th></tr></thead>
                <tbody>
                  {inv.timeline.groups.map((g, n) => (
                    <tr key={n} className={g.in_incident ? "in-incident" : undefined}>
                      <td>{fmtDateTime(g.first)}</td>
                      <td>{g.last !== g.first ? fmtDateTime(g.last) : ""}</td>
                      <td>{g.source_label}</td>
                      <td><span className={`sev sev-${g.severity}`}>{g.severity}</span> {g.rule}{g.in_incident ? <small className="muted"> · in this incident</small> : null}</td>
                      <td className="mono small">{g.host ?? ""}</td>
                      <td className="mono small">{g.account ?? ""}</td>
                      <td>{g.count.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>

          <AiWriteUp id={id} />
        </>
      )}
    </section>
  );
}
