import { Fragment, useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Alerts: one queue for the SOC. "Threats" are incidents to act on now (rule code, subject, status, owner);
// "Findings" are posture gaps to fix (Microsoft 365, Active Directory); "All alerts" is the grouped alert stream.

interface Threat {
  id: number; code: string | null; severity: string; category: string; source: string; subject: string | null; title: string;
  status: string; owner: string | null; alerts: number; first_seen: string; last_seen: string;
}
interface Finding { code: string; severity: string; category: string; source: string; subject: string | null; title: string; steps: string | null; seen: string | null; link: string }
interface Stream { id: number; ts: string; count: number; severity: string; rule: string; rule_id: string; agent: string | null }
interface Queue { counts: Record<string, number>; threats: Threat[]; findings: Finding[]; alerts: Stream[]; categories: string[] }

const STATUS: Record<string, string> = { new: "Open", acknowledged: "Acknowledged", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };
type Tab = "threats" | "findings" | "alerts";

const PAGE: Record<string, string> = { "/ad": "Active Directory", "/identity": "M365 Security", "/endpoints": "Endpoint Security", "/darkweb": "Dark Web Monitoring" };

export function Alerts() {
  const nav = useNavigate();
  const [tab, setTab] = useState<Tab>("threats");
  const [status, setStatus] = useState("open");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState("");
  const [d, setD] = useState<Queue | null>(null);
  const [error, setError] = useState("");
  const [openFinding, setOpenFinding] = useState<string | null>(null);

  useEffect(() => {
    const p = new URLSearchParams({ status });
    if (severity) p.set("severity", severity);
    if (category) p.set("category", category);
    if (applied) p.set("q", applied);
    api<Queue>(`/alerts/queue?${p}`).then((r) => { setD(r); setError(""); }).catch((e: Error) => setError(e.message));
  }, [status, severity, category, applied]);

  const search = (e: FormEvent) => { e.preventDefault(); setApplied(q.trim()); };
  const c = d?.counts;

  return (
    <>
      <h1>Alerts</h1>
      {c && (
        <p className="queue-summary" aria-label="Open threats">
          <strong className="sev-text-critical">{c.critical} critical</strong> · <strong className="sev-text-high">{c.high} high</strong> · {c.medium} medium · {c.low} low open threats
        </p>
      )}
      <form className="row filters" onSubmit={search} aria-label="Filters">
        <label>Status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="open">Open and investigating</option><option value="closed">Closed</option><option value="all">All</option>
          </select>
        </label>
        <label>Severity
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any severity</option><option value="critical">Critical</option><option value="high">High</option>
            <option value="medium">Medium</option><option value="low">Low</option>
          </select>
        </label>
        <label>Category
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">Any category</option>
            {(d?.categories ?? []).map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
        </label>
        <label className="grow">Search<input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Rule, subject or title" /></label>
        <button type="submit">Apply</button>
      </form>
      {error && <p role="alert" className="error">{error}</p>}

      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === "threats"} onClick={() => setTab("threats")}>Threats (act now) {d ? d.threats.length : ""}</button>
        <button role="tab" aria-selected={tab === "findings"} onClick={() => setTab("findings")}>Findings {d ? d.findings.length : ""}</button>
        <button role="tab" aria-selected={tab === "alerts"} onClick={() => setTab("alerts")}>All alerts (24 h) {d ? d.alerts.length : ""}</button>
      </div>

      {d && tab === "threats" && (
        <>
          <p className="muted small">Attacks and suspicious activity that need someone now. Click a row to open it.</p>
          {d.threats.length === 0 ? <p className="muted">Nothing matches.</p> : (
            <div className="table-wrap">
              <table aria-label="Threats">
                <thead><tr><th>Last seen</th><th>Sev</th><th>Rule</th><th>Source</th><th>Subject</th><th>Title</th><th>Status</th><th>Owner</th></tr></thead>
                <tbody>
                  {d.threats.map((t) => (
                    <tr key={t.id} className="clickable" tabIndex={0} onClick={() => nav(`/incidents?id=${t.id}`)}
                      onKeyDown={(e) => { if (e.key === "Enter") nav(`/incidents?id=${t.id}`); }}>
                      <td title={fmtDateTime(t.last_seen)}>{fmtDateTime(t.last_seen)}</td>
                      <td><span className={`sev sev-${t.severity}`}>{t.severity}</span></td>
                      <td className="code-chip">{t.code ?? ""}</td>
                      <td>{t.source}</td>
                      <td className="mono small">{t.subject ?? ""}</td>
                      <td>#{t.id} {t.title}</td>
                      <td>{STATUS[t.status] ?? t.status}</td>
                      <td>{t.owner ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {d && tab === "findings" && (
        <>
          <p className="muted small">Weak settings to fix, from the Microsoft 365 posture check and the latest Active Directory assessment. Click a row for the steps.</p>
          {d.findings.length === 0 ? <p className="muted">Nothing matches.</p> : (
            <div className="table-wrap">
              <table aria-label="Findings">
                <thead><tr><th>Seen</th><th>Sev</th><th>Rule</th><th>Source</th><th>Subject</th><th>Title</th></tr></thead>
                <tbody>
                  {d.findings.map((f) => {
                    const key = `${f.code}-${f.title}`;
                    return (
                      <Fragment key={key}>
                        <tr className="clickable" tabIndex={0} onClick={() => setOpenFinding(openFinding === key ? null : key)}>
                          <td>{f.seen ? ago(f.seen) : ""}</td>
                          <td><span className={`sev sev-${f.severity}`}>{f.severity}</span></td>
                          <td className="code-chip">{f.code}</td>
                          <td>{f.source}</td>
                          <td className="mono small">{f.subject ?? ""}</td>
                          <td>{f.title}</td>
                        </tr>
                        {openFinding === key && (
                          <tr><td colSpan={6}>
                            {f.steps ? <p><strong>How to fix:</strong> {f.steps}</p> : null}
                            <a href={f.link} onClick={(e) => { e.preventDefault(); nav(f.link); }}>Open {PAGE[f.link] ?? "details"}</a>
                          </td></tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {d && tab === "alerts" && (
        d.alerts.length === 0 ? <p className="muted">No alerts in the last 24 hours{category ? " (the category filter applies to threats and findings)" : ""}.</p> : (
          <div className="table-wrap">
            <table className="compact" aria-label="All alerts">
              <thead><tr><th>Last seen</th><th>Sev</th><th>Rule</th><th>Host</th><th>Alert</th><th>Count</th></tr></thead>
              <tbody>
                {d.alerts.map((a) => (
                  <tr key={a.id}>
                    <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                    <td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                    <td className="code-chip">{a.rule_id}</td>
                    <td>{a.agent ?? ""}</td><td>{a.rule}</td><td>{a.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}
    </>
  );
}
