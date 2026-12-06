import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Endpoint Security: Wazuh and SentinelOne agents (health and coverage) and SentinelOne threats. Each connector's
// last pass is shown, so a connected but quiet source is visibly working.

interface Connector {
  source: string; label: string; state: "connected" | "degraded" | "not_connected"; problem: string | null;
  configured: boolean; enabled: boolean; last_success: string | null; last_attempt: string | null;
  agents: number; active: number; stale: number; agents_updated: string | null;
  threats: number | null; threats_last_pass: number | null; new_last_pass: number | null; console: string | null;
}
interface Agent { source: string; name: string; ip: string | null; os: string | null; status: string; version: string | null; groups: string[]; last_seen: string | null; stale: boolean }
interface Threat { id: number; ts: string; severity: string; rule: string; host: string | null; ip: string | null; status: string | null; file: string | null }
interface Summary {
  days: number; connectors: Connector[]; agents: Agent[]; threats: Threat[];
  coverage: { both: number; wazuh_only: string[]; sentinelone_only: string[] } | null;
}

const STATE = { connected: "status-ok", degraded: "status-degraded", not_connected: "status-down" } as const;
const LABEL: Record<string, string> = { wazuh: "Wazuh", sentinelone: "SentinelOne" };

export function Endpoints() {
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [source, setSource] = useState("");
  const [filter, setFilter] = useState("");
  useEffect(() => { api<Summary>("/endpoints/summary").then(setD).catch((e: Error) => setError(e.message)); }, []);
  const q = filter.trim().toLowerCase();
  const shown = (d?.agents ?? []).filter((a) => (!source || a.source === source)
    && (!q || [a.name, a.ip, a.os, a.status, a.version, ...a.groups].some((v) => (v ?? "").toLowerCase().includes(q))));

  return (
    <>
      <h1>Endpoint Security</h1>
      <p className="muted small">Agents and detections from Wazuh and SentinelOne, read-only. SentinelOne is polled every minute for threats and every 15 minutes for its agent list.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && (
        <>
          <div className="tiles" aria-label="Endpoint connectors">
            {d.connectors.map((c) => (
              <div key={c.source} className={`tile ${c.configured ? STATE[c.state] : "status-down"}`}>
                <span className="dot" aria-hidden="true" />
                <div>
                  <strong>{c.label}</strong>
                  {!c.configured ? <small>Not set up (Integrations)</small> : (
                    <>
                      <small>{c.state === "connected" ? `Connected, last pass ${c.last_success ? ago(c.last_success) : ""}` : c.problem ?? "Waiting for the first pass"}</small>
                      <small>{c.agents} agents ({c.active} active{c.stale ? `, ${c.stale} not seen for 7+ days` : ""}){c.agents_updated ? `, list updated ${ago(c.agents_updated)}` : ""}</small>
                      {c.threats !== null && <small>{c.threats} threat(s) in {d.days} days{c.threats_last_pass !== null ? `; last pass read ${c.threats_last_pass}` : ""}</small>}
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>

          {d.coverage && (
            <>
              <h2>Coverage</h2>
              <p>{d.coverage.both} host(s) have both agents. {d.coverage.wazuh_only.length} only Wazuh, {d.coverage.sentinelone_only.length} only SentinelOne.</p>
              {d.coverage.wazuh_only.length > 0 && <details><summary>Without SentinelOne ({d.coverage.wazuh_only.length})</summary><p className="mono small">{d.coverage.wazuh_only.join(", ")}</p></details>}
              {d.coverage.sentinelone_only.length > 0 && <details><summary>Without Wazuh ({d.coverage.sentinelone_only.length})</summary><p className="mono small">{d.coverage.sentinelone_only.join(", ")}</p></details>}
            </>
          )}

          <h2>SentinelOne threats ({d.days} days)</h2>
          {d.threats.length === 0 ? <p className="muted">None. SentinelOne reported no threats in this period{d.connectors.find((c) => c.source === "sentinelone")?.configured ? " (the connector is reading, see above)" : ""}.</p> : (
            <div className="table-wrap">
              <table aria-label="SentinelOne threats">
                <thead><tr><th>Time</th><th>Severity</th><th>Threat</th><th>Host</th><th>Status</th></tr></thead>
                <tbody>
                  {d.threats.map((t) => (
                    <tr key={t.id}>
                      <td title={fmtDateTime(t.ts)}>{ago(t.ts)}</td>
                      <td><span className={`sev sev-${t.severity}`}>{t.severity}</span></td>
                      <td>{t.rule}{t.file && <small className="muted mono"> {t.file}</small>}</td>
                      <td className="mono small">{t.host ?? ""}{t.ip ? ` ${t.ip}` : ""}</td>
                      <td>{(t.status ?? "").replace(/_/g, " ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Agents</h2>
          <div className="filters">
            <label>Source <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="">All</option><option value="wazuh">Wazuh</option><option value="sentinelone">SentinelOne</option>
            </select></label>
            <label>Filter <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="name, IP, OS, group" /></label>
          </div>
          {shown.length === 0 ? <p className="muted">No agents.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Agents">
                <thead><tr><th>Name</th><th>Source</th><th>Status</th><th>IP</th><th>OS</th><th>Version</th><th>Group</th><th>Last seen</th></tr></thead>
                <tbody>
                  {shown.slice(0, 1000).map((a) => (
                    <tr key={`${a.source}:${a.name}:${a.ip}`}>
                      <td className="mono small">{a.name}</td>
                      <td>{LABEL[a.source] ?? a.source}</td>
                      <td>{a.status}{a.stale && <small className="muted"> (not seen 7+ days)</small>}</td>
                      <td className="mono small">{a.ip ?? ""}</td>
                      <td className="small">{a.os ?? ""}</td>
                      <td className="small">{a.version ?? ""}</td>
                      <td className="small">{a.groups.join(" / ")}</td>
                      <td title={a.last_seen ? fmtDateTime(a.last_seen) : ""}>{a.last_seen ? ago(a.last_seen) : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {shown.length > 1000 && <p className="muted small">Showing 1,000 of {shown.length}; narrow with the filter.</p>}
            </div>
          )}
        </>
      )}
    </>
  );
}
