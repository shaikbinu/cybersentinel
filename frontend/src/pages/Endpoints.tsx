import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { Bars } from "../components/Bars";
import { ago, fmtDateTime } from "../time";

// Endpoint Security: Wazuh and SentinelOne agents (health, versions, coverage), coverage against Active Directory,
// and SentinelOne threats. What the SentinelOne console itself reports is shown, so a quiet tenant reads as quiet.

interface Reported { at?: string; error?: string; threats_24h?: number | null; threats_30d?: number | null; threats_365d?: number | null; threats_all?: number | null; unresolved?: number | null; star_30d?: number | null; star_error?: string }
interface Connector {
  source: string; label: string; state: "connected" | "degraded" | "not_connected"; problem: string | null;
  configured: boolean; enabled: boolean; last_success: string | null; last_attempt: string | null;
  agents: number; active: number; stale: number; outdated: number; latest_version: string | null; agents_updated: string | null;
  threats: number | null; threats_last_pass: number | null; new_last_pass: number | null; star_error?: string | null;
  reported?: Reported | null; console: string | null;
}
interface Agent { source: string; name: string; ip: string | null; os: string | null; status: string; version: string | null; groups: string[]; last_seen: string | null; stale: boolean; outdated?: boolean }
interface Threat { id: number; ts: string; severity: string; rule: string; host: string | null; ip: string | null; status: string | null; file: string | null; kind?: string }
interface Top { value: string; count: number }
interface Gap { name: string; dns: string | null; os: string | null; last_logon: string | null }
interface Attention { kind: "offline" | "duplicate" | "no_address"; source: string; name: string; ip: string | null; last_seen: string | null; detail: string }
interface Summary {
  days: number; connectors: Connector[]; agents: Agent[]; threats: Threat[];
  tiles?: { hosts: number; agents: number; active: number; offline: number; outdated: number; edr_coverage: number | null; edr_coverage_basis: "ad" | "agents" };
  breakdown?: Record<string, { os: Top[]; groups: Top[]; versions: Top[] }>;
  attention?: Attention[];
  ad?: { assessed_at: string | null; computers: number; active: number; active_days: number; with_sentinelone: number; with_wazuh: number; missing_sentinelone: Gap[]; missing_wazuh: Gap[]; sentinelone_not_in_ad: number } | null;
  coverage: { both: number; wazuh_only: string[]; sentinelone_only: string[] } | null;
  open_incidents?: { id: number; code: string | null; severity: string; title: string; status: string; subject: string | null; last_seen: string; alerts: number }[];
  top_alerts?: { source: string; rule_id: string; rule: string; host: string | null; level: number; count: number; last: string }[];
  missing_edr?: { name: string; os: string | null; seen: string | null; why: string }[];
  sysmon?: SysmonCoverage;
}
type SysmonState = "ok" | "not_collected" | "missing" | "unknown";
interface SysmonCoverage {
  checked_at: string | null; error: string | null; started: boolean; counts: Record<SysmonState, number>;
  computers: { name: string; ip: string | null; os: string | null; state: SysmonState; detail: string; last_event: string | null }[];
}
const SYSMON: Record<SysmonState, [string, string]> = {
  ok: ["Running, collected", "status-ok"], not_collected: ["Running, Wazuh does not read the log", "status-degraded"],
  missing: ["Not running", "status-down"], unknown: ["Not known yet", ""],
};

function SysmonSection({ s }: { s: SysmonCoverage }) {
  const order: SysmonState[] = ["missing", "not_collected", "unknown", "ok"];
  const rows = [...s.computers].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || a.name.localeCompare(b.name));
  return (
    <section aria-label="Sysmon coverage">
      <h2>Sysmon (Windows process monitoring)</h2>
      <p className="muted small">Sysmon records which program started which, with its command line, on Windows computers with a Wazuh agent; the Cyber Sentinel rules on the Wazuh server raise the suspicious ones (EP-13). Checked every 6 hours, read-only{s.checked_at ? `, last ${ago(s.checked_at)}` : ""}. Rollout steps: docs/runbooks/sysmon-rollout.md.</p>
      {s.error && <p className="error small">Last check: {s.error}</p>}
      {!s.started ? (
        <p>{s.computers.length === 0 ? "No Windows computer with a Wazuh agent seen this week." : `Not rolled out yet: none of the ${s.computers.length} Windows computer(s) with a Wazuh agent runs Sysmon${s.checked_at ? "" : " (or the first check has not run)"}. Once one does, the others are tracked as findings (EP-14).`}</p>
      ) : (
        <>
          <p><strong>{s.counts.ok}</strong> of {s.computers.length} Windows computer(s) run Sysmon and Wazuh collects it{s.counts.missing ? `; ${s.counts.missing} without Sysmon` : ""}{s.counts.not_collected ? `; ${s.counts.not_collected} where Wazuh does not read the log` : ""}{s.counts.unknown ? `; ${s.counts.unknown} not known yet` : ""}.</p>
          <div className="table-wrap">
            <table className="compact" aria-label="Sysmon by computer">
              <thead><tr><th>Computer</th><th>Sysmon</th><th>Operating system</th><th>Last Sysmon event in Wazuh</th></tr></thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.name}>
                    <td className="mono small">{c.name}</td>
                    <td><span className={`state-chip ${SYSMON[c.state][1]}`} title={c.detail}>{SYSMON[c.state][0]}</span></td>
                    <td className="small">{c.os ?? ""}</td>
                    <td title={c.last_event ? fmtDateTime(c.last_event) : ""}>{c.last_event ? ago(c.last_event) : "none this week"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

const STATE = { connected: "status-ok", degraded: "status-degraded", not_connected: "status-down" } as const;
const LABEL: Record<string, string> = { wazuh: "Wazuh", sentinelone: "SentinelOne" };
const KIND: Record<string, string> = { offline: "Offline", duplicate: "Duplicate host name", no_address: "No network address" };
const n = (v: number | null | undefined) => (v === null || v === undefined ? "not readable" : String(v));

function ConsoleReport({ r, starError }: { r: Reported | null | undefined; starError?: string | null }) {
  if (!r) return <small>Console totals: after the next hourly check</small>;
  if (r.error) return <small>Console totals not readable: {r.error}</small>;
  return (
    <>
      <small>Console reports (every status): {n(r.threats_30d)} threats in 30 days, {n(r.threats_365d)} in a year, {n(r.threats_all)} ever, {n(r.unresolved)} unresolved</small>
      <small>Detection-rule (STAR) alerts in 30 days: {r.star_30d === null || r.star_30d === undefined ? `not readable with this token${r.star_error || starError ? ` (${r.star_error ?? starError})` : ""}` : r.star_30d}</small>
    </>
  );
}

export function Endpoints() {
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [source, setSource] = useState("");
  const [filter, setFilter] = useState("");
  const [view, setView] = useState("sentinelone");
  const [kind, setKind] = useState("");
  useEffect(() => { api<Summary>("/endpoints/summary").then(setD).catch((e: Error) => setError(e.message)); }, []);
  const q = filter.trim().toLowerCase();
  const shown = (d?.agents ?? []).filter((a) => (!source || a.source === source)
    && (!q || [a.name, a.ip, a.os, a.status, a.version, ...a.groups].some((v) => (v ?? "").toLowerCase().includes(q))));
  const att = (d?.attention ?? []).filter((a) => !kind || a.kind === kind);
  const bd = d?.breakdown?.[view] ?? d?.breakdown?.[Object.keys(d?.breakdown ?? {})[0]];
  const t = d?.tiles;
  const nav = useNavigate();

  return (
    <>
      <h1>Endpoint Security</h1>
      <p className="muted small">Agents and detections from Wazuh and SentinelOne, read-only. SentinelOne is polled every minute for threats and detection-rule alerts, every 15 minutes for its agent list and every hour for the console's own totals.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && (
        <>
          {t && (
            <div className="kpis" aria-label="Endpoint summary">
              <div className="kpi"><span className="kpi-label">Hosts</span><span className="kpi-value">{t.hosts}</span><span className="kpi-sub">{t.agents} agents, {t.active} active</span></div>
              <div className="kpi"><span className="kpi-label">EDR coverage</span><span className="kpi-value">{t.edr_coverage === null ? "n/a" : `${t.edr_coverage}%`}</span><span className="kpi-sub">{t.edr_coverage_basis === "ad" ? `of computers in use in AD (${d.ad?.active ?? 0})` : "of hosts with any agent"}</span></div>
              <div className="kpi"><span className="kpi-label">Offline 7+ days</span><span className="kpi-value">{t.offline}</span><span className="kpi-sub">agents not seen for a week</span></div>
              <div className="kpi"><span className="kpi-label">Older agent version</span><span className="kpi-value">{t.outdated}</span><span className="kpi-sub">behind the newest version in use</span></div>
              <div className="kpi"><span className="kpi-label">Needs attention</span><span className="kpi-value">{d.attention?.length ?? 0}</span><span className="kpi-sub">offline, duplicates, no address</span></div>
            </div>
          )}

          <h2>Open endpoint incidents ({d.open_incidents?.length ?? 0})</h2>
          {(d.open_incidents?.length ?? 0) === 0 ? <p className="muted">None open.</p> : (
            <div className="table-wrap">
              <table aria-label="Open endpoint incidents">
                <thead><tr><th>Severity</th><th>Code</th><th>Incident</th><th>Host</th><th>Alerts</th><th>Last seen</th></tr></thead>
                <tbody>
                  {d.open_incidents?.map((i) => (
                    <tr key={i.id} className="clickable" onClick={() => nav(`/incidents?id=${i.id}`)}>
                      <td><span className={`sev sev-${i.severity}`}>{i.severity}</span></td>
                      <td><span className="code-chip">{i.code}</span></td>
                      <td>{i.title}</td><td className="mono small">{i.subject ?? ""}</td><td>{i.alerts}</td>
                      <td title={fmtDateTime(i.last_seen)}>{ago(i.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {(d.missing_edr?.length ?? 0) > 0 && (
            <>
              <h2><span className="sev sev-high">high</span> Computers in use without SentinelOne ({d.missing_edr?.length})</h2>
              <p className="muted small">Logged on to Active Directory or seen by Wazuh in the last 30 days, but no SentinelOne agent. Each is a high finding on Alerts (EP-06). <a href="/api/v1/endpoints/ad-gaps.csv?agent=sentinelone" download>Export CSV (AD computers)</a></p>
              <div className="table-wrap">
                <table className="compact" aria-label="Without SentinelOne">
                  <thead><tr><th>Computer</th><th>Seen by</th><th>Operating system</th><th>Last seen</th></tr></thead>
                  <tbody>
                    {d.missing_edr?.map((m) => (
                      <tr key={m.name}>
                        <td className="mono small">{m.name}</td><td>{m.why}</td><td className="small">{m.os ?? ""}</td>
                        <td title={m.seen ? fmtDateTime(m.seen) : ""}>{m.seen ? ago(m.seen) : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {d.sysmon && <SysmonSection s={d.sysmon} />}

          <h2>Top endpoint detections (24 hours)</h2>
          {(d.top_alerts?.length ?? 0) === 0 ? <p className="muted">No Wazuh or SentinelOne detection at level 7 or above in the last 24 hours.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Top endpoint detections">
                <thead><tr><th>Source</th><th>Detection</th><th>Host</th><th>Level</th><th>Events</th><th>Last</th></tr></thead>
                <tbody>
                  {d.top_alerts?.map((a) => (
                    <tr key={`${a.source}:${a.rule_id}:${a.host}`}>
                      <td>{LABEL[a.source] ?? a.source}</td><td>{a.rule} <small className="muted">#{a.rule_id}</small></td>
                      <td className="mono small">{a.host ?? ""}</td><td>{a.level}</td><td>{a.count}</td>
                      <td title={fmtDateTime(a.last)}>{ago(a.last)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Sources</h2>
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
                      {c.latest_version && <small>Newest version {c.latest_version}{c.outdated ? `; ${c.outdated} agent(s) older` : ""}</small>}
                      {c.threats !== null && <small>{c.threats} threat(s) and alert(s) stored in {d.days} days{c.threats_last_pass !== null ? `; last pass read ${c.threats_last_pass}` : ""}</small>}
                      {c.source === "sentinelone" && <ConsoleReport r={c.reported} starError={c.star_error} />}
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>

          {d.breakdown && Object.keys(d.breakdown).length > 0 && bd && (
            <>
              <h2>Agents by operating system, group and version</h2>
              <div className="tabs" role="tablist" aria-label="Breakdown source">
                {Object.keys(d.breakdown).map((s) => <button key={s} role="tab" aria-selected={(d.breakdown?.[view] ? view : Object.keys(d.breakdown ?? {})[0]) === s} onClick={() => setView(s)}>{LABEL[s] ?? s}</button>)}
              </div>
              <div className="three-col">
                <Bars label="Operating system" rows={bd.os} />
                <Bars label="Site / group" rows={bd.groups} />
                <Bars label="Agent version" rows={bd.versions} />
              </div>
            </>
          )}

          <h2>Coverage against Active Directory</h2>
          {!d.ad ? <p className="muted">No Active Directory computer list yet. It is kept from each AD assessment: run one on the Active Directory page, then this compares it with the agents.</p> : (
            <>
              <p>{d.ad.active} computers are in use in Active Directory (enabled, logged on in the last {d.ad.active_days} days{d.ad.assessed_at ? `, assessment ${ago(d.ad.assessed_at)}` : ""}). <strong>{d.ad.with_sentinelone}</strong> have SentinelOne and <strong>{d.ad.with_wazuh}</strong> have Wazuh. {d.ad.sentinelone_not_in_ad > 0 && <span className="muted">{d.ad.sentinelone_not_in_ad} SentinelOne host(s) are not in AD (workgroup or other domain).</span>}</p>
              <div className="two-col">
                <details>
                  <summary>Without SentinelOne ({d.ad.missing_sentinelone.length})</summary>
                  <p><a className="btn-link ghost" href="/api/v1/endpoints/ad-gaps.csv?agent=sentinelone" download>Export CSV</a></p>
                  <ul className="mono small">{d.ad.missing_sentinelone.map((g) => <li key={g.name}>{g.name} <span className="muted">{g.os ?? ""}{g.last_logon ? `, logon ${ago(g.last_logon)}` : ""}</span></li>)}</ul>
                </details>
                <details>
                  <summary>Without Wazuh ({d.ad.missing_wazuh.length})</summary>
                  <p><a className="btn-link ghost" href="/api/v1/endpoints/ad-gaps.csv?agent=wazuh" download>Export CSV</a></p>
                  <ul className="mono small">{d.ad.missing_wazuh.map((g) => <li key={g.name}>{g.name} <span className="muted">{g.os ?? ""}{g.last_logon ? `, logon ${ago(g.last_logon)}` : ""}</span></li>)}</ul>
                </details>
              </div>
            </>
          )}
          {d.coverage && (
            <p className="muted small">Between the two agents: {d.coverage.both} host(s) have both, {d.coverage.wazuh_only.length} only Wazuh{d.coverage.wazuh_only.length ? ` (${d.coverage.wazuh_only.join(", ")})` : ""}, {d.coverage.sentinelone_only.length} only SentinelOne.</p>
          )}

          <h2>Needs attention ({d.attention?.length ?? 0})</h2>
          {(d.attention?.length ?? 0) === 0 ? <p className="muted">Nothing: every agent checked in this week, no duplicates.</p> : (
            <>
              <div className="filters">
                <label>Show <select value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="">All</option>{Object.entries(KIND).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select></label>
              </div>
              <div className="table-wrap">
                <table className="compact" aria-label="Needs attention">
                  <thead><tr><th>Issue</th><th>Host</th><th>Source</th><th>IP</th><th>Last seen</th><th>Detail</th></tr></thead>
                  <tbody>
                    {att.slice(0, 500).map((a, i) => (
                      <tr key={`${a.kind}:${a.source}:${a.name}:${i}`}>
                        <td>{KIND[a.kind]}</td><td className="mono small">{a.name}</td><td>{LABEL[a.source] ?? a.source}</td>
                        <td className="mono small">{a.ip ?? ""}</td>
                        <td title={a.last_seen ? fmtDateTime(a.last_seen) : ""}>{a.last_seen ? ago(a.last_seen) : ""}</td>
                        <td className="small">{a.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          <h2>SentinelOne threats and detection-rule alerts ({d.days} days)</h2>
          {d.threats.length === 0 ? <p className="muted">None. {d.connectors.find((c) => c.source === "sentinelone")?.configured ? "The connector is reading; the console's own totals are shown on the SentinelOne card above." : "SentinelOne is not set up."}</p> : (
            <div className="table-wrap">
              <table aria-label="SentinelOne threats">
                <thead><tr><th>Time</th><th>Severity</th><th>Threat</th><th>Host</th><th>Status</th></tr></thead>
                <tbody>
                  {d.threats.map((x) => (
                    <tr key={x.id}>
                      <td title={fmtDateTime(x.ts)}>{ago(x.ts)}</td>
                      <td><span className={`sev sev-${x.severity}`}>{x.severity}</span></td>
                      <td>{x.rule}{x.file && <small className="muted mono"> {x.file}</small>}</td>
                      <td className="mono small">{x.host ?? ""}{x.ip ? ` ${x.ip}` : ""}</td>
                      <td>{(x.status ?? "").replace(/_/g, " ").toLowerCase()}</td>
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
            <label>Filter <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="name, IP, OS, group, version" /></label>
          </div>
          {shown.length === 0 ? <p className="muted">No agents.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Agents">
                <thead><tr><th>Name</th><th>Source</th><th>Status</th><th>IP</th><th>OS</th><th>Version</th><th>Group</th><th>Last seen</th></tr></thead>
                <tbody>
                  {shown.slice(0, 1000).map((a, i) => (
                    <tr key={`${a.source}:${a.name}:${a.ip}:${i}`}>
                      <td className="mono small">{a.name}</td>
                      <td>{LABEL[a.source] ?? a.source}</td>
                      <td>{a.status}{a.stale && <small className="muted"> (not seen 7+ days)</small>}</td>
                      <td className="mono small">{a.ip ?? ""}</td>
                      <td className="small">{a.os ?? ""}</td>
                      <td className="small">{a.version ?? ""}{a.outdated && <small className="muted"> (older)</small>}</td>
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
