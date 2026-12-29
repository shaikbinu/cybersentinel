import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Assets: one record per computer, merged from the SentinelOne and Wazuh agents, Active Directory and the internal
// addresses that only the firewall or the network sensor saw. Read-only; nothing is collected for this page.

interface Agent { status: string; version: string | null; last_seen: string | null; stale: boolean; mode: string | null; state: string | null; infected: boolean; groups: string[] }
interface Asset {
  name: string; kind: string; os: string | null; ips: string[]; last_user: string | null; agents: Record<string, Agent>;
  ad: { enabled: boolean; last_logon: string | null; is_dc: boolean; dns: string | null } | null; last_seen: string | null;
  open_incidents: number; alerts_7d: number; vulns: { critical: number; high: number; exploited: number; total: number }; gaps: string[];
}
interface Register {
  generated_at: string; sources: Record<string, boolean>;
  tiles: { assets: number; servers: number; domain_controllers: number; workstations: number; unknown: number; unknown_quiet?: number; unknown_min_alerts?: number; with_gaps: number; with_open_incidents: number };
  assets: Asset[];
}
interface Detail {
  asset: Asset;
  incidents: { id: number; code: string | null; severity: string; title: string; status: string; verdict: string | null; lane: string | null; handled_auto: boolean; last_seen: string; alerts: number }[];
  alerts: { source: string; rule_id: string; rule: string; level: number; count: number; last: string }[];
  vulnerabilities: { cve: string; severity: string; score: number | null; package: string; version: string | null; exploited: boolean; ransomware: boolean; fix_by: string | null }[];
  backup: { protected: boolean; machines: { name: string; last_run: string | null; last_result: string; last_success: string | null }[] } | null;
}

const AGENT: Record<string, string> = { sentinelone: "SentinelOne", wazuh: "Wazuh" };
const OPEN = ["new", "acknowledged", "investigating"];

function Sev({ s }: { s: string }) {
  return <span className={`sev sev-${s}`}>{s}</span>;
}

function Protection({ a }: { a: Asset }) {
  return (
    <table className="compact" aria-label="Protection">
      <thead><tr><th>Source</th><th>State</th><th>Last seen</th><th>Detail</th></tr></thead>
      <tbody>
        {Object.keys(AGENT).map((k) => {
          const g = a.agents[k];
          return (
            <tr key={k}>
              <td>{AGENT[k]}</td>
              <td>{g ? (g.stale ? <span className="sev sev-high">silent</span> : g.status) : <span className="sev sev-high">no agent</span>}</td>
              <td>{g?.last_seen ? ago(g.last_seen) : ""}</td>
              <td className="small">{g ? [g.version, g.mode ? `mode ${g.mode}` : "", g.infected ? "marked infected" : "", g.groups.join(" / ")].filter(Boolean).join(" · ") : ""}</td>
            </tr>
          );
        })}
        <tr>
          <td>Active Directory</td>
          <td>{a.ad ? (a.ad.enabled ? "joined" : "disabled") : <span className="muted">not found</span>}</td>
          <td>{a.ad?.last_logon ? ago(a.ad.last_logon) : ""}</td>
          <td className="small">{a.ad ? [a.ad.is_dc ? "domain controller" : "", a.ad.dns ?? ""].filter(Boolean).join(" · ") : ""}</td>
        </tr>
      </tbody>
    </table>
  );
}

function AssetPage({ name, back }: { name: string; back: () => void }) {
  const [d, setD] = useState<Detail | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    setD(null);
    api<Detail>(`/endpoints/assets/${encodeURIComponent(name)}`).then(setD).catch((e: Error) => setError(e.message));
  }, [name]);
  const a = d?.asset;
  const open = d?.incidents.filter((i) => OPEN.includes(i.status)) ?? [];
  return (
    <>
      <p><button className="linklike" onClick={back}>← All assets</button></p>
      {error && <p role="alert" className="error">{error}</p>}
      {!d && !error && <p className="muted">Loading…</p>}
      {d && a && (
        <>
          <h1>{a.name}</h1>
          <p className="muted small">
            {a.kind}{a.os ? ` · ${a.os}` : ""}{a.ips.length ? ` · ${a.ips.join(", ")}` : ""}{a.last_user ? ` · last user ${a.last_user}` : ""}
            {a.last_seen ? ` · last seen ${ago(a.last_seen)}` : ""}
          </p>
          <div className="kpis" aria-label="Asset summary">
            <div className="kpi"><span className="kpi-label">Open incidents</span><span className="kpi-value">{open.length}</span><span className="kpi-sub">{d.incidents.length} in 30 days</span></div>
            <div className="kpi"><span className="kpi-label">Alerts, 7 days</span><span className="kpi-value">{a.alerts_7d}</span><span className="kpi-sub">endpoint, firewall and network</span></div>
            <div className="kpi"><span className="kpi-label">Vulnerabilities</span><span className="kpi-value">{a.vulns.total}</span><span className="kpi-sub">{a.vulns.critical} critical, {a.vulns.exploited} exploited in the wild</span></div>
            <div className="kpi"><span className="kpi-label">Coverage gaps</span><span className="kpi-value">{a.gaps.length}</span><span className="kpi-sub">{a.gaps.length ? "see below" : "none found"}</span></div>
          </div>

          <h2>Coverage gaps ({a.gaps.length})</h2>
          {a.gaps.length === 0 ? <p className="muted">None found.</p> : <ul aria-label="Coverage gaps">{a.gaps.map((g) => <li key={g}>{g}</li>)}</ul>}

          <h2>Protection</h2>
          {a.kind === "unknown device" ? <p className="muted">No agent reports this address, so nothing is known about the device itself.</p> : <div className="table-wrap"><Protection a={a} /></div>}
          {d.backup && (
            <p className="small">
              Backup (Veeam, 7 days): {d.backup.machines.length === 0 ? "none reported under this name. Veeam lists virtual machines by their VM name, which can differ from the host name: check the Backup Security page." : d.backup.machines.map((m) => `${m.name}: last run ${m.last_result}${m.last_run ? ` ${ago(m.last_run)}` : ""}${m.last_success ? `, last success ${ago(m.last_success)}` : ", no success in this time"}`).join("; ")}
            </p>
          )}

          <h2>Incidents, 30 days ({d.incidents.length})</h2>
          {d.incidents.length === 0 ? <p className="muted">None.</p> : (
            <div className="table-wrap">
              <table aria-label="Incidents on this asset">
                <thead><tr><th>Incident</th><th>Severity</th><th>State</th><th>Verdict</th><th>Alerts</th><th>Last seen</th></tr></thead>
                <tbody>
                  {d.incidents.map((i) => (
                    <tr key={i.id}>
                      <td><Link to={`/incidents?id=${i.id}`}>#{i.id} {i.title}</Link></td>
                      <td><Sev s={i.severity} /></td>
                      <td>{i.handled_auto && OPEN.includes(i.status) ? "handled automatically" : i.status}</td>
                      <td>{i.verdict ?? ""}</td><td>{i.alerts}</td><td title={fmtDateTime(i.last_seen)}>{ago(i.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Alerts by rule, 7 days ({d.alerts.length})</h2>
          {d.alerts.length === 0 ? <p className="muted">None.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Alerts on this asset">
                <thead><tr><th>Source</th><th>Rule</th><th>Level</th><th>Count</th><th>Last</th></tr></thead>
                <tbody>
                  {d.alerts.map((r) => (
                    <tr key={`${r.source}:${r.rule_id}`}>
                      <td>{r.source}</td><td>{r.rule} <span className="muted small mono">{r.rule_id}</span></td><td>{r.level}</td><td>{r.count}</td><td>{ago(r.last)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Vulnerabilities ({a.vulns.total})</h2>
          {d.vulnerabilities.length === 0 ? <p className="muted">None reported by the Wazuh vulnerability detector.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Vulnerabilities on this asset">
                <thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Package</th><th>Version</th><th>Exploited in the wild</th></tr></thead>
                <tbody>
                  {d.vulnerabilities.map((v) => (
                    <tr key={`${v.cve}:${v.package}`}>
                      <td className="mono small">{v.cve}</td><td><Sev s={v.severity} /></td><td>{v.score ?? ""}</td>
                      <td className="mono small">{v.package}</td><td className="mono small">{v.version}</td>
                      <td>{v.exploited ? <><span className="sev sev-critical">yes</span>{v.ransomware ? " used by ransomware" : ""}{v.fix_by ? <span className="muted small"> CISA fix-by {v.fix_by}</span> : null}</> : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {a.vulns.total > d.vulnerabilities.length && <p className="muted small">The first {d.vulnerabilities.length} of {a.vulns.total}, exploited ones first. The Vulnerabilities page has the rest.</p>}
            </div>
          )}
        </>
      )}
    </>
  );
}

export function Assets() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("asset");
  const [d, setD] = useState<Register | null>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [show, setShow] = useState("all");
  const [tab, setTab] = useState<"computers" | "unknown">("computers");
  useEffect(() => { api<Register>("/endpoints/assets").then(setD).catch((e: Error) => setError(e.message)); }, []);

  if (selected) return <AssetPage name={selected} back={() => setParams({})} />;

  const f = q.trim().toLowerCase();
  const rows = (d?.assets ?? []).filter((a) => (tab === "unknown" ? a.kind === "unknown device" : a.kind !== "unknown device")
    && (tab === "unknown" || show === "all" || (show === "gaps" ? a.gaps.length > 0 : show === "incidents" ? a.open_incidents > 0 : a.kind === show))
    && (!f || [a.name, a.os, a.last_user, a.kind, ...a.ips].some((v) => (v ?? "").toLowerCase().includes(f))));
  const t = d?.tiles;
  return (
    <>
      <h1>Assets</h1>
      <p className="muted small">One record per computer, merged from the SentinelOne and Wazuh agents, Active Directory and the internal addresses that only the firewall or the network sensor saw this week. Read-only. Click a computer for everything known about it.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {!d && !error && <p className="muted">Loading…</p>}
      {d && t && (
        <>
          <div className="kpis" aria-label="Asset summary">
            <div className="kpi"><span className="kpi-label">Assets</span><span className="kpi-value">{t.assets}</span><span className="kpi-sub">{t.domain_controllers} domain controllers, {t.servers} servers, {t.workstations} workstations</span></div>
            <div className="kpi"><span className="kpi-label">With open incidents</span><span className="kpi-value">{t.with_open_incidents}</span><span className="kpi-sub">listed first</span></div>
            <div className="kpi"><span className="kpi-label">With coverage gaps</span><span className="kpi-value">{t.with_gaps}</span><span className="kpi-sub">no agent, silent agent, not in AD; Wazuh counted on servers only</span></div>
            <div className="kpi"><span className="kpi-label">Unknown devices</span><span className="kpi-value">{t.unknown}</span><span className="kpi-sub">no agent; an open incident or {t.unknown_min_alerts ?? 10}+ detections in 7 days</span></div>
          </div>
          <div className="tabs incident-tabs" role="tablist" aria-label="Asset lists">
            <button role="tab" aria-selected={tab === "computers"} onClick={() => setTab("computers")}>Computers ({t.assets - t.unknown})</button>
            <button role="tab" aria-selected={tab === "unknown"} onClick={() => setTab("unknown")}>Unknown devices ({t.unknown})</button>
          </div>
          {tab === "unknown" && <p className="muted small">Internal addresses in firewall or network detections this week that no agent reports: a phone, printer, appliance or an unmanaged computer. Listed only with an open incident or at least {t.unknown_min_alerts ?? 10} detections{t.unknown_quiet ? `; ${t.unknown_quiet} quieter addresses are left out` : ""}.</p>}
          <div className="filters">
            {tab === "computers" && <label>Show <select value={show} onChange={(e) => setShow(e.target.value)}>
              <option value="all">All</option><option value="incidents">With open incidents</option><option value="gaps">With coverage gaps</option>
              <option value="domain controller">Domain controllers</option><option value="server">Servers</option><option value="workstation">Workstations</option>
            </select></label>}
            <label>Filter <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="name, address, user, OS" /></label>
            <span className="muted small">{rows.length} of {tab === "unknown" ? t.unknown : t.assets - t.unknown}</span>
          </div>
          {rows.length === 0 ? <p className="muted">Nothing in this view.</p> : (
            <div className="table-wrap">
              <table aria-label="Asset register">
                <thead><tr><th>Computer</th><th>Kind</th><th>Addresses</th><th>Last user</th><th>Agents</th><th>Open incidents</th><th>Alerts, 7 d</th><th>Vulnerabilities</th><th>Coverage gaps</th><th>Last seen</th></tr></thead>
                <tbody>
                  {rows.slice(0, 1000).map((a) => (
                    <tr key={a.name}>
                      <td><button className="linklike" onClick={() => setParams({ asset: a.name })}>{a.name}</button><div className="muted small">{a.os}</div></td>
                      <td>{a.kind}</td>
                      <td className="mono small">{a.ips.slice(0, 3).join(", ")}</td>
                      <td className="small">{a.last_user}</td>
                      <td className="small">{Object.keys(a.agents).map((k) => AGENT[k] ?? k).join(", ") || <span className="muted">none</span>}</td>
                      <td>{a.open_incidents || ""}</td>
                      <td>{a.alerts_7d || ""}</td>
                      <td className="small">{a.vulns.total ? `${a.vulns.critical} critical${a.vulns.exploited ? `, ${a.vulns.exploited} exploited` : ""}` : ""}</td>
                      <td className="small">{a.gaps.join("; ")}</td>
                      <td>{a.last_seen ? ago(a.last_seen) : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </>
  );
}
