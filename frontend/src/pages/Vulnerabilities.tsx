import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDate, fmtDateTime } from "../time";

// Vulnerabilities: what the Wazuh vulnerability detector found on each host, read-only. CVEs that CISA lists as
// exploited in real attacks (Known Exploited Vulnerabilities) come first: those are the ones to patch first.

interface Cve {
  cve: string; severity: string; score: number | null; hosts: number; packages: string[]; published: string | null;
  description: string | null; reference: string | null; exploited: boolean; ransomware: boolean; kev_added: string | null; kev_due: string | null;
}
interface Host { host: string; os: string | null; critical: number; high: number; medium: number; low: number; exploited: number; total: number }
interface Summary {
  status: { last_success: string | null; last_attempt: string | null; last_error: string | null; rows: number };
  tiles: { cves: number; critical: number; high: number; exploited: number; ransomware: number; hosts_affected: number; hosts_with_exploited: number; hosts_scanned: number; wazuh_agents: number; findings: number };
  cves: Cve[]; hosts: Host[];
}
interface CveDetail { hosts: { host: string; os: string | null; package: string; version: string | null; detected_at: string | null }[] }
interface HostDetail { rows: { cve: string; severity: string; score: number | null; package: string; version: string | null; exploited: boolean }[] }

function Sev({ s }: { s: string }) {
  return <span className={`sev sev-${s}`}>{s}</span>;
}

function CveHosts({ cve }: { cve: string }) {
  const [d, setD] = useState<CveDetail | null>(null);
  useEffect(() => { api<CveDetail>(`/vulnerabilities/cve/${encodeURIComponent(cve)}`).then(setD).catch(() => setD({ hosts: [] })); }, [cve]);
  if (!d) return <p className="muted small">Loading…</p>;
  return (
    <table className="compact" aria-label={`Hosts with ${cve}`}>
      <thead><tr><th>Host</th><th>OS</th><th>Package</th><th>Version</th><th>Detected</th></tr></thead>
      <tbody>
        {d.hosts.map((h) => (
          <tr key={`${h.host}:${h.package}`}>
            <td>{h.host}</td><td className="small">{h.os}</td><td className="mono small">{h.package}</td><td className="mono small">{h.version}</td>
            <td>{h.detected_at ? fmtDate(h.detected_at) : ""}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function HostCves({ host }: { host: string }) {
  const [d, setD] = useState<HostDetail | null>(null);
  useEffect(() => { api<HostDetail>(`/vulnerabilities/host/${encodeURIComponent(host)}`).then(setD).catch(() => setD({ rows: [] })); }, [host]);
  if (!d) return <p className="muted small">Loading…</p>;
  return (
    <table className="compact" aria-label={`Vulnerabilities on ${host}`}>
      <thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Package</th><th>Version</th><th>Exploited</th></tr></thead>
      <tbody>
        {d.rows.slice(0, 500).map((r) => (
          <tr key={`${r.cve}:${r.package}`}>
            <td className="mono small">{r.cve}</td><td><Sev s={r.severity} /></td><td>{r.score ?? ""}</td>
            <td className="mono small">{r.package}</td><td className="mono small">{r.version}</td>
            <td>{r.exploited ? <span className="sev sev-critical">yes</span> : ""}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function CveTable({ cves }: { cves: Cve[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const [only, setOnly] = useState<"exploited" | "critical" | "all">(cves.some((c) => c.exploited) ? "exploited" : "all");
  const [q, setQ] = useState("");
  const rows = cves.filter((c) => (only === "all" || (only === "exploited" ? c.exploited : c.severity === "critical"))
    && (!q || `${c.cve} ${c.packages.join(" ")}`.toLowerCase().includes(q.trim().toLowerCase())));
  return (
    <>
      <div className="filters">
        <label>Show <select value={only} onChange={(e) => setOnly(e.target.value as typeof only)}>
          <option value="exploited">Actively exploited</option><option value="critical">Critical</option><option value="all">All</option>
        </select></label>
        <label>Filter <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE or package" /></label>
        <a className="btn-link ghost" href={`/api/v1/vulnerabilities/export.csv?only=${only}`} download>Export CSV</a>
      </div>
      {rows.length === 0 ? <p className="muted">Nothing in this view.</p> : (
        <div className="table-wrap">
          <table aria-label="Vulnerabilities by CVE">
            <thead><tr><th>CVE (click for hosts)</th><th>Severity</th><th>CVSS</th><th>Hosts</th><th>Packages</th><th>Exploited in the wild</th></tr></thead>
            <tbody>
              {rows.slice(0, 500).map((c) => (
                <Fragment key={c.cve}>
                  <tr className="clickable" onClick={() => setOpen(open === c.cve ? null : c.cve)}>
                    <td className="mono small">{c.cve}</td><td><Sev s={c.severity} /></td><td>{c.score ?? ""}</td><td>{c.hosts}</td>
                    <td className="mono small">{c.packages.join(", ")}</td>
                    <td>{c.exploited ? <><span className="sev sev-critical">yes</span>{c.ransomware ? " used by ransomware" : ""}{c.kev_due ? <span className="muted small"> CISA fix-by {c.kev_due}</span> : null}</> : ""}</td>
                  </tr>
                  {open === c.cve && (
                    <tr><td colSpan={6}>
                      {c.description && <p className="small">{c.description}</p>}
                      {c.reference && <p className="small"><a href={c.reference.split(",")[0].trim()} target="_blank" rel="noreferrer noopener">Reference</a></p>}
                      <CveHosts cve={c.cve} />
                    </td></tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function HostTable({ hosts }: { hosts: Host[] }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="table-wrap">
      <table aria-label="Vulnerabilities by host">
        <thead><tr><th>Host (click for CVEs)</th><th>OS</th><th>Exploited</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th></tr></thead>
        <tbody>
          {hosts.slice(0, 1000).map((h) => (
            <Fragment key={h.host}>
              <tr className="clickable" onClick={() => setOpen(open === h.host ? null : h.host)}>
                <td>{h.host}</td><td className="small">{h.os}</td>
                <td>{h.exploited ? <span className="sev sev-critical">{h.exploited}</span> : 0}</td>
                <td>{h.critical}</td><td>{h.high}</td><td>{h.medium}</td><td>{h.low}</td>
              </tr>
              {open === h.host && <tr><td colSpan={7}><HostCves host={h.host} /></td></tr>}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Vulnerabilities() {
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Summary>("/vulnerabilities/summary").then(setD).catch((x: Error) => setError(x.message)); }, []);
  const t = d?.tiles;
  return (
    <>
      <h1>Vulnerabilities</h1>
      <p className="muted small">Read-only: what the Wazuh vulnerability detector found on each host with a Wazuh agent, refreshed every 4 hours. CVEs that CISA lists as exploited in real attacks come first and are findings on Alerts (VU-01); critical ones are VU-02.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && (
        <>
          {d.status.last_error && <p role="alert" className="error">Could not read vulnerabilities: {d.status.last_error}. In the Wazuh dashboard, Security, Roles: give the role of the connector's read-only account the index permission "read" on wazuh-states-vulnerabilities-*.</p>}
          {!d.status.last_attempt && <p className="muted">Waiting for the first read from Wazuh (it runs with the alert feed, within a few minutes of deploy).</p>}
          {d.status.last_success && <p className="muted small">Last read {ago(d.status.last_success)} ({fmtDateTime(d.status.last_success)}), {d.status.rows} vulnerable packages.</p>}
          {t && (
            <div className="kpis" aria-label="Vulnerability summary">
              <div className={`kpi${t.exploited ? "" : " kpi-off"}`}><span className="kpi-label">Actively exploited</span><span className="kpi-value">{t.exploited}</span><span className="kpi-sub">on {t.hosts_with_exploited} host(s); {t.ransomware} used by ransomware</span></div>
              <div className={`kpi${t.critical ? "" : " kpi-off"}`}><span className="kpi-label">Critical CVEs</span><span className="kpi-value">{t.critical}</span><span className="kpi-sub">{t.high} high</span></div>
              <div className="kpi"><span className="kpi-label">CVEs</span><span className="kpi-value">{t.cves}</span><span className="kpi-sub">{t.findings} host findings</span></div>
              <div className="kpi"><span className="kpi-label">Hosts affected</span><span className="kpi-value">{t.hosts_affected}</span><span className="kpi-sub">of {t.wazuh_agents} Wazuh agents</span></div>
            </div>
          )}
          {d.cves.length > 0 && (
            <>
              <h2>By CVE</h2>
              <CveTable cves={d.cves} />
              <h2>By host</h2>
              <HostTable hosts={d.hosts} />
            </>
          )}
          {d.status.last_success && d.cves.length === 0 && <p className="muted">No vulnerabilities reported. If Wazuh has agents, check that the vulnerability detector is enabled in the Wazuh manager configuration.</p>}
        </>
      )}
    </>
  );
}
