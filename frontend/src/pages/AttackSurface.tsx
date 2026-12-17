import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";

// Attack Surface: internet-facing names found passively, from public certificate-transparency logs and public DNS
// (the "Attack surface (passive)" integration). Nothing is ever sent to our own hosts; no scans.

interface Issue { code: string; severity: string; title: string; steps: string }
interface Host { name: string; ips: string[]; cname: string | null; resolves: boolean; expires: string | null; issuer: string | null; exposure: string | null; issues: Issue[] }
interface DomainResult { domain: string; error?: string; stale_error?: string; names?: number; skipped?: number; hosts: Host[] }
interface Summary {
  configured: boolean;
  integrations: { name: string; enabled: boolean; last_success: string | null; last_error: string | null; checked_at: string | null; domains: DomainResult[] }[];
}

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
type Filter = "issues" | "live" | "all";

function days(iso: string | null): number | null {
  return iso ? Math.floor((new Date(iso).getTime() - Date.now()) / 86400000) : null;
}

function DomainCard({ d, filter }: { d: DomainResult; filter: Filter }) {
  if (d.error) {
    return (
      <section className="card">
        <h2 className="section-title">{d.domain}</h2>
        <p role="alert" className="error">Could not check: {d.error}</p>
      </section>
    );
  }
  const rows = d.hosts
    .filter((h) => filter === "all" || (filter === "live" ? h.resolves : h.issues.length > 0))
    .sort((a, b) => Math.max(0, ...b.issues.map((i) => SEV_RANK[i.severity] ?? 0)) - Math.max(0, ...a.issues.map((i) => SEV_RANK[i.severity] ?? 0)) || a.name.localeCompare(b.name));
  return (
    <section className="card" aria-label={`Internet-facing names of ${d.domain}`}>
      <div className="row-between">
        <h2 style={{ margin: 0 }}>{d.domain}</h2>
        <span className="muted small">{d.hosts.length} name(s){d.skipped ? `, ${d.skipped} more not checked` : ""}</span>
      </div>
      {d.stale_error && <p className="muted small">Latest check failed ({d.stale_error}); showing the previous result.</p>}
      {rows.length === 0 ? <p className="muted">{filter === "issues" ? "No issues found on this domain." : "No names to show."}</p> : (
        <div className="table-wrap">
          <table aria-label={`Names under ${d.domain}`} className="compact">
            <thead><tr><th>Name</th><th>Points to</th><th>Certificate</th><th>What to look at</th></tr></thead>
            <tbody>
              {rows.map((h) => {
                const left = days(h.expires);
                return (
                  <tr key={h.name}>
                    <td className="mono">{h.name}{h.exposure && <><br /><span className="chip warn">{h.exposure}</span></>}</td>
                    <td className="mono small">
                      {h.cname && <div>→ {h.cname}</div>}
                      {h.ips.length ? h.ips.join(", ") : <span className="muted">does not resolve</span>}
                    </td>
                    <td className="small">
                      {h.expires ? <span className={left !== null && left <= 21 ? "error" : ""} title={fmtDateTime(h.expires)}>expires in {left} day(s)</span> : <span className="muted">none in the logs</span>}
                      {h.issuer && <div className="muted">{h.issuer}</div>}
                    </td>
                    <td className="small">
                      {h.issues.length === 0 ? <span className="muted">Nothing</span> : h.issues.map((i) => (
                        <div key={i.code + i.title} style={{ marginBottom: "0.3rem" }}>
                          <span className={`sev sev-${i.severity}`}>{i.severity}</span> <span className="mono">{i.code}</span> {i.title}
                          <div className="muted">{i.steps}</div>
                        </div>
                      ))}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function AttackSurface() {
  const { me } = useAuth();
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Filter>("issues");
  useEffect(() => { api<Summary>("/attack-surface/summary").then(setD).catch((x: Error) => setError(x.message)); }, []);
  const all = d?.integrations.filter((i) => i.enabled).flatMap((i) => i.domains) ?? [];
  const hosts = all.flatMap((x) => x.hosts);
  const issues = hosts.flatMap((h) => h.issues);
  const n = (code: string) => issues.filter((i) => i.code === code).length;
  const last = d?.integrations.find((i) => i.last_error);
  const checkedAt = d?.integrations.map((i) => i.checked_at).filter(Boolean).sort().pop() ?? null;
  return (
    <>
      <h1>Attack Surface</h1>
      <p className="muted small">
        What anyone on the internet can see of you, found passively once a day: names from public certificate logs, resolved
        through public DNS. Nothing is sent to your own hosts and nothing is scanned.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && !d.configured && (
        <div className="card empty">
          <p>Not set up yet. Add <strong>Attack surface (passive)</strong> on the Integrations page and approve its internet
            access (crt.sh and cloudflare-dns.com). Without a domain list it uses your Microsoft 365 domains.</p>
          {can(me, "connectors.manage") && <Link className="btn-link" to="/integrations">Integrations</Link>}
        </div>
      )}
      {last?.last_error && <p role="alert" className="error">Last check failed: {last.last_error}</p>}
      {d?.configured && all.length === 0 && !last?.last_error && <p className="muted">Waiting for the first check (it runs within a few minutes once internet access is approved).</p>}
      {checkedAt && <p className="muted small">Checked {ago(checkedAt)} ({fmtDateTime(checkedAt)}).</p>}
      {hosts.length > 0 && (
        <>
          <div className="kpis" aria-label="Attack surface summary">
            <div className="kpi"><span className="kpi-label">Internet-facing names</span><span className="kpi-value">{hosts.filter((h) => h.resolves).length}</span>
              <span className="kpi-sub">{hosts.length} in certificate logs</span></div>
            <div className={`kpi${n("AS-01") ? "" : " kpi-off"}`}><span className="kpi-label">Takeover risk</span><span className="kpi-value">{n("AS-01")}</span>
              <span className="kpi-sub">names pointing at deleted services</span></div>
            <div className={`kpi${n("AS-02") ? "" : " kpi-off"}`}><span className="kpi-label">Certificates expiring</span><span className="kpi-value">{n("AS-02")}</span>
              <span className="kpi-sub">within 21 days</span></div>
            <div className={`kpi${n("AS-04") ? "" : " kpi-off"}`}><span className="kpi-label">Exposed systems</span><span className="kpi-value">{n("AS-04")}</span>
              <span className="kpi-sub">remote access, admin or test</span></div>
          </div>
          <div className="row" role="group" aria-label="Show names" style={{ margin: "0.75rem 0" }}>
            {([["issues", "With issues"], ["live", "Resolving"], ["all", "All"]] as [Filter, string][]).map(([f, label]) => (
              <button key={f} className={filter === f ? "" : "ghost"} aria-pressed={filter === f} onClick={() => setFilter(f)}>{label}</button>
            ))}
          </div>
        </>
      )}
      {all.map((x) => <DomainCard key={x.domain} d={x} filter={filter} />)}
    </>
  );
}
