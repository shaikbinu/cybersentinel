import { useEffect, useState } from "react";
import { api } from "../api";
import { HourlyBars } from "../components/Charts";
import { ago, fmtDateTime } from "../time";

// Palo Alto firewall: what the read-only connector copied from the firewall's logs (threats, malicious sites,
// WildFire, GlobalProtect, administrator activity) and the device state it read with show commands.

interface Count { value: string; count: number }
interface Snapshot {
  at: string;
  sessions: { active: number | null; max: number | null; per_second: number | null } | null;
  ha: { enabled: boolean; mode?: string; local?: string; peer?: string; peer_connection?: string } | null;
  globalprotect: { user: string; from: string; tunnel_ip: string; since: string; computer: string }[] | null;
  ipsec: { name: string; peer: string; state: string }[] | null;
  management: { cpu: number | null; memory: number | null } | null;
  denied: { sessions: number; sources: Count[]; source_countries: Count[]; destinations: Count[]; applications: Count[]; rules: Count[] } | null;
}
interface Device {
  configured: boolean; enabled: boolean; last_success: string | null; last_error: string | null; address: string | null;
  device: { hostname: string; model: string; version: string; serial: string; content?: Record<string, string> } | null;
  unavailable: string[]; snapshot: Snapshot | null;
}
interface Summary {
  hours: number; device: Device;
  kpis: { alerts: number; blocked: number; critical: number; high: number; gp_failed: number; auth_failed: number; gp_ok_after_fail: number; config_changes: number };
  categories: { key: string; label: string; count: number; allowed: number }[];
  rules: { rule_id: string; description: string; level: number; count: number; blocked: number; last: string }[];
  sources: { ip: string; count: number; blocked: number; last: string; listed_by: string | null }[];
  globalprotect: { failed: number; sources: Count[]; users: Count[] };
  admin: { id: number; ts: string; severity: string; rule: string; admin: string | null; client: string | null; from: string | null; command: string | null; path: string | null }[];
  recent: { id: number; ts: string; severity: string; rule: string; src_ip: string | null; flow: string | null; user: string | null; app: string | null; policy: string | null; blocked: boolean }[];
  trend: { ts: string; value: number }[];
}

function status(d: Device): { cls: string; text: string } {
  if (!d.configured) return { cls: "", text: "Not connected yet: add it under Integrations" };
  if (!d.enabled) return { cls: "", text: "Switched off on the Integrations page" };
  if (d.last_error) return { cls: "status-down", text: `Error: ${d.last_error}` };
  if (!d.last_success) return { cls: "status-degraded", text: "Waiting for the first poll" };
  return { cls: "status-ok", text: `Connected, last data ${ago(d.last_success)}` };
}

function List({ title, rows, empty }: { title: string; rows: Count[] | undefined; empty: string }) {
  return (
    <div>
      <h3>{title}</h3>
      {rows && rows.length ? (
        <ul className="plain small">{rows.map((r) => <li key={r.value} className="row-between"><span className="mono">{r.value}</span><span>{r.count}</span></li>)}</ul>
      ) : <p className="muted small">{empty}</p>}
    </div>
  );
}

export function PaloAlto() {
  const [hours, setHours] = useState(24);
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    setError("");
    api<Summary>(`/paloalto/summary?hours=${hours}`).then(setData).catch((x: Error) => setError(x.message));
  }, [hours]);
  const d = data?.device;
  const s = d?.snapshot ?? null;
  const st = d ? status(d) : null;
  return (
    <>
      <div className="row-between">
        <h1>Palo Alto</h1>
        <label className="small">Window{" "}
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Time window">
            <option value={24}>24 hours</option><option value={72}>3 days</option><option value={168}>7 days</option>
          </select>
        </label>
      </div>
      <p className="muted small">
        Threats, malicious sites, WildFire verdicts, GlobalProtect logins and administrator activity from the firewall's own logs,
        read-only through the PAN-OS XML API. Nothing is changed on the firewall.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && d && st && (
        <>
          <section className="card" aria-label="Firewall">
            <div className="tiles">
              <div className={`tile ${st.cls}`}>
                <span className="dot" aria-hidden="true" />
                <div>
                  <strong>{d.device ? `${d.device.hostname} (${d.device.model}, PAN-OS ${d.device.version})` : "Palo Alto firewall"}</strong>
                  <small>{st.text}</small>
                </div>
              </div>
            </div>
            {d.address && <p className="small muted">Read from {d.address}{d.unavailable.length ? `. Not offered by this PAN-OS: ${d.unavailable.join(", ")}` : ""}.</p>}
            {s && (
              <div className="kpis" aria-label="Device state">
                <div className="kpi"><span className="kpi-label">Sessions</span><span className="kpi-value">{s.sessions?.active ?? "–"}</span>
                  <span className="kpi-sub">{s.sessions?.per_second != null ? `${s.sessions.per_second} new per second` : "state"} · {ago(s.at)}</span></div>
                <div className="kpi"><span className="kpi-label">Management CPU</span><span className="kpi-value">{s.management?.cpu != null ? `${s.management.cpu}%` : "–"}</span>
                  <span className="kpi-sub">memory {s.management?.memory != null ? `${s.management.memory}%` : "–"}</span></div>
                <div className="kpi"><span className="kpi-label">High availability</span><span className="kpi-value">{s.ha?.enabled ? s.ha.local ?? "on" : "off"}</span>
                  <span className="kpi-sub">{s.ha?.enabled ? `peer ${s.ha.peer ?? "?"} (${s.ha.peer_connection ?? "?"})` : "single firewall"}</span></div>
                <div className="kpi"><span className="kpi-label">GlobalProtect users</span><span className="kpi-value">{s.globalprotect?.length ?? "–"}</span>
                  <span className="kpi-sub">{s.ipsec ? `${s.ipsec.filter((t) => t.state === "active").length} of ${s.ipsec.length} IPsec tunnels up` : "connected now"}</span></div>
              </div>
            )}
          </section>

          <div className="kpis" aria-label="Palo Alto summary">
            <div className="kpi"><span className="kpi-label">Alerts</span><span className="kpi-value">{data.kpis.alerts}</span>
              <span className="kpi-sub">{data.kpis.blocked} blocked by the firewall</span></div>
            <div className={`kpi${data.kpis.critical ? "" : " kpi-off"}`}><span className="kpi-label">Critical</span><span className="kpi-value">{data.kpis.critical}</span>
              <span className="kpi-sub">{data.kpis.high} high</span></div>
            <div className={`kpi${data.kpis.gp_failed + data.kpis.auth_failed ? "" : " kpi-off"}`}><span className="kpi-label">Failed logins</span><span className="kpi-value">{data.kpis.gp_failed + data.kpis.auth_failed}</span>
              <span className="kpi-sub">{data.kpis.auth_failed} to the firewall · {data.kpis.gp_failed} GlobalProtect · {data.kpis.gp_ok_after_fail} succeeded after failures</span></div>
            <div className={`kpi${data.kpis.config_changes ? "" : " kpi-off"}`}><span className="kpi-label">Configuration changes</span><span className="kpi-value">{data.kpis.config_changes}</span>
              <span className="kpi-sub">by administrators</span></div>
          </div>

          <section className="card" aria-label="Detections by type">
            <h2>Detections by type</h2>
            <table className="compact"><thead><tr><th>Type</th><th>Events</th><th>Let through</th></tr></thead>
              <tbody>{data.categories.map((c) => (
                <tr key={c.key}><td>{c.label}</td><td>{c.count}</td><td>{c.allowed ? <span className="chip bad">{c.allowed}</span> : <span className="muted">0</span>}</td></tr>
              ))}</tbody></table>
            <HourlyBars series={{ key: "paloalto", label: "Palo Alto alerts", points: data.trend }} empty="No Palo Alto alerts in the window." />
          </section>

          <section className="card" aria-label="Top detections">
            <h2>Top detections</h2>
            {data.rules.length === 0 ? <p className="muted small">No detections in the window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>Detection</th><th>Events</th><th>Blocked</th><th>Last</th></tr></thead>
                <tbody>{data.rules.map((r) => (
                  <tr key={r.rule_id}><td>{r.description}</td><td>{r.count}</td><td>{r.blocked}</td><td title={fmtDateTime(r.last)}>{ago(r.last)}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Sources">
            <h2>Top source addresses</h2>
            {data.sources.length === 0 ? <p className="muted small">None in the window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>Address</th><th>Events</th><th>Blocked</th><th>Known bad</th><th>Last</th></tr></thead>
                <tbody>{data.sources.map((r) => (
                  <tr key={r.ip}><td className="mono">{r.ip}</td><td>{r.count}</td><td>{r.blocked}</td>
                    <td>{r.listed_by ? <span className="chip bad">{r.listed_by}</span> : <span className="muted">no</span>}</td>
                    <td title={fmtDateTime(r.last)}>{ago(r.last)}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Logins">
            <h2>Firewall and GlobalProtect logins</h2>
            <div className="grid-3">
              <List title="Failed logins from" rows={data.globalprotect.sources} empty="No failed logins." />
              <List title="Accounts tried" rows={data.globalprotect.users} empty="No failed logins." />
              <div>
                <h3>GlobalProtect users connected now</h3>
                {s?.globalprotect && s.globalprotect.length ? (
                  <ul className="plain small">{s.globalprotect.slice(0, 15).map((u) => <li key={`${u.user}-${u.tunnel_ip}`}>{u.user} <span className="muted mono">{u.from}</span></li>)}</ul>
                ) : <p className="muted small">Nobody, or not read yet.</p>}
              </div>
            </div>
          </section>

          {s?.denied && (
            <section className="card" aria-label="Denied traffic">
              <h2>Denied traffic, last hour</h2>
              <p className="small muted">{s.denied.sessions} denied sessions read {ago(s.at)}.</p>
              <div className="grid-3">
                <List title="Sources" rows={s.denied.sources} empty="None." />
                <List title="Destinations" rows={s.denied.destinations} empty="None." />
                <List title="Applications" rows={s.denied.applications} empty="None." />
              </div>
            </section>
          )}

          <section className="card" aria-label="Administrator activity">
            <h2>Administrator activity</h2>
            {data.admin.length === 0 ? <p className="muted small">No sign-ins or configuration changes in the window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>What</th><th>Administrator</th><th>From</th></tr></thead>
                <tbody>{data.admin.map((a) => (
                  <tr key={a.id}><td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td><td><span className={`sev sev-${a.severity}`}>{a.severity}</span> {a.rule}</td>
                    <td>{a.admin ?? <span className="muted">–</span>}{a.client ? <span className="muted"> ({a.client})</span> : null}</td>
                    <td className="mono">{a.from ?? ""}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Latest events">
            <h2>Latest events</h2>
            {data.recent.length === 0 ? <p className="muted small">Nothing yet.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>Event</th><th>Flow</th><th>Application</th><th>Action</th></tr></thead>
                <tbody>{data.recent.map((a) => (
                  <tr key={a.id}><td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td><td><span className={`sev sev-${a.severity}`}>{a.severity}</span> {a.rule}</td>
                    <td className="mono small">{a.flow ?? a.src_ip ?? ""}</td><td>{a.app ?? ""}</td>
                    <td>{a.blocked ? <span className="chip good">blocked</span> : <span className="chip warn">let through</span>}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>
        </>
      )}
    </>
  );
}
