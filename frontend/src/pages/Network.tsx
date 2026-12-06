import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Network Security: what the FortiGate and Clear NDR connectors collected (read-only polling of the devices).
// "Blocked" means the device says it stopped the traffic (FortiGate deny/drop/reset, Clear NDR blocked).

interface Device {
  source: string; label: string; configured: boolean; enabled: boolean; last_success: string | null; last_error: string | null;
  device: { hostname?: string; model?: string; version?: string } | null; address: string | null; unavailable: string[];
  snapshot?: Snapshot | null;
}
interface Snapshot {
  at: string;
  health: { cpu: number | null; memory: number | null; sessions: number | null; disk: number | null } | null;
  ha: { hostname: string; serial: string; priority: number | null }[] | null;
  ssl_vpn: { user: string; from: string; since: number | string | null; tunnel_ip: string; duration: number | null }[] | null;
  ipsec: { name: string; peer: string; up: number; total: number; in_bytes: number | null; out_bytes: number | null }[] | null;
  policies: { id: number; name: string | null; action: string | null; bytes: number; hits: number; sessions: number }[] | null;
  denied: { sessions: number; sources: Top[]; source_countries: Top[]; destinations: Top[]; services: Top[]; policies: Top[] } | null;
}
interface Admin {
  id: number; ts: string; severity: string; rule_id: string; rule: string; device: string | null; src_ip: string | null;
  user: string | null; interface: string | null; object: string | null; change: string | null;
}
interface Totals { alerts: number; blocked: number; critical: number; high: number }
interface Rule { source: string; rule_id: string; description: string; level: number; count: number; blocked: number }
interface Talker { ip: string; count: number; blocked: number; last: string; sources: string[]; listed_by: string | null }
interface Recent {
  id: number; ts: string; source: string; severity: string; level: number; rule_id: string; rule: string;
  device: string | null; src_ip: string | null; flow: string | null; blocked: boolean;
}
interface Summary { hours: number; devices: Device[]; totals: Record<string, Totals>; rules: Rule[]; talkers: Talker[]; recent: Recent[]; admin?: Admin[] }

const LABEL: Record<string, string> = { fortigate: "FortiGate", clear_ndr: "Clear NDR" };

interface Top { value: string; count: number }
interface Ev {
  id: number; ts: string; severity: string; rule: string; direction: string | null; src_ip: string | null; src_port?: number | null;
  src_name?: string | null; src_country?: string | null; user?: string | null; dst_ip: string | null; dst_port?: number | null;
  dst_country?: string | null; url?: string | null; host?: string | null; category?: string | null; action?: string | null;
  policy?: number | string | null; service?: string | null; reason?: string | null; protocol?: string | null;
}
interface Events {
  total: number; distinct_sources: number; successes?: number; top_sources: Top[]; top_countries: Top[]; top_users: Top[];
  top_destinations: Top[]; directions: Top[]; events: Ev[];
}

const tops = (rows: Top[]) => rows.map((t) => `${t.value} (${t.count})`).join(", ");

function DetectionEvents({ source, ruleId, hours }: { source: string; ruleId: string; hours: number }) {
  const [d, setD] = useState<Events | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<Events>(`/network/events?source=${source}&rule_id=${encodeURIComponent(ruleId)}&hours=${hours}`)
      .then(setD).catch((e: Error) => setError(e.message));
  }, [source, ruleId, hours]);
  if (error) return <p role="alert" className="error">{error}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  return (
    <div className="detection-events" aria-label="Detection details">
      <dl className="facts">
        <dt>Events</dt><dd>{d.total} from {d.distinct_sources} source address(es)</dd>
        {d.successes !== undefined && (<><dt>Successful logins</dt><dd>{d.successes === 0 ? "None seen from addresses that failed" : `${d.successes}: see Incidents`}</dd></>)}
        {d.directions.length > 0 && (<><dt>Direction</dt><dd>{tops(d.directions)}</dd></>)}
        {d.top_countries.length > 0 && (<><dt>Source countries</dt><dd>{tops(d.top_countries)}</dd></>)}
        {d.top_users.length > 0 && (<><dt>User names tried</dt><dd className="mono">{tops(d.top_users)}</dd></>)}
        {d.top_sources.length > 0 && (<><dt>Top sources</dt><dd className="mono">{tops(d.top_sources.slice(0, 5))}</dd></>)}
        {d.top_destinations.length > 0 && (<><dt>Top destinations</dt><dd className="mono">{tops(d.top_destinations.slice(0, 5))}</dd></>)}
      </dl>
      <div className="table-wrap">
        <table className="compact" aria-label="Latest events of this detection">
          <thead><tr><th>Time</th><th>Direction</th><th>Source</th><th>User</th><th>Destination</th><th>Category</th><th>Action</th><th>Policy</th></tr></thead>
          <tbody>
            {d.events.map((e) => (
              <tr key={e.id}>
                <td title={fmtDateTime(e.ts)}>{ago(e.ts)}</td>
                <td>{e.direction ?? ""}</td>
                <td className="mono small">{e.src_ip ?? ""}{e.src_name ? ` (${e.src_name})` : ""}{e.src_country ? <small className="muted"> {e.src_country}</small> : null}</td>
                <td className="mono small">{e.user ?? ""}</td>
                <td className="mono small">{e.url ?? e.host ?? ""}{e.dst_ip ? <div>{e.dst_ip}{e.dst_port ? `:${e.dst_port}` : ""}{e.dst_country ? ` ${e.dst_country}` : ""}</div> : null}</td>
                <td>{e.category ?? e.service ?? e.protocol ?? ""}</td>
                <td>{e.action ?? ""}</td>
                <td>{e.policy ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const bytes = (n: number | null | undefined) => {
  if (!n) return "0";
  const u = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
};
const pct = (n: number | null | undefined) => (n === null || n === undefined ? "n/a" : `${n}%`);

function TopList({ label, rows }: { label: string; rows: Top[] }) {
  if (!rows.length) return null;
  return (
    <div>
      <h4>{label}</h4>
      <ol className="mono small">{rows.map((r) => <li key={r.value}>{r.value} <span className="muted">({r.count})</span></li>)}</ol>
    </div>
  );
}

function FirewallDetail({ d }: { d: Device }) {
  const s = d.snapshot;
  if (!s) return null;
  return (
    <section aria-label={`${d.device?.hostname ?? d.label} detail`}>
      <h2>{d.device?.hostname ?? d.label} <small className="muted">device state, {ago(s.at)}</small></h2>
      {s.health && (
        <div className="tiles" aria-label="Device health">
          <div className="tile"><div><strong>{pct(s.health.cpu)}</strong><small>CPU</small></div></div>
          <div className="tile"><div><strong>{pct(s.health.memory)}</strong><small>Memory</small></div></div>
          <div className="tile"><div><strong>{s.health.sessions ?? "n/a"}</strong><small>Sessions</small></div></div>
          {s.health.disk !== null && <div className="tile"><div><strong>{pct(s.health.disk)}</strong><small>Disk</small></div></div>}
          {s.ha && <div className="tile"><div><strong>{s.ha.length}</strong><small>HA peers{s.ha.length ? `: ${s.ha.map((h) => h.hostname).join(", ")}` : ""}</small></div></div>}
        </div>
      )}

      {s.denied && (
        <>
          <h3>Blocked traffic (last hour, {s.denied.sessions} denied sessions read)</h3>
          <div className="top-lists">
            <TopList label="Sources" rows={s.denied.sources} />
            <TopList label="Source countries" rows={s.denied.source_countries} />
            <TopList label="Destinations" rows={s.denied.destinations} />
            <TopList label="Services" rows={s.denied.services} />
            <TopList label="Policies" rows={s.denied.policies} />
          </div>
        </>
      )}

      {s.policies && s.policies.length > 0 && (
        <>
          <h3>Traffic by policy</h3>
          <div className="table-wrap">
            <table className="compact" aria-label="Traffic by policy">
              <thead><tr><th>Policy</th><th>Action</th><th>Traffic</th><th>Hits</th><th>Active sessions</th></tr></thead>
              <tbody>
                {s.policies.map((p) => (
                  <tr key={p.id}><td>#{p.id}{p.name ? ` ${p.name}` : ""}</td><td>{p.action ?? ""}</td><td>{bytes(p.bytes)}</td><td>{p.hits}</td><td>{p.sessions}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {s.ssl_vpn && (
        <>
          <h3>SSL VPN users connected now ({s.ssl_vpn.length})</h3>
          {s.ssl_vpn.length === 0 ? <p className="muted">Nobody connected.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="SSL VPN sessions">
                <thead><tr><th>User</th><th>From</th><th>Tunnel address</th><th>Connected for</th></tr></thead>
                <tbody>
                  {s.ssl_vpn.map((v, n) => (
                    <tr key={n}><td className="mono small">{v.user}</td><td className="mono small">{v.from}</td><td className="mono small">{v.tunnel_ip}</td>
                      <td>{v.duration ? `${Math.round(v.duration / 60)} min` : ""}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {s.ipsec && s.ipsec.length > 0 && (
        <>
          <h3>IPsec tunnels</h3>
          <div className="table-wrap">
            <table className="compact" aria-label="IPsec tunnels">
              <thead><tr><th>Tunnel</th><th>Peer</th><th>Status</th><th>In</th><th>Out</th></tr></thead>
              <tbody>
                {s.ipsec.map((t) => (
                  <tr key={t.name}><td>{t.name}</td><td className="mono small">{t.peer}</td>
                    <td>{t.total === 0 ? "n/a" : t.up === t.total ? <span className="pill good">Up</span> : t.up === 0 ? <span className="pill bad">Down</span> : <span className="pill warn">{t.up} of {t.total} up</span>}</td>
                    <td>{bytes(t.in_bytes)}</td><td>{bytes(t.out_bytes)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

function deviceState(d: Device): { cls: string; text: string } {
  if (!d.configured || !d.enabled) return { cls: "", text: d.configured ? "Switched off" : "Not configured (Integrations page)" };
  if (d.last_error) return { cls: "status-down", text: `Error: ${d.last_error}` };
  if (!d.last_success) return { cls: "status-degraded", text: "Waiting for the first pass" };
  return { cls: "status-ok", text: `Connected, last data ${ago(d.last_success)}` };
}

export function Network() {
  const [hours, setHours] = useState(24);
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    api<Summary>(`/network/summary?hours=${hours}`).then((d) => { setData(d); setError(""); })
      .catch((e: Error) => setError(e.message));
  }, [hours]);

  return (
    <>
      <div className="row-between">
        <h1>Network Security</h1>
        <label className="small">Window
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>Last 24 hours</option><option value={72}>Last 3 days</option><option value={168}>Last 7 days</option>
          </select>
        </label>
      </div>
      <p className="muted small">
        Security events from the FortiGate and Clear NDR connectors (read-only). Blocked traffic from addresses on a known-bad
        list is grouped into one low-severity incident per device; anything that got through raises it to high.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && (
        <>
          <div className="tiles" aria-label="Network sensors">
            {data.devices.map((d) => {
              const st = deviceState(d);
              const t = data.totals[d.source];
              return (
                <div key={d.source} className={`tile ${st.cls}`}>
                  <span className="dot" aria-hidden="true" />
                  <div>
                    <strong>{d.label}{d.device?.hostname ? `: ${d.device.hostname}` : ""}</strong>
                    <small>{st.text}</small>
                    {d.device?.version && <small>{[d.device.model, d.device.version].filter(Boolean).join(", ")}</small>}
                    {t && <small>{t.alerts} events, {t.blocked} blocked, {t.critical + t.high} high or critical</small>}
                    {d.unavailable.length > 0 && <small>Not in its log source: {d.unavailable.join(", ")}</small>}
                  </div>
                </div>
              );
            })}
          </div>

          <h2>Top detections</h2>
          {data.rules.length === 0 ? <p className="muted">Nothing in the window.</p> : (
            <div className="table-wrap">
              <table aria-label="Top detections">
                <thead><tr><th>Sensor</th><th>Detection</th><th>Level</th><th>Events</th><th>Blocked</th></tr></thead>
                <tbody>
                  {data.rules.map((r) => {
                    const key = `${r.source}-${r.rule_id}`;
                    return (
                      <Fragment key={key}>
                        <tr>
                          <td>{LABEL[r.source] ?? r.source}</td>
                          <td>
                            <button className="linklike" aria-expanded={open === key} onClick={() => setOpen(open === key ? null : key)}>
                              {open === key ? "▾" : "▸"} {r.description}
                            </button> <small className="muted">#{r.rule_id}</small>
                          </td>
                          <td>{r.level}</td><td>{r.count}</td><td>{r.blocked}</td>
                        </tr>
                        {open === key && (
                          <tr><td colSpan={5}><DetectionEvents source={r.source} ruleId={r.rule_id} hours={hours} /></td></tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {data.devices.filter((d) => d.snapshot).map((d) => <FirewallDetail key={d.source} d={d} />)}

          {data.admin && data.admin.length > 0 && (
            <>
              <h2>Administrator activity</h2>
              <div className="table-wrap">
                <table className="compact" aria-label="Administrator activity">
                  <thead><tr><th>Time</th><th>Event</th><th>Administrator</th><th>From</th><th>Via</th><th>Change</th></tr></thead>
                  <tbody>
                    {data.admin.map((a) => (
                      <tr key={a.id}>
                        <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                        <td><span className={`sev sev-${a.severity}`}>{a.severity}</span> {a.rule}</td>
                        <td className="mono small">{a.user ?? ""}</td><td className="mono small">{a.src_ip ?? ""}</td>
                        <td>{a.interface ?? ""}</td><td className="small">{[a.object, a.change].filter(Boolean).join(": ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          <h2>Busiest source addresses</h2>
          {data.talkers.length === 0 ? <p className="muted">No network events in the window.</p> : (
            <div className="table-wrap">
              <table aria-label="Source addresses">
                <thead><tr><th>Address</th><th>Known-bad list</th><th>Events</th><th>Blocked</th><th>Seen by</th><th>Last seen</th></tr></thead>
                <tbody>
                  {data.talkers.map((t) => (
                    <tr key={t.ip}>
                      <td className="mono">{t.ip}</td>
                      <td>{t.listed_by ? <span className="pill bad">{t.listed_by}</span> : <span className="muted">no</span>}</td>
                      <td>{t.count}</td>
                      <td>{t.blocked === t.count ? "all" : t.blocked}</td>
                      <td>{t.sources.map((s) => LABEL[s] ?? s).join(", ")}</td>
                      <td title={fmtDateTime(t.last)}>{ago(t.last)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Latest events</h2>
          {data.recent.length === 0 ? <p className="muted">Nothing in the window.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Latest network events">
                <thead><tr><th>Time</th><th>Severity</th><th>Detection</th><th>Sensor</th><th>Flow</th><th>Action</th></tr></thead>
                <tbody>
                  {data.recent.map((a) => (
                    <tr key={a.id}>
                      <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                      <td><span className={`sev sev-${a.severity}`}>{a.severity}</span> <small className="muted">L{a.level}</small></td>
                      <td>{a.rule}</td>
                      <td>{a.device ?? LABEL[a.source] ?? a.source}</td>
                      <td className="mono small">{a.flow ?? a.src_ip ?? ""}</td>
                      <td>{a.blocked ? <span className="pill good">Blocked</span> : <span className="pill warn">Allowed</span>}</td>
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
