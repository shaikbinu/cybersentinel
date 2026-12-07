import { Fragment, useEffect, useState } from "react";
import { api, type Series } from "../api";
import { Bars } from "../components/Bars";
import { HourlyBars } from "../components/Charts";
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
interface Kpis { vpn_failed: number; vpn_ok_after_fail: number; web_blocked: number; ips: number; bad_sources: number }
interface Summary {
  hours: number; devices: Device[]; totals: Record<string, Totals>; rules: Rule[]; talkers: Talker[]; recent: Recent[]; admin?: Admin[];
  trend?: Record<string, Series>; kpis?: Kpis; ndr?: Ndr;
}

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

interface Ndr {
  categories: Top[]; destinations: Top[]; protocols: Top[]; severity: Record<string, number>;
  hosts: { ip: string; count: number; signatures: string[]; more: number; dns_server?: boolean }[];
  coverage: { day_total: number | null; severity_copied: number | null; catching_up: boolean; cursor: number | null };
}

function Panel({ title, children, className }: { title: string; children: React.ReactNode; className?: string }) {
  return (
    <section className={`panel ${className ?? ""}`} aria-label={title}>
      <div className="panel-head"><h2>{title}</h2></div>
      <div className="panel-body">{children}</div>
    </section>
  );
}

function Detections({ rules, hours }: { rules: Rule[]; hours: number }) {
  const [open, setOpen] = useState<string | null>(null);
  if (rules.length === 0) return <p className="muted">Nothing in the window.</p>;
  const max = Math.max(1, ...rules.map((r) => r.count));
  return (
    <div className="table-wrap">
      <table className="compact" aria-label="Top detections">
        <thead><tr><th>Detection (click for events)</th><th>Level</th><th>Events</th><th>Blocked</th></tr></thead>
        <tbody>
          {rules.map((r) => {
            const key = `${r.source}-${r.rule_id}`;
            return (
              <Fragment key={key}>
                <tr>
                  <td>
                    <button className="linklike" aria-expanded={open === key} onClick={() => setOpen(open === key ? null : key)}>
                      {open === key ? "▾" : "▸"} {r.description}
                    </button> <small className="muted">#{r.rule_id}</small>
                  </td>
                  <td>{r.level}</td>
                  <td className="num-bar"><span className="bar-track" aria-hidden="true"><span className="bar-fill" style={{ display: "block", width: `${(100 * r.count) / max}%` }} /></span>{r.count.toLocaleString()}</td>
                  <td>{r.blocked === r.count && r.count ? "all" : r.blocked.toLocaleString()}</td>
                </tr>
                {open === key && <tr><td colSpan={4}><DetectionEvents source={r.source} ruleId={r.rule_id} hours={hours} /></td></tr>}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function FirewallDetail({ d }: { d: Device }) {
  const s = d.snapshot;
  if (!s) return null;
  return (
    <>
      {s.health && (
        <div className="kpis" aria-label="Device health">
          <div className="kpi"><span className="kpi-label">CPU</span><span className="kpi-value">{pct(s.health.cpu)}</span><span className="kpi-sub">device state {ago(s.at)}</span></div>
          <div className="kpi"><span className="kpi-label">Memory</span><span className="kpi-value">{pct(s.health.memory)}</span></div>
          <div className="kpi"><span className="kpi-label">Sessions</span><span className="kpi-value">{s.health.sessions?.toLocaleString() ?? "n/a"}</span></div>
          {s.health.disk !== null && <div className="kpi"><span className="kpi-label">Disk</span><span className="kpi-value">{pct(s.health.disk)}</span></div>}
          {s.ha && <div className="kpi"><span className="kpi-label">HA peers</span><span className="kpi-value">{s.ha.length}</span><span className="kpi-sub">{s.ha.map((h) => h.hostname).join(", ")}</span></div>}
          {s.ssl_vpn && <div className="kpi"><span className="kpi-label">SSL VPN users now</span><span className="kpi-value">{s.ssl_vpn.length}</span></div>}
        </div>
      )}

      {s.denied && (
        <Panel title={`Blocked traffic, last hour (${s.denied.sessions.toLocaleString()} denied sessions read)`}>
          <div className="three-col">
            <Bars label="Sources" rows={s.denied.sources} />
            <Bars label="Destinations" rows={s.denied.destinations} />
            <Bars label="Services" rows={s.denied.services} />
            <Bars label="Source countries" rows={s.denied.source_countries} />
            <Bars label="Policies" rows={s.denied.policies.map((p) => ({ ...p, value: `#${p.value}` }))} />
          </div>
        </Panel>
      )}

      {s.policies && s.policies.length > 0 && (
        <Panel title="Traffic by policy (since the counters were reset)">
          <div className="grid-2">
            <Bars label="Traffic" fmt={bytes} rows={s.policies.slice(0, 10).map((p) => ({ value: `#${p.id}${p.name ? ` ${p.name}` : ""}`, count: p.bytes }))} />
            <Bars label="Active sessions" rows={[...s.policies].sort((a, b) => b.sessions - a.sessions).slice(0, 10).map((p) => ({ value: `#${p.id}${p.name ? ` ${p.name}` : ""}`, count: p.sessions }))} />
          </div>
        </Panel>
      )}

      {s.ssl_vpn && s.ssl_vpn.length > 0 && (
        <Panel title={`SSL VPN users connected now (${s.ssl_vpn.length})`}>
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
        </Panel>
      )}

      {s.ipsec && s.ipsec.length > 0 && (
        <Panel title="IPsec tunnels">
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
        </Panel>
      )}
    </>
  );
}

function NdrCoverage({ n, copied }: { n: Ndr; copied: number }) {
  const c = n.coverage;
  if (c.day_total === null || c.day_total === undefined) return null;
  const sev = c.severity_copied ?? 2;
  return (
    <p className="muted small">
      Clear NDR holds {c.day_total >= 10000 ? "more than 10,000" : c.day_total.toLocaleString()} alerts of all severities for the last 24 hours.
      This console copies severity {sev === 1 ? "1 (high)" : sev === 2 ? "1 and 2 (high and medium)" : "1 to 3"} only ({copied.toLocaleString()} in this window);
      lower-severity informational alerts stay in Clear NDR.{c.catching_up ? " Still reading the last day: totals grow over the next minutes." : ""}
    </p>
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

  useEffect(() => {
    api<Summary>(`/network/summary?hours=${hours}`).then((d) => { setData(d); setError(""); })
      .catch((e: Error) => setError(e.message));
  }, [hours]);

  const sum = (k: keyof Totals) => Object.values(data?.totals ?? {}).reduce((a, t) => a + t[k], 0);
  const fgt = data?.devices.find((d) => d.source === "fortigate");
  const ndrDev = data?.devices.find((d) => d.source === "clear_ndr");
  const k = data?.kpis;
  const ndrTotal = data?.totals.clear_ndr;
  const on = (d?: Device) => !!d && d.configured && d.enabled;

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
              return (
                <div key={d.source} className={`tile ${st.cls}`}>
                  <span className="dot" aria-hidden="true" />
                  <div>
                    <strong>{d.label}{d.device?.hostname ? `: ${d.device.hostname}` : ""}</strong>
                    <small>{st.text}</small>
                    {d.device?.version && <small>{[d.device.model, d.device.version].filter(Boolean).join(", ")}</small>}
                    {d.unavailable.length > 0 && <small>Not in its log source: {d.unavailable.join(", ")}</small>}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="kpis" aria-label="Network summary">
            <div className="kpi"><span className="kpi-label">Network events</span><span className="kpi-value">{sum("alerts").toLocaleString()}</span><span className="kpi-sub">{data.devices.map((d) => `${d.label} ${(data.totals[d.source]?.alerts ?? 0).toLocaleString()}`).join(", ")}</span></div>
            <div className={`kpi${sum("critical") + sum("high") ? "" : " kpi-off"}`}><span className="kpi-label">High or critical</span><span className="kpi-value">{(sum("critical") + sum("high")).toLocaleString()}</span><span className="kpi-sub">{sum("critical")} critical</span></div>
            <div className="kpi"><span className="kpi-label">Blocked by the sensors</span><span className="kpi-value">{sum("blocked").toLocaleString()}</span><span className="kpi-sub">stopped before they got through</span></div>
            {k && <div className={`kpi${k.bad_sources ? "" : " kpi-off"}`}><span className="kpi-label">Known-bad addresses</span><span className="kpi-value">{k.bad_sources}</span><span className="kpi-sub">sources on a threat intelligence list</span></div>}
            {k && on(fgt) && <div className={`kpi${k.vpn_ok_after_fail ? "" : " kpi-off"}`}><span className="kpi-label">VPN logins after failures</span><span className="kpi-value">{k.vpn_ok_after_fail}</span><span className="kpi-sub">{k.vpn_failed.toLocaleString()} failed VPN logins</span></div>}
          </div>

          {on(fgt) && (
            <>
              <h2 className="section-title">Firewall (FortiGate)</h2>
              <div className="grid-2">
                <Panel title="Events over time">
                  <HourlyBars series={data.trend?.fortigate ?? null} empty="No FortiGate events in the window." />
                  {k && <p className="small muted">{k.web_blocked.toLocaleString()} malicious or phishing sites blocked, {k.ips.toLocaleString()} IPS detections, {k.vpn_failed.toLocaleString()} failed VPN logins.</p>}
                </Panel>
                <Panel title="Top detections">
                  <Detections rules={data.rules.filter((r) => r.source === "fortigate").slice(0, 10)} hours={hours} />
                </Panel>
              </div>
              {fgt && <FirewallDetail d={fgt} />}
            </>
          )}

          {on(ndrDev) && data.ndr && (
            <>
              <h2 className="section-title">Network detection (Clear NDR)</h2>
              <NdrCoverage n={data.ndr} copied={ndrTotal?.alerts ?? 0} />
              <p className="small muted">Detections worth a look (TOR, dynamic DNS, programs copied over file sharing, IP lookups, AI services) are grouped into one finding per computer on <a href="/soc">Alerts, Findings</a> (codes NET-11 to NET-16) with what to do. Informational signatures do not open incidents.</p>
              <div className="grid-2">
                <Panel title="Events over time">
                  <HourlyBars series={data.trend?.clear_ndr ?? null} empty="No Clear NDR alerts in the window." />
                  <p className="small muted">{(data.ndr.severity.high ?? 0).toLocaleString()} high (Suricata severity 1), {(data.ndr.severity.medium ?? 0).toLocaleString()} medium (severity 2).</p>
                </Panel>
                <Panel title="Top signatures">
                  <Detections rules={data.rules.filter((r) => r.source === "clear_ndr").slice(0, 10)} hours={hours} />
                </Panel>
              </div>
              <Panel title="What it saw">
                <div className="three-col">
                  <Bars label="Categories" rows={data.ndr.categories} />
                  <Bars label="Protocols" rows={data.ndr.protocols} />
                  <Bars label="Destinations" rows={data.ndr.destinations} />
                </div>
              </Panel>
              <Panel title="Internal hosts and what they triggered">
                {data.ndr.hosts.some((h) => h.dns_server) && <p className="small muted">Domain controllers are the network's DNS servers: they look up outside names on behalf of every client, so DNS alerts from them stand for their clients. The client's own query is listed under the client when the sensor sees it; the rest would need the DNS servers' query logs.</p>}
                {data.ndr.hosts.length === 0 ? <p className="muted">No internal hosts in the window.</p> : (
                  <div className="table-wrap">
                    <table className="compact" aria-label="Internal hosts seen by Clear NDR">
                      <thead><tr><th>Host</th><th>Alerts</th><th>Signatures</th></tr></thead>
                      <tbody>
                        {data.ndr.hosts.map((h) => (
                          <tr key={h.ip}><td className="mono">{h.ip}{h.dns_server ? <div className="small muted">DNS server (domain controller)</div> : null}</td><td>{h.count.toLocaleString()}</td>
                            <td className="small">{h.signatures.join("; ")}{h.more ? <span className="muted"> and {h.more} more</span> : null}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Panel>
            </>
          )}

          {data.admin && data.admin.length > 0 && (
            <Panel title="Administrator activity">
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
            </Panel>
          )}

          <Panel title="Busiest source addresses">
            {data.talkers.length === 0 ? <p className="muted">No network events in the window.</p> : (
              <div className="table-wrap">
                <table aria-label="Source addresses">
                  <thead><tr><th>Address</th><th>Known-bad list</th><th>Events</th><th>Blocked</th><th>Seen by</th><th>Last seen</th></tr></thead>
                  <tbody>
                    {data.talkers.map((t) => (
                      <tr key={t.ip}>
                        <td className="mono">{t.ip}</td>
                        <td>{t.listed_by ? <span className="pill bad">{t.listed_by}</span> : <span className="muted">no</span>}</td>
                        <td>{t.count.toLocaleString()}</td>
                        <td>{t.blocked === t.count ? "all" : t.blocked}</td>
                        <td>{t.sources.map((s) => LABEL[s] ?? s).join(", ")}</td>
                        <td title={fmtDateTime(t.last)}>{ago(t.last)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel title="Latest events">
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
          </Panel>
        </>
      )}
    </>
  );
}
