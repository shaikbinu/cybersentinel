import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Network Security: what the FortiGate and Clear NDR connectors collected (read-only polling of the devices).
// "Blocked" means the device says it stopped the traffic (FortiGate deny/drop/reset, Clear NDR blocked).

interface Device {
  source: string; label: string; configured: boolean; enabled: boolean; last_success: string | null; last_error: string | null;
  device: { hostname?: string; model?: string; version?: string } | null; address: string | null; unavailable: string[];
}
interface Totals { alerts: number; blocked: number; critical: number; high: number }
interface Rule { source: string; rule_id: string; description: string; level: number; count: number; blocked: number }
interface Talker { ip: string; count: number; blocked: number; last: string; sources: string[]; listed_by: string | null }
interface Recent {
  id: number; ts: string; source: string; severity: string; level: number; rule_id: string; rule: string;
  device: string | null; src_ip: string | null; flow: string | null; blocked: boolean;
}
interface Summary { hours: number; devices: Device[]; totals: Record<string, Totals>; rules: Rule[]; talkers: Talker[]; recent: Recent[] }

const LABEL: Record<string, string> = { fortigate: "FortiGate", clear_ndr: "Clear NDR" };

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

          <h2>Top detections</h2>
          {data.rules.length === 0 ? <p className="muted">Nothing in the window.</p> : (
            <div className="table-wrap">
              <table aria-label="Top detections">
                <thead><tr><th>Sensor</th><th>Detection</th><th>Level</th><th>Events</th><th>Blocked</th></tr></thead>
                <tbody>
                  {data.rules.map((r) => (
                    <tr key={`${r.source}-${r.rule_id}`}>
                      <td>{LABEL[r.source] ?? r.source}</td>
                      <td>{r.description} <small className="muted">#{r.rule_id}</small></td>
                      <td>{r.level}</td><td>{r.count}</td><td>{r.blocked}</td>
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
