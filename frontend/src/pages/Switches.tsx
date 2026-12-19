import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Switches: events from Huawei and HP switches. The switches send syslog to the Wazuh server, the Cyber Sentinel
// rules there pick out the events, and this page shows them per switch. Nothing is sent to any switch.

interface Event {
  id: number; ts: string; severity: string; kind: string; label: string; class: "problem" | "access" | "port";
  device: string; user: string | null; from: string | null; port: string | null; command: string | null; line: string;
}
interface Device {
  name: string; address: string | null; vendor: string; last: string; events: number; problems: number;
  logins: number; failed_logins: number; changes: number; port_down: number;
}
interface Summary {
  hours: number; receiving: boolean; truncated: boolean;
  kpis: { switches: number; problems: number; failed_logins: number; changes: number; port_down: number };
  devices: Device[]; kinds: { key: string; label: string; class: string; count: number }[];
  problems: Event[]; access: Event[]; flapping: { device: string; port: string; count: number }[];
}

export function Switches() {
  const [hours, setHours] = useState(24);
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [device, setDevice] = useState<string | null>(null);
  useEffect(() => {
    setError("");
    api<Summary>(`/switches/summary?hours=${hours}`).then(setData).catch((x: Error) => setError(x.message));
  }, [hours]);
  const only = (rows: Event[]) => (device ? rows.filter((e) => e.device === device) : rows);
  return (
    <>
      <div className="row-between">
        <h1>Switches</h1>
        <label className="small">Window{" "}
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Time window">
            <option value={24}>24 hours</option><option value={72}>3 days</option><option value={168}>7 days</option>
          </select>
        </label>
      </div>
      <p className="muted small">
        Logins, configuration changes, port and spanning-tree events, loops, MAC flapping, port security and hardware faults from
        Huawei and HP switches. The switches send syslog to Wazuh; nothing is sent to any switch.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && !data.receiving && (
        <section className="card notice" aria-label="Set-up">
          <h2>No switch events received yet</h2>
          <p className="small">Two steps, both outside Cyber Sentinel:</p>
          <ol className="small">
            <li>Install the Cyber Sentinel switch rules on the Wazuh server and allow syslog from the switch addresses.</li>
            <li>Point each switch's syslog (log host) at the Wazuh server.</li>
          </ol>
          <p className="small muted">The exact commands are in the runbook <span className="mono">docs/runbooks/switches-syslog.md</span>. Events appear here within two minutes of the first log line.</p>
        </section>
      )}
      {data && data.receiving && (
        <>
          <div className="kpis" aria-label="Switches summary">
            <div className="kpi"><span className="kpi-label">Switches reporting</span><span className="kpi-value">{data.kpis.switches}</span>
              <span className="kpi-sub">in the window</span></div>
            <div className={`kpi${data.kpis.problems ? "" : " kpi-off"}`}><span className="kpi-label">Problems</span><span className="kpi-value">{data.kpis.problems}</span>
              <span className="kpi-sub">loops, guards, hardware, accounts</span></div>
            <div className={`kpi${data.kpis.failed_logins ? "" : " kpi-off"}`}><span className="kpi-label">Failed logins</span><span className="kpi-value">{data.kpis.failed_logins}</span>
              <span className="kpi-sub">including SNMP</span></div>
            <div className={`kpi${data.kpis.changes ? "" : " kpi-off"}`}><span className="kpi-label">Configuration changes</span><span className="kpi-value">{data.kpis.changes}</span>
              <span className="kpi-sub">{data.kpis.port_down} port-down events</span></div>
          </div>
          {data.truncated && <p className="small muted">Showing the latest 20,000 events of the window.</p>}

          <section className="card" aria-label="Switch list">
            <div className="row-between">
              <h2>Switches</h2>
              {device && <button className="linklike" onClick={() => setDevice(null)}>Show all switches</button>}
            </div>
            {data.devices.length === 0 ? <p className="muted small">No events in this window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>Switch</th><th>Type</th><th>Problems</th><th>Failed logins</th><th>Logins</th><th>Changes</th><th>Port down</th><th>Last event</th></tr></thead>
                <tbody>{data.devices.map((d) => (
                  <tr key={d.name} className={device === d.name ? "selected" : undefined}>
                    <td><button className="linklike" aria-pressed={device === d.name} onClick={() => setDevice(device === d.name ? null : d.name)}>{d.name}</button>
                      {d.address && d.address !== d.name && <span className="muted mono small"> {d.address}</span>}</td>
                    <td>{d.vendor}</td>
                    <td>{d.problems ? <span className="chip bad">{d.problems}</span> : <span className="muted">0</span>}</td>
                    <td>{d.failed_logins ? <span className="chip warn">{d.failed_logins}</span> : <span className="muted">0</span>}</td>
                    <td>{d.logins}</td><td>{d.changes}</td><td>{d.port_down}</td>
                    <td title={fmtDateTime(d.last)}>{ago(d.last)}</td>
                  </tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Problems">
            <h2>Problems{device ? ` on ${device}` : ""}</h2>
            {only(data.problems).length === 0 ? <p className="muted small">None in this window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>Switch</th><th>Problem</th><th>Port</th><th>Log line</th></tr></thead>
                <tbody>{only(data.problems).map((e) => (
                  <tr key={e.id}><td title={fmtDateTime(e.ts)}>{ago(e.ts)}</td><td>{e.device}</td>
                    <td><span className={`sev sev-${e.severity}`}>{e.severity}</span> {e.label}</td>
                    <td className="mono">{e.port ?? ""}</td><td className="mono small">{e.line}</td></tr>
                ))}</tbody></table></div>
            )}
            {data.flapping.length > 0 && !device && (
              <p className="small">Ports going down repeatedly: {data.flapping.map((f) => `${f.device} ${f.port} (${f.count} times)`).join(", ")}.</p>
            )}
          </section>

          <section className="card" aria-label="Administrator activity">
            <h2>Logins and changes{device ? ` on ${device}` : ""}</h2>
            {only(data.access).length === 0 ? <p className="muted small">None in this window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>Switch</th><th>What</th><th>User</th><th>From</th><th>Command</th></tr></thead>
                <tbody>{only(data.access).map((e) => (
                  <tr key={e.id}><td title={fmtDateTime(e.ts)}>{ago(e.ts)}</td><td>{e.device}</td>
                    <td>{e.kind === "login_fail" || e.kind === "snmp_fail" ? <span className="chip warn">{e.label}</span> : e.label}</td>
                    <td>{e.user ?? ""}</td><td className="mono">{e.from ?? ""}</td><td className="mono small">{e.command ?? ""}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Events by type">
            <h2>Events by type</h2>
            <table className="compact"><thead><tr><th>Event</th><th>Count</th></tr></thead>
              <tbody>{data.kinds.map((k) => <tr key={k.key}><td>{k.label}</td><td>{k.count}</td></tr>)}</tbody></table>
          </section>
        </>
      )}
    </>
  );
}
