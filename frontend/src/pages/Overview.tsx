import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type Health, type Overview as OverviewData } from "../api";
import { can, useAuth } from "../auth";
import { HourlyBars, SeverityDonut } from "../components/Charts";
import { Icon } from "../components/Icon";
import { WorldMap } from "../components/WorldMap";

const REFRESH_MS = 60_000;

function Panel({ title, action, children, className = "" }: { title: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`}>
      <header className="panel-head">
        <h2>{title}</h2>
        {action}
      </header>
      <div className="panel-body">{children}</div>
    </section>
  );
}

function Empty({ children }: { children: ReactNode }) {
  return <div className="empty-state">{children}</div>;
}

const STATUS_TEXT = { ok: "Healthy", degraded: "Degraded", down: "Down", not_installed: "Not installed" } as const;

export function HealthStrip({ components }: { components: Health["components"] }) {
  return (
    <div className="health-strip" aria-label="Platform health">
      {components.map((c) => (
        <span key={c.name} className={`hpill status-${c.status}`} title={STATUS_TEXT[c.status]}>
          <span className="dot" aria-hidden="true" />
          {c.name}
          <span className="sr-only">: {STATUS_TEXT[c.status]}</span>
        </span>
      ))}
    </div>
  );
}

export function Overview() {
  const { me } = useAuth();
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api<OverviewData>("/dashboard/overview")
      .then((d) => {
        setData(d);
        setError("");
      })
      .catch((e: Error) => setError(e.message));
  }, []);
  useEffect(() => {
    load();
    const t = window.setInterval(load, REFRESH_MS);
    return () => window.clearInterval(t);
  }, [load]);

  if (error && !data) return <p role="alert" className="error">{error}</p>;
  if (!data) return <p className="muted">Loading…</p>;

  const connected = data.sources.filter((s) => s.status === "connected").length;
  const noSoc = connected === 0;
  const canConnect = can(me, "connectors.manage");
  const connectHint = canConnect ? <Link to="/integrations">Connect a data source</Link> : "Waiting for the first data source";
  const incidentNote = data.incidents_visible ? null : "Your role does not include incident data.";

  return (
    <div className="soc">
      <div className="soc-head">
        <div>
          <h1>Security Operations</h1>
          <p className="muted small">
            Updated {new Date(data.generated_at).toLocaleTimeString()} · {connected} of {data.sources.length} data sources connected
          </p>
        </div>
        <HealthStrip components={data.health} />
      </div>

      {noSoc && (
        <div className="banner">
          <Icon name="plug" />
          <span>
            No security data is flowing yet. Incidents, alerts, the threat map and feeds fill in automatically once Wazuh is connected.
          </span>
          {canConnect && <Link to="/integrations" className="btn-link">Integrations</Link>}
        </div>
      )}

      <div className="kpis">
        {data.kpis.map((k) => (
          <div key={k.key} className={`kpi ${k.value === null ? "kpi-off" : ""}`} title={k.hint ?? undefined}>
            <span className="kpi-label">{k.label}</span>
            <span className="kpi-value">{k.value === null ? "—" : k.value.toLocaleString()}</span>
            <span className="kpi-sub">{k.value === null ? "No source connected" : k.hint ? "Console security" : "Live"}</span>
          </div>
        ))}
      </div>

      <div className="soc-grid">
        <Panel title="Threat map" className="span-2 map-panel"
          action={<span className="legend-inline"><span className="swatch origin" /> Threat origins <span className="swatch site" /> Monitored sites</span>}>
          <WorldMap origins={data.threat_origins} sites={data.sites} />
          {data.threat_origins.length === 0 && (
            <div className="map-empty">No threat activity to plot yet. Source locations of attacks appear here once events flow.</div>
          )}
        </Panel>

        <div className="side-stack">
        <Panel title="Open alerts by severity">
          {incidentNote ? <Empty>{incidentNote}</Empty> : <SeverityDonut data={data.severity} />}
          {!incidentNote && !data.severity && <p className="muted small center">{connectHint}</p>}
        </Panel>

        <Panel title="Data sources">
          <ul className="sources">
            {data.sources.map((s) => (
              <li key={s.key}>
                <span className={`dot src-${s.status}`} aria-hidden="true" />
                <div>
                  <strong>{s.name}</strong>
                  <small>{s.kind}</small>
                </div>
                <span className={`chip ${s.status === "connected" ? "good" : s.status === "degraded" ? "warn" : "idle"}`}>
                  {s.status === "connected" ? "Connected" : s.status === "degraded" ? "Degraded" : "Not connected"}
                </span>
              </li>
            ))}
          </ul>
        </Panel>

        </div>

        <Panel title="Alert trend · last 24 hours" className="span-2">
          <HourlyBars series={data.alert_trend?.[0] ?? null} empty={incidentNote ?? "No alerts yet. The hourly alert volume appears once detections are running."} />
        </Panel>

        <Panel title="Latest threat intelligence">
          {data.threat_feed.length === 0 ? (
            <Empty>No feeds connected. CISA KEV, NVD, MISP and ATT&amp;CK updates will be listed here with their source and time.</Empty>
          ) : (
            <ul className="feed">
              {data.threat_feed.map((f, i) => (
                <li key={i}>
                  <span className="feed-src">{f.source}</span>
                  <span className="feed-title">{f.title}</span>
                  <small className="muted">{new Date(f.published_at).toLocaleString()}</small>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Current findings" className="span-2" action={data.incidents_visible ? <Link to="/incidents" className="small">All incidents</Link> : undefined}>
          {incidentNote ? (
            <Empty>{incidentNote}</Empty>
          ) : data.incidents.length === 0 ? (
            <Empty>No open incidents. {noSoc ? "Detections start once Wazuh events arrive." : "All clear."}</Empty>
          ) : (
            <table className="compact">
              <thead><tr><th>Severity</th><th>Incident</th><th>Asset</th><th>Status</th><th>Opened</th></tr></thead>
              <tbody>
                {data.incidents.map((i) => (
                  <tr key={i.id}>
                    <td><span className={`sev sev-${i.severity}`}>{i.severity}</span></td>
                    <td>{i.title}</td>
                    <td>{i.asset ?? ""}</td>
                    <td>{i.status}</td>
                    <td>{new Date(i.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <Panel title="Top affected assets">
          {incidentNote ? (
            <Empty>{incidentNote}</Empty>
          ) : data.top_assets.length === 0 ? (
            <Empty>No affected assets yet.</Empty>
          ) : (
            <ol className="assets">
              {data.top_assets.map((a) => (
                <li key={a.name}><span>{a.name}</span><span className="bar-inline" style={{ width: `${(a.count / data.top_assets[0].count) * 100}%` }} /><strong>{a.count}</strong></li>
              ))}
            </ol>
          )}
        </Panel>

        <Panel title="Console sign-ins · last 24 hours" className="span-3">
          <HourlyBars series={data.console_activity} height={110} empty="No sign-ins in the last 24 hours." />
        </Panel>
      </div>
    </div>
  );
}

export function PlatformHealth() {
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<Health>("/dashboard/health").then(setHealth).catch((e: Error) => setError(e.message));
  }, []);
  return (
    <>
      <h1>Platform health</h1>
      <p className="muted">Service status of this deployment. Infrastructure metrics are in the operations monitor for administrators.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {health && (
        <div className="tiles">
          {health.components.map((c) => (
            <div key={c.name} className={`tile status-${c.status}`}>
              <span className="dot" aria-hidden="true" />
              <div>
                <strong>{c.name}</strong>
                <small>{STATUS_TEXT[c.status]}</small>
              </div>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
