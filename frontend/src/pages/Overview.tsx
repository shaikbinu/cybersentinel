import { useCallback, useEffect, useState, type CSSProperties, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type Health, type Overview as OverviewData } from "../api";
import { can, useAuth } from "../auth";
import { AreaTrend, HourlyBars, SeverityDonut } from "../components/Charts";
import { AreaGrid, Gauge, Sparkline, areaGauges, useAreas } from "../components/CommandCenter";
import { PlatformBanner, PlatformProblems, UnsealForm, usePlatform } from "../components/PlatformAlerts";
import { Icon } from "../components/Icon";
import { SocBriefing } from "../components/SocBriefing";
import { ThreatTicker } from "../components/ThreatTicker";
import { TopCountries, WorldMap, fmtCount } from "../components/WorldMap";
import { ago, displayZone, fmtDate, fmtDateTime, fmtTime, now as serverNow } from "../time";

function useWallMode() {
  const [params] = useSearchParams();
  const [wall, setWall] = useState(params.get("wall") === "1");
  useEffect(() => {
    document.documentElement.classList.toggle("wall", wall);
    return () => document.documentElement.classList.remove("wall");
  }, [wall]);
  useEffect(() => {
    const onChange = () => {
      if (!document.fullscreenElement) setWall(false);
    };
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);
  const toggle = () => {
    if (!wall) {
      setWall(true);
      document.documentElement.requestFullscreen?.().catch(() => undefined);
    } else {
      setWall(false);
      if (document.fullscreenElement) void document.exitFullscreen();
    }
  };
  return [wall, toggle] as const;
}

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

const KPI_SOURCE: Record<string, string> = {
  kev_30d: "CISA KEV · 30 days", console_failures: "Console security", alerts_24h: "Wazuh", critical: "Wazuh · level 12+", endpoints: "Wazuh agents active",
  open_incidents: "Correlated incidents", sessions: "Analysts signed in",
};
const KPI_COLOR: Record<string, string> = {
  open_incidents: "#fb7185", alerts_24h: "#fb923c", critical: "#f43f5e", endpoints: "#34d399", kev_30d: "#fbbf24",
  console_failures: "#a78bfa", sessions: "#38bdf8",
};

function LiveClock() {
  const [t, setT] = useState(() => serverNow());
  useEffect(() => {
    const i = window.setInterval(() => setT(serverNow()), 1000);
    return () => window.clearInterval(i);
  }, []);
  return (
    <div className="cc-clock" aria-label="Local time">
      <strong>{fmtTime(t, true)}</strong>
      <small>{fmtDate(t)} · {displayZone().split("/").pop()?.replace(/_/g, " ")}</small>
    </div>
  );
}

function threatLevel(d: OverviewData): [string, string] {
  const crit = (d.severity?.critical ?? 0) + d.incidents.filter((i) => i.severity === "critical").length;
  const high = (d.severity?.high ?? 0) + d.incidents.filter((i) => i.severity === "high").length;
  if (!d.incidents_visible || !d.severity) return ["Unknown", "idle"];
  if (crit > 0) return ["High", "bad"];
  if (high > 0) return ["Elevated", "warn"];
  return ["Normal", "good"];
}

export function Overview() {
  const { me } = useAuth();
  const [wall, toggleWall] = useWallMode();
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState("");
  const areas = useAreas(me);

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
  const feedSource = data.sources.find((s) => s.key === "public_feeds");
  const noSoc = !data.sources.some((s) => s.status === "connected" && s.key !== "public_feeds");
  const canConnect = can(me, "connectors.manage");
  const connectHint = canConnect ? <Link to="/integrations">Connect a data source</Link> : "Waiting for the first data source";
  const incidentNote = data.incidents_visible ? null : "Your role does not include incident data.";
  const [level, levelCls] = threatLevel(data);
  const gauges = areaGauges(areas);
  const trend = data.alert_trend?.[0] ?? null;
  const ep = areas.endpoints?.tiles;

  return (
    <div className="soc cc">
      <div className="cc-head">
        <div className="cc-title">
          <span className="cc-eyebrow">Cyber Sentinel · Command center</span>
          <h1>Security Operations</h1>
          <p className="muted small">Updated {fmtTime(data.generated_at, true)} · refreshes every minute</p>
        </div>
        <div className="cc-head-right">
          <span className={`cc-live ${connected ? "" : "cc-live-off"}`}>
            <span className="cc-pulse" aria-hidden="true" />LIVE · {connected} of {data.sources.length} sources
          </span>
          <span className={`cc-level cc-${levelCls}`}>Threat level · {level}</span>
          <LiveClock />
          <HealthStrip components={data.health} />
          {can(me, "incidents.read") && <a className="btn-link ghost" href="/report/posture">Security posture report</a>}
          <button className="ghost wall-btn" onClick={toggleWall} aria-pressed={wall}>
            <Icon name="overview" /> {wall ? "Exit wall display" : "Wall display"}
          </button>
        </div>
      </div>

      <ThreatTicker items={data.threat_feed} status={feedSource?.status ?? "not_connected"} />

      <PlatformBanner />

      {noSoc && (
        <div className="banner">
          <Icon name="plug" />
          <span>
            No security events are flowing yet. Incidents, alerts and attack origins on the map fill in automatically once Wazuh is connected.
          </span>
          {canConnect && <Link to="/integrations" className="btn-link">Integrations</Link>}
        </div>
      )}

      <div className="kpis cc-kpis">
        {data.kpis.map((k) => {
          const color = KPI_COLOR[k.key] ?? "#22d3ee";
          const off = k.value === null;
          return (
            <div key={k.key} className={`kpi cc-kpi ${off ? "kpi-off" : ""}`} title={k.hint ?? undefined} style={{ "--accent": color } as CSSProperties}>
              <span className="kpi-label">{k.label}</span>
              <span className="kpi-value">{off ? "—" : k.value!.toLocaleString()}</span>
              <span className="kpi-sub">{off ? "No source connected" : KPI_SOURCE[k.key] ?? "Live"}</span>
              {!off && k.key === "alerts_24h" && trend && <Sparkline values={trend.points.map((p) => p.value)} color={color} label="Alerts per hour" />}
              {!off && k.key === "console_failures" && <Sparkline values={data.console_activity.points.map((p) => p.value)} color={color} label="Console sign-ins per hour" />}
              {!off && k.key === "endpoints" && ep && ep.agents > 0 && (
                <span className="cc-meter" aria-label={`${ep.active} of ${ep.agents} agents active`}>
                  <span style={{ width: `${(100 * ep.active) / ep.agents}%`, background: color }} />
                </span>
              )}
            </div>
          );
        })}
      </div>

      <div className="cc-grid">
        <Panel title="Alert activity · last 24 hours" className="cc-8 cc-activity"
          action={(data.suppressed_24h ?? 0) > 0 ? <Link to="/soc/noise" className="small">{data.suppressed_24h} suppressed (24 h)</Link> : undefined}>
          <div className="cc-activity-body">
            <div className="cc-activity-chart">
              <AreaTrend series={trend} color="#22d3ee" empty={incidentNote ?? "No alerts yet. The hourly alert volume appears once detections are running."} />
            </div>
            <div className="cc-activity-donut">
              {incidentNote ? <Empty>{incidentNote}</Empty> : <SeverityDonut data={data.severity} />}
              {!incidentNote && !data.severity && <p className="muted small center">{connectHint}</p>}
            </div>
          </div>
          {gauges.length > 0 && (
            <div className="cc-gauges" aria-label="Coverage and automation">
              {gauges.map((g) => <Gauge key={g.key} pct={g.pct} color={g.color} value={g.value} label={g.label} />)}
            </div>
          )}
        </Panel>

        <Panel title="Incident queue" className="cc-4" action={data.incidents_visible ? <Link to="/incidents" className="small">All incidents</Link> : undefined}>
          {incidentNote ? <Empty>{incidentNote}</Empty> : data.incidents.length === 0 ? (
            <Empty>No open incidents. {noSoc ? "Detections start once Wazuh events arrive." : "Nothing needs action right now."}</Empty>
          ) : (
            <ul className="cc-queue" aria-label="Open incidents">
              {data.incidents.map((i) => (
                <li key={i.id} className={`cc-q-${i.severity}`}>
                  <span className={`cc-sev sev-${i.severity}`}>{i.severity}</span>
                  <div className="cc-q-main">
                    <Link to={`/incidents?id=${i.id}`}>{i.title}</Link>
                    <small>#{i.id}{i.asset ? ` · ${i.asset}` : ""}{i.alert_count ? ` · ${i.alert_count} alerts` : ""}</small>
                  </div>
                  <div className="cc-q-side">
                    <small title={fmtDateTime(i.last_seen ?? i.created_at)}>{ago(i.last_seen ?? i.created_at)}</small>
                    <small className="muted">{i.status}</small>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title={`Attack map · last ${data.attack_map?.hours ?? 24} h`} className="cc-8 map-panel"
          action={<span className="legend-inline"><span className="swatch origin" /> Attack sources <span className="swatch site" /> Your site
            {data.attack_map ? <span className="muted"> · {fmtCount(data.attack_map.total)} events from {data.threat_origins.length} countries</span> : null}</span>}>
          <div className="map-layout cc-map">
            <div className="map-main">
              <WorldMap origins={data.threat_origins} sites={data.sites} />
              {data.threat_origins.length === 0 && (
                <div className="map-empty">Monitoring {data.sites[0]?.label ?? "this deployment"} · no attacks from the internet recorded in the last 24 h</div>
              )}
            </div>
            {data.threat_origins.length > 0 && (
              <div className="map-side">
                <h3 className="section-title">Top source countries</h3>
                <TopCountries origins={data.threat_origins} />
                <p className="muted small">VPN and firewall admin login failures, intrusion attempts, Microsoft 365 sign-ins, blocked traffic and alerts from internet addresses.
                  {data.attack_map?.unknown ? ` ${fmtCount(data.attack_map.unknown)} event(s) with no known country.` : ""} Countries are looked up inside the platform; no address is sent out.{" "}
                  <a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a></p>
              </div>
            )}
          </div>
        </Panel>

        <div className="cc-4 cc-stack">
          {data.incidents_visible && <SocBriefing />}
          <Panel title="Top affected assets">
            {incidentNote ? (
              <Empty>{incidentNote}</Empty>
            ) : data.top_assets.length === 0 ? (
              <Empty>No affected assets yet.</Empty>
            ) : (
              <ol className="assets cc-assets">
                {data.top_assets.map((a) => (
                  <li key={a.name}><span>{a.name}</span><span className="bar-inline" style={{ width: `${(a.count / data.top_assets[0].count) * 100}%` }} /><strong>{a.count}</strong></li>
                ))}
              </ol>
            )}
          </Panel>
        </div>

        <div className="cc-12"><AreaGrid a={areas} /></div>

        <Panel title="Latest alerts · grouped by rule and host" className="cc-8">
          {incidentNote ? (
            <Empty>{incidentNote}</Empty>
          ) : (data.recent_alerts?.length ?? 0) > 0 ? (
            <table className="compact" aria-label="Latest Wazuh alerts">
              <thead><tr><th>Severity</th><th>Alert</th><th>Endpoint</th><th>Count</th><th>MITRE</th><th>Last seen</th></tr></thead>
              <tbody>
                {data.recent_alerts!.map((a) => (
                  <tr key={a.id}>
                    <td><span className={`sev sev-${a.severity}`}>{a.severity}</span> <small className="muted">L{a.level}</small></td>
                    <td>{a.rule} <small className="muted">#{a.rule_id}</small></td>
                    <td>{a.agent ?? ""}</td>
                    <td title={a.first_ts && (a.count ?? 1) > 1 ? `First seen ${fmtDateTime(a.first_ts)}` : undefined}>
                      {(a.count ?? 1) > 1 ? <span className="chip warn">×{a.count}</span> : <span className="muted">1</span>}
                    </td>
                    <td><small className="mono">{a.mitre.join(", ")}</small></td>
                    <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty>{noSoc ? "Detections start once Wazuh events arrive." : "No alerts at the configured level in the last 24 hours."}</Empty>
          )}
        </Panel>

        <Panel title="Latest threat intelligence" className="cc-4">
          {data.threat_feed.length === 0 ? (
            <Empty>No feeds connected yet. CISA KEV and NVD critical CVEs will be listed here with their source and time.</Empty>
          ) : (
            <ul className="feed">
              {data.threat_feed.slice(0, 7).map((f) => (
                <li key={`${f.source}${f.id}`}>
                  <div className="feed-top">
                    <span className={`tk-sev tk-${f.exploited ? "exploited" : f.severity}`}>{f.exploited ? "Exploited" : f.severity}</span>
                    <span className="feed-src">{f.source}</span>
                    <small className="muted" title={fmtDateTime(f.published_at)}>{ago(f.published_at)}</small>
                  </div>
                  {f.url ? (
                    <a className="feed-title" href={f.url} target="_blank" rel="noopener noreferrer">{f.title}</a>
                  ) : (
                    <span className="feed-title">{f.title}</span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Data sources" className="cc-4">
          <ul className="sources cc-sources">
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

        <Panel title="Console sign-ins · last 24 hours" className="cc-8">
          <HourlyBars series={data.console_activity} height={150} empty="No sign-ins in the last 24 hours." />
        </Panel>
      </div>
    </div>
  );
}

export function PlatformHealth() {
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState("");
  const loadHealth = useCallback(() => {
    api<Health>("/dashboard/health").then(setHealth).catch((e: Error) => setError(e.message));
  }, []);
  const [platform, reloadPlatform] = usePlatform();
  useEffect(loadHealth, [loadHealth]);
  const reload = () => { reloadPlatform(); loadHealth(); };
  const sealed = platform?.vault.reachable && platform.vault.sealed !== false;
  return (
    <>
      <h1>Platform health</h1>
      <p className="muted">Service status of this deployment. Infrastructure metrics are in the operations monitor for administrators.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {platform && (platform.problems.length > 0
        ? <section className="card notice"><h2>Problems</h2><PlatformProblems status={platform} /></section>
        : <p className="ok">No platform problems: OpenBao is unsealed, every data source delivered recently and no agent has gone quiet.</p>)}
      {platform && sealed && platform.can_unseal && <UnsealForm vault={platform.vault} onChange={reload} />}
      {platform && sealed && !platform.can_unseal && (
        <p className="muted">OpenBao is sealed. A platform administrator who is a key custodian can unseal it here.</p>
      )}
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
