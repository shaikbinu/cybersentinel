import { useCallback, useEffect, useState, type CSSProperties, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type Me, type Series } from "../api";
import { can } from "../auth";
import type { AdSummary } from "../pages/ActiveDirectory";
import type { DayPoint } from "./Bars";

// Command-center pieces for the Overview: sparklines, ring gauges and one live panel per security area.
// Each area reads the same read-only summary its own page uses, only when the user's role allows it, every
// 5 minutes. An area that cannot be read (role, source not connected, error) says so and never shows a number.

const AREA_REFRESH_MS = 5 * 60_000;

export function Sparkline({ values, color, height = 36, label }: { values: number[]; color: string; height?: number; label?: string }) {
  if (values.length < 2 || values.every((v) => v === 0)) {
    return <div className="spark spark-flat" style={{ height }} aria-hidden="true" />;
  }
  const W = 200, H = 40;
  const max = Math.max(...values), min = Math.min(0, ...values), r = max - min || 1;
  const pts = values.map((v, i) => [(i / (values.length - 1)) * W, H - 3 - ((v - min) / r) * (H - 6)]);
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  return (
    <svg className="spark" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" style={{ height }}
      role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true}>
      <path d={`${line} L${W} ${H} L0 ${H} Z`} fill={color} fillOpacity={0.16} />
      <path d={line} fill="none" stroke={color} strokeWidth={1.8} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function Gauge({ pct, color, value, label }: { pct: number | null; color: string; value: string; label: string }) {
  const R = 22, C = 2 * Math.PI * R;
  const p = pct === null ? 0 : Math.max(0, Math.min(100, pct));
  return (
    <div className={`gauge ${pct === null ? "gauge-off" : ""}`}>
      <svg width="54" height="54" viewBox="0 0 54 54" aria-hidden="true">
        <circle cx="27" cy="27" r={R} className="gauge-track" />
        {pct !== null && (
          <circle cx="27" cy="27" r={R} fill="none" stroke={color} strokeWidth={6} strokeLinecap="round"
            strokeDasharray={`${((C * p) / 100).toFixed(1)} ${C.toFixed(1)}`} transform="rotate(-90 27 27)" />
        )}
      </svg>
      <div>
        <div className="gauge-value">{value}</div>
        <div className="gauge-label">{label}</div>
      </div>
    </div>
  );
}

// --- the summaries each area reads (only the fields used here) ---------------------------------------------------

interface EndpointsSum {
  tiles?: { hosts: number; agents: number; active: number; offline: number; outdated: number; edr_coverage: number | null };
  threats: { ts: string }[];
  attention?: unknown[];
  sysmon?: { started: boolean; counts: Record<string, number> };
}
interface NetworkSum {
  totals: Record<string, { alerts: number; blocked: number; critical: number; high: number }>;
  trend?: Record<string, Series>;
  kpis?: { vpn_failed: number; web_blocked: number; ips: number; bad_sources: number };
}
interface IdentitySum {
  configured: boolean;
  dashboard?: { tiles: { attacked_accounts: number; mfa_coverage: number | null; risky_signins: number; failed: number }; trend: DayPoint[] };
}
interface VulnSum { tiles: { critical: number; high: number; exploited: number; hosts_affected: number; hosts_scanned: number; wazuh_agents: number } }
interface ExposureSum { checked: number; exposed: number }
interface QueueSum { needs_action: number; handled: number }

export interface Areas {
  endpoints?: EndpointsSum | null;
  network?: NetworkSum | null;
  identity?: IdentitySum | null;
  vulns?: VulnSum | null;
  ad?: AdSummary | null;
  exposure?: ExposureSum | null;
  queue?: QueueSum | null;
}

// undefined: not allowed for this role; null: could not be read (yet)
export function useAreas(me: Me | null): Areas {
  const [areas, setAreas] = useState<Areas>({});
  const load = useCallback(() => {
    const soc = can(me, "incidents.read");
    const assess = can(me, "assessments.read");
    const get = <T,>(key: keyof Areas, path: string, allowed: boolean) => {
      if (!allowed) return;
      api<T>(path)
        .then((v) => setAreas((a) => ({ ...a, [key]: v })))
        .catch(() => setAreas((a) => ({ ...a, [key]: a[key] ?? null })));
    };
    get<EndpointsSum>("endpoints", "/endpoints/summary?days=30", soc);
    get<NetworkSum>("network", "/network/summary?hours=24", soc);
    get<QueueSum>("queue", "/incidents/queue", soc);
    get<IdentitySum>("identity", "/identity/summary?days=7", assess);
    get<VulnSum>("vulns", "/vulnerabilities/summary", assess);
    get<AdSummary>("ad", "/ad/summary", assess);
    get<ExposureSum>("exposure", "/identity/exposure", assess);
  }, [me]);
  useEffect(() => {
    load();
    const t = window.setInterval(load, AREA_REFRESH_MS);
    return () => window.clearInterval(t);
  }, [load]);
  return areas;
}

const fmt = (n: number | null | undefined) => (n === null || n === undefined ? "—" : n >= 10000 ? `${(n / 1000).toFixed(1)}k` : n.toLocaleString());

export interface GaugeItem { key: string; pct: number | null; color: string; value: string; label: string }

export function areaGauges(a: Areas): GaugeItem[] {
  const out: GaugeItem[] = [];
  const t = a.endpoints?.tiles;
  if (t) {
    out.push({ key: "online", pct: t.agents ? (100 * t.active) / t.agents : null, color: "#34d399",
      value: t.agents ? `${t.active}/${t.agents}` : "—", label: "Wazuh agents online" });
    out.push({ key: "edr", pct: t.edr_coverage, color: "#38bdf8", value: t.edr_coverage === null ? "—" : `${t.edr_coverage}%`, label: "SentinelOne coverage" });
  }
  const s = a.endpoints?.sysmon;
  if (s?.started) {
    const total = Object.values(s.counts).reduce((x, y) => x + y, 0);
    out.push({ key: "sysmon", pct: total ? (100 * (s.counts.ok ?? 0)) / total : null, color: "#fbbf24",
      value: `${s.counts.ok ?? 0} of ${total}`, label: "Sysmon coverage" });
  }
  const q = a.queue;
  if (q && q.needs_action + q.handled > 0) {
    const pct = (100 * q.handled) / (q.needs_action + q.handled);
    out.push({ key: "auto", pct, color: "#a78bfa", value: `${Math.round(pct)}%`, label: "Incidents handled automatically" });
  }
  const mfa = a.identity?.dashboard?.tiles.mfa_coverage;
  if (mfa !== undefined && mfa !== null) out.push({ key: "mfa", pct: mfa, color: "#f472b6", value: `${mfa}%`, label: "MFA coverage" });
  const score = a.ad?.latest?.score;
  if (score !== undefined && score !== null) out.push({ key: "ad", pct: score, color: "#22d3c5", value: `${score}`, label: "Active Directory score" });
  return out;
}

type State = "ok" | "watch" | "action" | "off";
const STATE_TEXT: Record<State, string> = { ok: "Healthy", watch: "Watch", action: "Action", off: "No data" };

function Area({ title, to, color, state, stats, spark, sparkLabel, note }: {
  title: string; to: string; color: string; state: State; stats: [string, string][]; spark?: number[]; sparkLabel?: string; note: ReactNode;
}) {
  return (
    <section className="area" aria-label={title} style={{ "--area": color } as CSSProperties}>
      <header>
        <h3><Link to={to}>{title}</Link></h3>
        <span className={`area-state state-${state}`}>{STATE_TEXT[state]}</span>
      </header>
      <div className="area-stats">
        {stats.map(([v, l]) => (
          <div key={l}><strong>{v}</strong><small>{l}</small></div>
        ))}
      </div>
      {spark ? <Sparkline values={spark} color={color} label={sparkLabel} /> : <div className="spark spark-flat" aria-hidden="true" />}
      <p className="area-note">{note}</p>
    </section>
  );
}

function Unread({ title, to, color, why }: { title: string; to: string; color: string; why: string }) {
  return <Area title={title} to={to} color={color} state="off" stats={[["—", why]]} note="" />;
}

export function AreaGrid({ a }: { a: Areas }) {
  const panels: ReactNode[] = [];
  const pending = "Waiting for data";
  if (a.endpoints !== undefined) {
    const t = a.endpoints?.tiles;
    if (!a.endpoints || !t) panels.push(<Unread key="ep" title="Endpoints" to="/endpoints" color="#34d399" why={pending} />);
    else {
      const recent = a.endpoints.threats.filter((x) => Date.now() - new Date(x.ts).getTime() < 7 * 86400e3).length;
      const silent = a.endpoints.attention?.length ?? 0;
      panels.push(<Area key="ep" title="Endpoints" to="/endpoints" color="#34d399"
        state={recent > 0 ? "action" : silent > 0 || t.offline > 0 ? "watch" : "ok"}
        stats={[[`${t.active}/${t.agents}`, "agents online"], [fmt(recent), "EDR threats · 7 days"], [fmt(t.offline), "offline > 7 days"]]}
        note={`${t.outdated} agent(s) on an old version · ${t.hosts} computers`} />);
    }
  }
  if (a.network !== undefined) {
    const n = a.network;
    const fg = n?.totals?.fortigate;
    if (!n || !fg) panels.push(<Unread key="nw" title="Network" to="/network" color="#38bdf8" why={pending} />);
    else {
      const k = n.kpis;
      panels.push(<Area key="nw" title="Network" to="/network" color="#38bdf8"
        state={fg.critical > 0 ? "action" : (k?.vpn_failed ?? 0) > 0 || fg.high > 0 ? "watch" : "ok"}
        stats={[[fmt(fg.blocked), "blocked · 24 h"], [fmt(k?.ips), "intrusion attempts"], [fmt(k?.vpn_failed), "VPN failures"]]}
        spark={n.trend?.fortigate?.points.map((p) => p.value)} sparkLabel="FortiGate events per hour"
        note={`${fmt(fg.alerts)} FortiGate events · ${fmt(k?.bad_sources)} known-bad sources`} />);
    }
  }
  if (a.identity !== undefined) {
    const d = a.identity?.dashboard;
    if (!a.identity || !a.identity.configured || !d) panels.push(<Unread key="id" title="Microsoft 365" to="/identity" color="#a78bfa" why={a.identity && !a.identity.configured ? "Not connected" : pending} />);
    else {
      panels.push(<Area key="id" title="Microsoft 365" to="/identity" color="#a78bfa"
        state={d.tiles.risky_signins > 0 ? "action" : d.tiles.attacked_accounts > 0 ? "watch" : "ok"}
        stats={[[fmt(d.tiles.risky_signins), "risky sign-ins"], [fmt(d.tiles.attacked_accounts), "accounts attacked"], [d.tiles.mfa_coverage === null ? "—" : `${d.tiles.mfa_coverage}%`, "MFA coverage"]]}
        spark={d.trend.map((p) => p.failed)} sparkLabel="Failed sign-ins per day"
        note={`${fmt(d.tiles.failed)} failed sign-ins · 7 days`} />);
    }
  }
  if (a.vulns !== undefined) {
    const t = a.vulns?.tiles;
    if (!t) panels.push(<Unread key="vu" title="Vulnerabilities" to="/vulnerabilities" color="#fbbf24" why={pending} />);
    else {
      panels.push(<Area key="vu" title="Vulnerabilities" to="/vulnerabilities" color="#fbbf24"
        state={t.exploited > 0 ? "action" : t.critical > 0 ? "watch" : "ok"}
        stats={[[fmt(t.exploited), "exploited CVEs"], [fmt(t.critical), "critical CVEs"], [fmt(t.hosts_affected), "hosts affected"]]}
        note={`${fmt(t.high)} high CVEs · ${t.hosts_scanned} of ${t.wazuh_agents} agents scanned`} />);
    }
  }
  if (a.ad !== undefined) {
    const l = a.ad?.latest;
    if (!a.ad || !l) panels.push(<Unread key="ad" title="Active Directory" to="/ad" color="#22d3c5" why={a.ad && !a.ad.config.enabled ? "Not connected" : pending} />);
    else {
      const sev = (s: string) => a.ad!.findings.filter((f) => f.severity === s && f.count > 0).length;
      const hist = [...a.ad.history].reverse().map((h) => h.score).filter((v): v is number => v !== null);
      panels.push(<Area key="ad" title="Active Directory" to="/ad" color="#22d3c5"
        state={sev("critical") > 0 ? "action" : sev("high") > 0 ? "watch" : "ok"}
        stats={[[l.score === null ? "—" : `${l.score}`, "assessment score"], [fmt(sev("critical")), "critical findings"], [fmt(sev("high")), "high findings"]]}
        spark={hist} sparkLabel="Assessment score over time" note={l.domain ?? "Read-only assessment"} />);
    }
  }
  if (a.exposure !== undefined) {
    const e = a.exposure;
    if (!e) panels.push(<Unread key="dw" title="Dark web" to="/darkweb" color="#f472b6" why={pending} />);
    else {
      panels.push(<Area key="dw" title="Dark web" to="/darkweb" color="#f472b6"
        state={e.exposed > 0 ? "watch" : "ok"}
        stats={[[fmt(e.exposed), "accounts in breaches"], [fmt(e.checked), "accounts checked"], [e.checked ? `${Math.round((100 * e.exposed) / e.checked)}%` : "—", "exposed"]]}
        note="Breach and leak checks of your own domains" />);
    }
  }
  if (panels.length === 0) return null;
  return <div className="area-grid" aria-label="Security areas">{panels}</div>;
}
