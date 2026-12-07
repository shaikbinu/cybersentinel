import { useMemo, useState } from "react";
import { geoGraticule10, geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import type { GeoPoint } from "../api";

const W = 960;
const H = 470;
const topo = world as unknown as Topology<{ countries: GeometryCollection }>;
const countries = feature(topo, topo.objects.countries);
const MAX_ARCS = 12;

type XY = [number, number];

function arcPath(a: XY, b: XY): string {
  const mx = (a[0] + b[0]) / 2;
  const my = (a[1] + b[1]) / 2;
  const d = Math.hypot(b[0] - a[0], b[1] - a[1]);
  return `M${a[0]},${a[1]} Q${mx},${my - Math.min(170, d * 0.4)} ${b[0]},${b[1]}`;
}

export function fmtCount(n: number): string {
  return n >= 10000 ? `${Math.round(n / 1000)}k` : n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n);
}

// 0..1 on a log scale, so one noisy country does not wash out the rest
function intensity(n: number, max: number): number {
  return max <= 1 ? 1 : Math.log(1 + n) / Math.log(1 + max);
}

function tipText(o: GeoPoint): string {
  const by = Object.entries(o.by ?? {}).map(([k, v]) => `${k} ${v.toLocaleString()}`).join(" · ");
  return `${o.label}: ${(o.count ?? 0).toLocaleString()} event(s)${o.addresses ? ` from ${o.addresses} address(es)` : ""}${by ? ` — ${by}` : ""}`;
}

export function WorldMap({ origins, sites }: { origins: GeoPoint[]; sites: GeoPoint[] }) {
  const [hover, setHover] = useState<{ x: number; y: number; text: string } | null>(null);
  const { shapes, grid, project } = useMemo(() => {
    const projection = geoNaturalEarth1().fitExtent([[8, 8], [W - 8, H - 8]], { type: "Sphere" });
    const path = geoPath(projection);
    return {
      shapes: countries.features.map((f) => ({ id: String(f.id ?? ""), d: path(f) ?? "", c: path.centroid(f) as XY })),
      grid: path(geoGraticule10()) ?? "",
      project: (p: GeoPoint) => projection([p.lon, p.lat]) as XY | null,
    };
  }, []);
  const byN3 = useMemo(() => new Map(origins.filter((o) => o.n3).map((o) => [o.n3 as string, o])), [origins]);
  const max = Math.max(1, ...origins.map((o) => o.count ?? 1));
  const siteXY = sites.map(project).filter((p): p is XY => !!p);
  const site = siteXY[0];
  const shapeCentre = useMemo(() => new Map(shapes.map((s) => [s.id, s.c])), [shapes]);
  const ranked = [...origins].sort((a, b) => (b.count ?? 0) - (a.count ?? 0));

  return (
    <div className="map-wrap">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="World map: where attacks against this site came from" className="worldmap">
        <defs>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="b" />
            <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>
        <path d={grid} className="graticule" />
        {shapes.map((s, i) => {
          const o = byN3.get(s.id);
          const t = o ? intensity(o.count ?? 1, max) : 0;
          return (
            <path key={`${s.id}-${i}`} d={s.d} className={o ? "land hit" : "land"}
              style={o ? { fillOpacity: 0.18 + 0.6 * t } : undefined}
              onMouseEnter={o ? () => setHover({ x: s.c[0], y: s.c[1], text: tipText(o) }) : undefined}
              onMouseLeave={o ? () => setHover(null) : undefined} />
          );
        })}
        {site && ranked.slice(0, MAX_ARCS).map((o, i) => {
          const from = project(o) ?? (o.n3 ? shapeCentre.get(o.n3) : undefined);
          if (!from || !Number.isFinite(from[0]) || Math.hypot(from[0] - site[0], from[1] - site[1]) < 12) return null;
          const t = intensity(o.count ?? 1, max);
          return (
            <g key={`a${o.code ?? i}`}>
              <path d={arcPath(from, site)} className="attack-trail" style={{ strokeWidth: 0.6 + 1.6 * t }} />
              <path d={arcPath(from, site)} className="attack-arc" style={{ strokeWidth: 1.2 + 2 * t, animationDelay: `${(i * 0.37) % 3.2}s`, animationDuration: `${3.6 - 1.4 * t}s` }} />
            </g>
          );
        })}
        {ranked.slice(0, 40).map((o, i) => {
          const xy = project(o) ?? (o.n3 ? shapeCentre.get(o.n3) : undefined);
          if (!xy || !Number.isFinite(xy[0])) return null;
          const r = 2.5 + 7 * Math.sqrt((o.count ?? 1) / max);
          return (
            <g key={`o${o.code ?? i}`} onMouseEnter={() => setHover({ x: xy[0], y: xy[1], text: tipText(o) })} onMouseLeave={() => setHover(null)}>
              <circle cx={xy[0]} cy={xy[1]} r={r + 8} fill="transparent" />
              {i < MAX_ARCS && <circle cx={xy[0]} cy={xy[1]} r={r} className="origin-pulse" style={{ animationDelay: `${(i % 5) * 0.4}s` }} />}
              <circle cx={xy[0]} cy={xy[1]} r={r} className="origin" />
            </g>
          );
        })}
        {sites.map((s, i) => {
          const xy = project(s);
          if (!xy) return null;
          return (
            <g key={`s${i}`} onMouseEnter={() => setHover({ x: xy[0], y: xy[1], text: s.label })} onMouseLeave={() => setHover(null)}>
              <circle cx={xy[0]} cy={xy[1]} r={18} fill="transparent" />
              <circle cx={xy[0]} cy={xy[1]} r={6} className="site-pulse" />
              <circle cx={xy[0]} cy={xy[1]} r={6} className="site-pulse delay" />
              <circle cx={xy[0]} cy={xy[1]} r={5} className="site" filter="url(#glow)" />
            </g>
          );
        })}
      </svg>
      {hover && (
        <div className="map-tip" style={{ left: `${(hover.x / W) * 100}%`, top: `${(hover.y / H) * 100}%` }}>{hover.text}</div>
      )}
    </div>
  );
}

function flag(code?: string): string {
  return code && /^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...[...code].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "";
}

// Top attacking countries, next to the map
export function TopCountries({ origins, limit = 8 }: { origins: GeoPoint[]; limit?: number }) {
  const rows = [...origins].sort((a, b) => (b.count ?? 0) - (a.count ?? 0)).slice(0, limit);
  const max = Math.max(1, ...rows.map((r) => r.count ?? 0));
  return (
    <ol className="top-countries" aria-label="Top source countries">
      {rows.map((r) => {
        const main = Object.entries(r.by ?? {})[0];
        return (
          <li key={r.code ?? r.label} title={tipText(r)}>
            <span className="tc-name"><span aria-hidden="true">{flag(r.code)}</span> {r.label}</span>
            <span className="tc-bar"><span style={{ width: `${(100 * (r.count ?? 0)) / max}%` }} /></span>
            <span className="tc-num">{fmtCount(r.count ?? 0)}</span>
            {main && <span className="tc-sub">{main[0]}</span>}
          </li>
        );
      })}
    </ol>
  );
}
