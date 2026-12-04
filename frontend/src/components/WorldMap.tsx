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

type XY = [number, number];

function arcPath(a: XY, b: XY): string {
  const mx = (a[0] + b[0]) / 2;
  const my = (a[1] + b[1]) / 2;
  const d = Math.hypot(b[0] - a[0], b[1] - a[1]);
  return `M${a[0]},${a[1]} Q${mx},${my - Math.min(160, d * 0.35)} ${b[0]},${b[1]}`;
}

export function WorldMap({ origins, sites }: { origins: GeoPoint[]; sites: GeoPoint[] }) {
  const [hover, setHover] = useState<{ x: number; y: number; text: string } | null>(null);
  const { land, grid, project } = useMemo(() => {
    const projection = geoNaturalEarth1().fitExtent([[8, 8], [W - 8, H - 8]], { type: "Sphere" });
    const path = geoPath(projection);
    return {
      land: path(countries) ?? "",
      grid: path(geoGraticule10()) ?? "",
      project: (p: GeoPoint) => projection([p.lon, p.lat]) as XY | null,
    };
  }, []);
  const max = Math.max(1, ...origins.map((o) => o.count ?? 1));
  const siteXY = sites.map(project).filter((p): p is XY => !!p);
  const center: XY = siteXY[0] ?? [W / 2, H / 2];
  const radarR = 230;

  return (
    <div className="map-wrap">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="World map of threat origins and monitored sites" className="worldmap">
        <defs>
          <radialGradient id="map-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0" stopColor="#22d3c5" stopOpacity="0.12" />
            <stop offset="1" stopColor="#22d3c5" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="radar-sweep" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="#22d3c5" stopOpacity="0" />
            <stop offset="1" stopColor="#22d3c5" stopOpacity="0.32" />
          </linearGradient>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="b" />
            <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>
        <path d={grid} className="graticule" />
        <path d={land} className="land" />
        <circle cx={center[0]} cy={center[1]} r={radarR} fill="url(#map-glow)" />
        {[0.25, 0.5, 0.75, 1].map((f) => (
          <circle key={f} cx={center[0]} cy={center[1]} r={radarR * f} className="radar-ring" />
        ))}
        <line x1={center[0] - radarR} x2={center[0] + radarR} y1={center[1]} y2={center[1]} className="radar-ring" />
        <line x1={center[0]} x2={center[0]} y1={center[1] - radarR} y2={center[1] + radarR} className="radar-ring" />
        <g className="radar-sweep" style={{ transformOrigin: `${center[0]}px ${center[1]}px` }}>
          <path d={`M${center[0]},${center[1]} L${center[0] + radarR},${center[1]} A${radarR},${radarR} 0 0 0 ${center[0] + radarR * Math.cos(Math.PI / 5)},${center[1] - radarR * Math.sin(Math.PI / 5)} Z`}
            fill="url(#radar-sweep)" />
          <line x1={center[0]} y1={center[1]} x2={center[0] + radarR} y2={center[1]} className="radar-beam" />
        </g>

        {origins.map((o, i) => {
          const xy = project(o);
          if (!xy) return null;
          const r = 3 + 8 * Math.sqrt((o.count ?? 1) / max);
          return (
            <g key={`o${i}`}>
              {siteXY.length > 0 && <path d={arcPath(xy, siteXY[0])} className="attack-arc" style={{ animationDelay: `${(i % 8) * 0.6}s` }} />}
              <g onMouseEnter={() => setHover({ x: xy[0], y: xy[1], text: `${o.label}: ${o.count ?? 1} events` })} onMouseLeave={() => setHover(null)}>
                <circle cx={xy[0]} cy={xy[1]} r={r + 10} fill="transparent" />
                <circle cx={xy[0]} cy={xy[1]} r={r} className="origin-pulse" style={{ animationDelay: `${(i % 5) * 0.4}s` }} />
                <circle cx={xy[0]} cy={xy[1]} r={r} className="origin" filter="url(#glow)" />
              </g>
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
