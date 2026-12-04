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

export function WorldMap({ origins, sites }: { origins: GeoPoint[]; sites: GeoPoint[] }) {
  const [hover, setHover] = useState<{ x: number; y: number; text: string } | null>(null);
  const { land, grid, project } = useMemo(() => {
    const projection = geoNaturalEarth1().fitExtent([[8, 8], [W - 8, H - 8]], { type: "Sphere" });
    const path = geoPath(projection);
    return {
      land: path(countries) ?? "",
      grid: path(geoGraticule10()) ?? "",
      project: (p: GeoPoint) => projection([p.lon, p.lat]),
    };
  }, []);
  const max = Math.max(1, ...origins.map((o) => o.count ?? 1));

  return (
    <div className="map-wrap">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="World map of threat origins and monitored sites" className="worldmap">
        <path d={grid} className="graticule" />
        <path d={land} className="land" />
        {origins.map((o, i) => {
          const xy = project(o);
          if (!xy) return null;
          const r = 4 + 10 * Math.sqrt((o.count ?? 1) / max);
          return (
            <g key={`o${i}`} onMouseEnter={() => setHover({ x: xy[0], y: xy[1], text: `${o.label}: ${o.count ?? 1} events` })} onMouseLeave={() => setHover(null)}>
              <circle cx={xy[0]} cy={xy[1]} r={r + 8} fill="transparent" />
              <circle cx={xy[0]} cy={xy[1]} r={r} className="origin" />
            </g>
          );
        })}
        {sites.map((s, i) => {
          const xy = project(s);
          if (!xy) return null;
          return (
            <g key={`s${i}`} onMouseEnter={() => setHover({ x: xy[0], y: xy[1], text: s.label })} onMouseLeave={() => setHover(null)}>
              <circle cx={xy[0]} cy={xy[1]} r={14} fill="transparent" />
              <circle cx={xy[0]} cy={xy[1]} r={5} className="site" />
              <circle cx={xy[0]} cy={xy[1]} r={10} className="site-ring" />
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
