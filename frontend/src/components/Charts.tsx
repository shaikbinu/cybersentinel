import { useEffect, useRef, useState } from "react";
import type { Series } from "../api";
import { fmtTime } from "../time";

// Hand-drawn SVG charts sized for dashboard panels. Thin marks, recessive axes, hover tooltips.

function hourLabel(ts: string) {
  return fmtTime(ts);
}

// Track the rendered width so the SVG is drawn at 1:1 scale (text never stretches).
function useWidth<T extends HTMLElement>(fallback: number) {
  const ref = useRef<T>(null);
  const [w, setW] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(200, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

function niceTicks(max: number): number[] {
  if (max <= 4) return Array.from({ length: max + 1 }, (_, i) => i);
  const step = Math.ceil(max / 4);
  return [0, step, step * 2, step * 3, step * 4].filter((v) => v <= max + step - 1);
}

export function HourlyBars({ series, empty, height = 140 }: { series: Series | null; empty?: string; height?: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const [ref, W] = useWidth<HTMLDivElement>(480);
  const H = height;
  const pad = { l: 28, r: 6, t: 8, b: 20 };
  const pts = series?.points ?? [];
  const total = pts.reduce((a, p) => a + p.value, 0);
  const ticks = total > 0 ? niceTicks(Math.max(...pts.map((p) => p.value))) : [];
  const max = Math.max(1, ...ticks, ...pts.map((p) => p.value));
  const step = (W - pad.l - pad.r) / Math.max(1, pts.length || 24);
  const bw = Math.min(28, Math.max(2, step - 4));
  const y = (v: number) => H - pad.b - ((H - pad.t - pad.b) * v) / max;
  return (
    <div className="chart" ref={ref}>
      <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={series?.label ?? "No data"}>
        {(ticks.length ? ticks : [0, max / 2, max]).map((v) => (
          <g key={v}>
            <line x1={pad.l} x2={W - pad.r} y1={y(v)} y2={y(v)} className="gridline" />
            {ticks.length > 0 && <text x={pad.l - 6} y={y(v) + 3} className="axis" textAnchor="end">{v}</text>}
          </g>
        ))}
        {pts.map((p, i) => {
          const x = pad.l + i * step + (step - bw) / 2;
          return (
            <g key={p.ts} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
              <rect x={x - 1} y={pad.t} width={step} height={H - pad.t - pad.b} fill="transparent" />
              {p.value > 0 && <rect x={x} y={y(p.value)} width={bw} height={H - pad.b - y(p.value)} rx={2} className={hover === i ? "bar hot" : "bar"} />}
            </g>
          );
        })}
        {pts.length > 0 && [0, Math.floor(pts.length / 2), pts.length - 1].map((i, k) => (
          <text key={i} x={k === 2 ? W - pad.r : pad.l + i * step + (k === 0 ? 0 : step / 2)} y={H - 5} className="axis"
            textAnchor={k === 0 ? "start" : k === 2 ? "end" : "middle"}>{hourLabel(pts[i].ts)}</text>
        ))}
      </svg>
      {hover !== null && pts[hover] && (
        <div className="chart-tip" style={{ left: `${pad.l + hover * step}px` }}>
          {hourLabel(pts[hover].ts)} · <strong>{pts[hover].value}</strong>
        </div>
      )}
      {(!series || total === 0) && empty && <div className="chart-empty">{empty}</div>}
    </div>
  );
}

// Hourly series as a glowing area chart with a peak marker and hover read-out (command-center Overview).
export function AreaTrend({ series, color = "#22d3ee", empty, height = 190 }: { series: Series | null; color?: string; empty?: string; height?: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const [ref, W] = useWidth<HTMLDivElement>(600);
  const H = height;
  const pad = { l: 34, r: 8, t: 14, b: 20 };
  const pts = series?.points ?? [];
  const total = pts.reduce((a, p) => a + p.value, 0);
  const ticks = total > 0 ? niceTicks(Math.max(...pts.map((p) => p.value))) : [];
  const max = Math.max(1, ...ticks, ...pts.map((p) => p.value));
  const x = (i: number) => pad.l + (i * (W - pad.l - pad.r)) / Math.max(1, pts.length - 1);
  const y = (v: number) => H - pad.b - ((H - pad.t - pad.b) * v) / max;
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`).join(" ");
  const peak = total > 0 ? pts.reduce((b, p, i) => (p.value > pts[b].value ? i : b), 0) : -1;
  const gid = `area-${(series?.key ?? "none").replace(/\W/g, "")}`;
  return (
    <div className="chart" ref={ref}>
      <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={series?.label ?? "No data"}
        onMouseLeave={() => setHover(null)}>
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity={0.45} />
            <stop offset="100%" stopColor={color} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        {(ticks.length ? ticks : [0, max / 2, max]).map((v) => (
          <g key={v}>
            <line x1={pad.l} x2={W - pad.r} y1={y(v)} y2={y(v)} className="gridline" />
            {ticks.length > 0 && <text x={pad.l - 6} y={y(v) + 3} className="axis" textAnchor="end">{v}</text>}
          </g>
        ))}
        {total > 0 && (
          <>
            <path d={`${line} L${x(pts.length - 1)} ${H - pad.b} L${pad.l} ${H - pad.b} Z`} fill={`url(#${gid})`} />
            <path d={line} fill="none" stroke={color} strokeWidth={2.2} className="area-line" />
            <circle cx={x(peak)} cy={y(pts[peak].value)} r={4} fill={color} className="area-peak" />
          </>
        )}
        {pts.map((p, i) => (
          <rect key={p.ts} x={x(i) - (W - pad.l - pad.r) / pts.length / 2} y={pad.t} width={(W - pad.l - pad.r) / pts.length}
            height={H - pad.t - pad.b} fill="transparent" onMouseEnter={() => setHover(i)} />
        ))}
        {hover !== null && pts[hover] && (
          <g>
            <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={H - pad.b} stroke={color} strokeOpacity={0.5} strokeDasharray="3 3" />
            <circle cx={x(hover)} cy={y(pts[hover].value)} r={4} fill="#020617" stroke={color} strokeWidth={2} />
          </g>
        )}
        {pts.length > 0 && [0, Math.floor(pts.length / 2), pts.length - 1].map((i, k) => (
          <text key={i} x={x(i)} y={H - 5} className="axis" textAnchor={k === 0 ? "start" : k === 2 ? "end" : "middle"}>{hourLabel(pts[i].ts)}</text>
        ))}
      </svg>
      {hover !== null && pts[hover] && (
        <div className="chart-tip" style={{ left: `${x(hover)}px` }}>
          {hourLabel(pts[hover].ts)} · <strong>{pts[hover].value}</strong>
        </div>
      )}
      {(!series || total === 0) && empty && <div className="chart-empty">{empty}</div>}
    </div>
  );
}

const SEVERITIES: { key: string; label: string; cls: string }[] = [
  { key: "critical", label: "Critical", cls: "sev-critical" },
  { key: "high", label: "High", cls: "sev-high" },
  { key: "medium", label: "Medium", cls: "sev-medium" },
  { key: "low", label: "Low", cls: "sev-low" },
];

export function SeverityDonut({ data }: { data: Record<string, number> | null }) {
  const total = data ? SEVERITIES.reduce((a, s) => a + (data[s.key] ?? 0), 0) : 0;
  const R = 52;
  const C = 2 * Math.PI * R;
  let offset = 0;
  return (
    <div className="donut">
      <svg viewBox="0 0 140 140" role="img" aria-label="Open alerts by severity">
        <circle cx="70" cy="70" r={R} className="donut-track" />
        {data && total > 0 && SEVERITIES.map((s) => {
          const v = data[s.key] ?? 0;
          if (!v) return null;
          const len = (v / total) * C;
          const el = (
            <circle key={s.key} cx="70" cy="70" r={R} className={`donut-seg ${s.cls}`}
              strokeDasharray={`${Math.max(0, len - 2)} ${C}`} strokeDashoffset={-offset} transform="rotate(-90 70 70)">
              <title>{`${s.label}: ${v}`}</title>
            </circle>
          );
          offset += len;
          return el;
        })}
        <text x="70" y="68" textAnchor="middle" className="donut-total">{data ? total : "—"}</text>
        <text x="70" y="86" textAnchor="middle" className="donut-sub">open alerts</text>
      </svg>
      <ul className="legend">
        {SEVERITIES.map((s) => (
          <li key={s.key}><span className={`swatch ${s.cls}`} />{s.label}<span className="legend-val">{data ? data[s.key] ?? 0 : "—"}</span></li>
        ))}
      </ul>
    </div>
  );
}
