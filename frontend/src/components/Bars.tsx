// Horizontal bar list: one hue (magnitude only), the count is always printed as text.
export interface Top { value: string; count: number }

export function Bars({ label, rows, onPick, fmt }: { label: string; rows: Top[]; onPick?: (value: string) => void; fmt?: (n: number) => string }) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <div>
      <h4>{label}</h4>
      {rows.length === 0 ? <p className="muted small">None.</p> : (
        <ul className="bars" aria-label={label}>
          {rows.map((r) => (
            <li key={r.value} className={onPick ? "clickable" : undefined} onClick={onPick ? () => onPick(r.value) : undefined}>
              <span className="bar-label" title={r.value}>{r.value}</span>
              <span className="bar-count">{fmt ? fmt(r.count) : r.count}</span>
              <span className="bar-track" aria-hidden="true"><span className="bar-fill" style={{ display: "block", width: `${(100 * r.count) / max}%` }} /></span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export interface DayPoint { day: string; failed: number; flagged: number }

// Daily sign-in trend: failed sign-ins and flagged successful sign-ins, two series on one count axis, with a legend.
export function SigninTrend({ points }: { points: DayPoint[] }) {
  const W = 640, H = 180, L = 34, B = 22, T = 8;
  const max = Math.max(1, ...points.map((p) => Math.max(p.failed, p.flagged)));
  const step = (W - L) / Math.max(1, points.length);
  const bw = Math.max(3, Math.min(18, step / 2 - 3));
  const y = (v: number) => T + (H - T - B) * (1 - v / max);
  const ticks = [0, Math.round(max / 2), max];
  return (
    <figure className="trend" aria-label="Sign-in trend">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Failed and flagged sign-ins per day" preserveAspectRatio="none">
        {ticks.map((t) => (
          <g key={t}>
            <line x1={L} x2={W} y1={y(t)} y2={y(t)} className="grid" />
            <text x={L - 6} y={y(t) + 4} textAnchor="end" className="axis">{t}</text>
          </g>
        ))}
        {points.map((p, i) => {
          const x = L + i * step + step / 2;
          return (
            <g key={p.day}>
              <title>{`${p.day}: ${p.failed} failed, ${p.flagged} flagged successful`}</title>
              <rect x={x - bw - 1} y={y(p.failed)} width={bw} height={Math.max(0, y(0) - y(p.failed))} rx={2} className="s-failed" />
              <rect x={x + 1} y={y(p.flagged)} width={bw} height={Math.max(0, y(0) - y(p.flagged))} rx={2} className="s-flagged" />
              {(points.length <= 14 || i % 3 === 0) && <text x={x} y={H - 6} textAnchor="middle" className="axis">{p.day.slice(5)}</text>}
            </g>
          );
        })}
      </svg>
      <figcaption className="legend small">
        <span><i className="sw s-failed" /> Failed sign-ins</span>
        <span><i className="sw s-flagged" /> Flagged successful sign-ins</span>
      </figcaption>
    </figure>
  );
}
