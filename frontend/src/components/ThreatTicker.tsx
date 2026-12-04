import type { FeedEntry } from "../api";
import { ago } from "../time";

function label(f: FeedEntry) {
  if (f.exploited) return "EXPLOITED";
  return f.severity.toUpperCase();
}

function cveOf(f: FeedEntry) {
  return f.title.split(" · ")[0];
}

function rest(f: FeedEntry) {
  const parts = f.title.split(" · ");
  return parts.slice(1).join(" · ") || f.title;
}

export function ThreatTicker({ items, status }: { items: FeedEntry[]; status: string }) {
  if (items.length === 0) {
    return (
      <div className="ticker ticker-off" role="status">
        <span className="ticker-label"><span className="live-dot off" />THREAT FEED</span>
        <span className="ticker-empty">
          {status === "not_connected"
            ? "Not connected yet. CISA Known Exploited Vulnerabilities and NVD critical CVEs appear here once the feed worker runs."
            : "Feed is degraded. See Data sources for the error."}
        </span>
      </div>
    );
  }
  const shown = items.slice(0, 24);
  const seconds = Math.max(40, shown.length * 7);
  const row = (key: string) => (
    <ul className="ticker-row" aria-hidden={key === "b"}>
      {shown.map((f) => (
        <li key={`${key}${f.id}${f.source}`}>
          <span className={`tk-sev tk-${f.exploited ? "exploited" : f.severity}`}>{label(f)}</span>
          <strong className="tk-id">{cveOf(f)}</strong>
          <span className="tk-text">{rest(f)}</span>
          <span className="tk-meta">{f.source} · {ago(f.published_at)}</span>
        </li>
      ))}
    </ul>
  );
  return (
    <div className="ticker" aria-label="Latest security threats">
      <span className="ticker-label"><span className="live-dot" />LIVE THREATS</span>
      <div className="ticker-viewport">
        <div className="ticker-track" style={{ animationDuration: `${seconds}s` }}>
          {row("a")}
          {row("b")}
        </div>
      </div>
    </div>
  );
}
