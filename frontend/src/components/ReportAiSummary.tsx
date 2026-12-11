import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { fmtDateTime } from "../time";
import { Page } from "../pages/DarkWebReport";

// AI executive summary at the front of a printable report: drafted by the local AI from the report's own figures
// (automatically once a day for the posture and 30-day activity reports, or on request). Labelled as AI-drafted so
// the reader knows to check it; the figures in the rest of the report are the source of truth.

interface Row {
  id: number; status: "running" | "ok" | "error"; created_at: string; model: string | null; trigger: string; username: string;
  error: string | null; summary: { summary: string; highlights: string[]; recommendations: string[] } | null;
}

export function ReportAiSummary({ report, days = 30, kind, org }: { report: "posture" | "activity"; days?: number; kind: string; org: string }) {
  const { me } = useAuth();
  const [row, setRow] = useState<Row | null>(null);
  const [error, setError] = useState("");
  const q = `report=${report}&days=${days}`;
  const load = useCallback(() => { api<Row | null>(`/reports/ai-summary?${q}`).then(setRow).catch(() => setRow(null)); }, [q]);
  useEffect(() => load(), [load]);
  const running = row?.status === "running";
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [running, load]);

  const ask = async () => {
    setError("");
    try { setRow(await api<Row>(`/reports/ai-summary?${q}`, { method: "POST" })); } catch (e) { setError((e as Error).message); }
  };
  const s = row?.status === "ok" ? row.summary : null;
  return (
    <>
      {can(me, "ai.investigate") && (
        <div className="rp-tools no-print" aria-label="AI executive summary controls">
          <button type="button" disabled={running} onClick={() => void ask()}>
            {running ? "The local AI is writing the summary…" : s ? "Rewrite the executive summary with local AI" : "Write an executive summary with local AI"}
          </button>
          {row?.status === "error" && <span className="error"> Last attempt failed: {row.error}</span>}
          {error && <span role="alert" className="error"> {error}</span>}
        </div>
      )}
      {s && row && (
        <Page kind={kind} title="Executive summary" sub="Drafted by the local AI from the figures in this report. Check it against the sections that follow." org={org} n="Executive summary">
          <p>{s.summary}</p>
          {s.highlights.length > 0 && <><h3>Highlights</h3><ul>{s.highlights.map((h, i) => <li key={i}>{h}</li>)}</ul></>}
          {s.recommendations.length > 0 && <><h3>Recommended actions</h3><ol>{s.recommendations.map((h, i) => <li key={i}>{h}</li>)}</ol></>}
          <p className="rp-note">AI-drafted {fmtDateTime(row.created_at)}{row.model ? ` by the local model ${row.model}` : ""}{row.trigger === "user" ? ` at the request of ${row.username}` : ""}. No report data left this deployment.</p>
        </Page>
      )}
    </>
  );
}
