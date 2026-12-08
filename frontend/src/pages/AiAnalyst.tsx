import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type AiRequestRow, type AiStatus } from "../api";
import { fmtDateTime } from "../time";

// AI Analyst (module 6): ask the local model about this deployment's own data (incidents, alerts, vulnerabilities)
// and about past incidents, known exploited vulnerabilities and the team's runbooks. The model only picks from a
// fixed list of read-only queries; the server checks and runs them, and the page shows which ones were used.
// Answers are labelled as AI-generated, and every question is in the AI audit trail.

type Asked = AiRequestRow & { question: string };

export function AiAnalyst() {
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [rows, setRows] = useState<Asked[]>([]);
  const [question, setQuestion] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try { setRows(await api<Asked[]>("/ai/ask")); } catch (e) { setError((e as Error).message); }
  }, []);
  useEffect(() => {
    api<AiStatus>("/ai/status").then(setStatus).catch(() => undefined);
    void load();
  }, [load]);
  const running = rows.some((r) => r.status === "running");
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(() => void load(), 4000);
    return () => window.clearInterval(t);
  }, [running, load]);

  const ask = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await api("/ai/ask", { method: "POST", body: { question } });
      setQuestion("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const ready = status?.available;
  return (
    <>
      <h1>AI Analyst</h1>
      <p className="muted small">
        Ask the local model about your own data (incidents, alerts, hosts, addresses, vulnerabilities) and about past
        incidents, known exploited vulnerabilities and your team's runbooks. It picks from a fixed set of read-only
        queries, answers only from their results and the knowledge base, and names its sources. Verify before acting.
      </p>
      {status && !status.enabled && <p className="muted">AI is switched off on this deployment.</p>}
      {status?.enabled && !ready && <p className="muted">Not available yet: {status.detail ?? "no approved model"}.</p>}
      {ready && !status?.embed_model && (
        <p className="muted small">Knowledge search is off until the embedding model is installed: answers use live data only.</p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {ready && (
        <form className="card" onSubmit={(e) => void ask(e)} aria-label="Ask the AI analyst">
          <label>Question
            <textarea value={question} onChange={(e) => setQuestion(e.target.value)} maxLength={1000}
              placeholder="For example: which hosts had the most critical alerts this week, and are any incidents on them still open?" />
          </label>
          <button type="submit" disabled={question.trim().length < 5 || running}>{running ? "Answering…" : "Ask"}</button>
        </form>
      )}
      <h2>Your recent questions</h2>
      {rows.length === 0 ? <p className="muted">None yet.</p> : (
        <ul className="qa" aria-label="Questions">
          {rows.map((r) => {
            const queries = (r.refs ?? []).filter((x) => x.source === "query");
            const material = (r.refs ?? []).filter((x) => x.source !== "query");
            return (
              <li key={r.id}>
                <div className="q">{r.question}</div>
                {r.status === "running" && <p className="muted small">The local model is answering. This can take a minute or two.</p>}
                {r.status === "error" && <p className="error">Failed: {r.error}</p>}
                {r.status === "ok" && <div className="ai-text">{r.response}</div>}
                {queries.length > 0 && (
                  <details className="small">
                    <summary>Live data used ({queries.length} read-only {queries.length === 1 ? "query" : "queries"})</summary>
                    <ul aria-label="Live data queries">
                      {queries.map((x) => (
                        <li key={x.label}>{x.label.replace(/^query: /, "")}{x.rows !== undefined ? ` · ${x.rows} ${x.rows === 1 ? "row" : "rows"}` : ""}</li>
                      ))}
                    </ul>
                  </details>
                )}
                <p className="muted small">
                  {fmtDateTime(r.created_at)}{r.model ? ` · ${r.model}` : ""}
                  {material.length > 0 ? ` · material given: ${material.map((x) => x.label).join("; ")}` : ""}
                  {" · AI-generated"}
                </p>
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}
