import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type AiStatus } from "../../api";
import { fmtDateTime } from "../../time";

// AI administration (module 6): model and gateway status, the knowledge the AI can search, the team's runbooks,
// and 24 h usage. External AI providers stay off until they are approved; they need their own consent and data
// policy before any data may leave the deployment.

interface Admin {
  status: AiStatus;
  settings: { chat_model: string | null; embed_model: string | null; auto_summary: boolean; timeout_seconds: number; external_providers: string };
  knowledge: Record<string, { label: string; documents: number; chunks: number; updated: string | null }>;
  usage_24h: { purpose: string; trigger: string; status: string; count: number; avg_seconds: number | null }[];
}
interface Doc { id: number; title: string; body: string; created_by: string; updated_at: string }

const PURPOSE: Record<string, string> = { incident_summary: "Incident summary", knowledge_question: "Question", ai_check: "Health check" };

export function AiAdmin() {
  const [d, setD] = useState<Admin | null>(null);
  const [docs, setDocs] = useState<Doc[]>([]);
  const [edit, setEdit] = useState<{ id: number | null; title: string; body: string } | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setD(await api<Admin>("/ai/admin"));
      setDocs(await api<Doc[]>("/ai/knowledge/docs"));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => void load(), [load]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!edit) return;
    try {
      const body = { title: edit.title, body: edit.body };
      if (edit.id) await api(`/ai/knowledge/docs/${edit.id}`, { method: "PUT", body });
      else await api("/ai/knowledge/docs", { method: "POST", body });
      setEdit(null);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };
  const remove = async (doc: Doc) => {
    if (!window.confirm(`Delete the runbook "${doc.title}"?`)) return;
    try { await api(`/ai/knowledge/docs/${doc.id}`, { method: "DELETE" }); await load(); } catch (err) { setError((err as Error).message); }
  };

  const st = d?.status;
  return (
    <>
      <h1>AI providers</h1>
      {error && <p role="alert" className="error">{error}</p>}
      <div className="grid-2">
        <section className="card" aria-label="Local models">
          <h2>Local models</h2>
          <dl className="kv">
            <dt>Status</dt><dd>{!st ? "…" : !st.enabled ? "Switched off" : st.available ? "Available" : `Not available: ${st.detail}`}</dd>
            <dt>Analyst model</dt><dd className="mono">{st?.models.join(", ") || d?.settings.chat_model || "None"}</dd>
            <dt>Knowledge search model</dt><dd className="mono">{st?.embed_model ?? (d?.settings.embed_model ? `${d.settings.embed_model} (not installed)` : "None")}</dd>
            <dt>Automatic summaries</dt><dd>{d?.settings.auto_summary ? "On (new and growing incidents)" : "Off"}</dd>
            <dt>Time limit</dt><dd>{d?.settings.timeout_seconds ?? "…"} s per answer</dd>
          </dl>
          <p className="muted small">Models run on this server's Ollama, which has no internet access. New models are added with deploy step 33.</p>
        </section>
        <section className="card" aria-label="External providers">
          <h2>External providers</h2>
          <p><strong>Off.</strong> No data leaves this deployment.</p>
          <p className="muted small">
            Cloud models (bring your own key) can be added later through the same gateway. They need approval of the
            provider and of which data categories may be sent, and every request is audited like local ones.
          </p>
        </section>
      </div>

      <section className="card" aria-label="Knowledge">
        <h2>What the AI can look up</h2>
        <div className="table-wrap">
          <table aria-label="Knowledge sources">
            <thead><tr><th>Source</th><th>Items</th><th>Indexed text chunks</th><th>Last indexed</th></tr></thead>
            <tbody>
              {d && Object.entries(d.knowledge).map(([k, v]) => (
                <tr key={k}><td>{v.label}</td><td>{v.documents}</td><td>{v.chunks}</td><td>{v.updated ? fmtDateTime(v.updated) : "Not yet"}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted small">Closed incidents with a resolution, CISA KEV and the runbooks below are indexed automatically every few minutes.</p>
      </section>

      <section className="card" aria-label="Runbooks">
        <div className="row-between">
          <h2>Runbooks</h2>
          {!edit && <button onClick={() => setEdit({ id: null, title: "", body: "" })}>Add runbook</button>}
        </div>
        {edit && (
          <form onSubmit={(e) => void save(e)} aria-label="Runbook">
            <label>Title<input value={edit.title} onChange={(e) => setEdit({ ...edit, title: e.target.value })} maxLength={200} /></label>
            <label>Text<textarea rows={12} value={edit.body} onChange={(e) => setEdit({ ...edit, body: e.target.value })} /></label>
            <div className="row">
              <button type="submit" disabled={edit.title.trim().length < 3 || edit.body.trim().length < 20}>Save</button>
              <button type="button" className="ghost" onClick={() => setEdit(null)}>Cancel</button>
            </div>
          </form>
        )}
        {docs.length === 0 ? <p className="muted">No runbooks yet. Add your team's procedures so the AI can point analysts to them.</p> : (
          <ul className="qa" aria-label="Runbook list">
            {docs.map((doc) => (
              <li key={doc.id} className="row-between">
                <span><strong>{doc.title}</strong> <span className="muted small">· {doc.created_by} · {fmtDateTime(doc.updated_at)}</span></span>
                <span className="row">
                  <button className="ghost" onClick={() => setEdit({ id: doc.id, title: doc.title, body: doc.body })}>Edit</button>
                  <button className="ghost" onClick={() => void remove(doc)}>Delete</button>
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card" aria-label="Usage">
        <h2>Last 24 hours</h2>
        {d && d.usage_24h.length === 0 ? <p className="muted">No AI requests.</p> : (
          <div className="table-wrap">
            <table aria-label="AI usage">
              <thead><tr><th>Purpose</th><th>Requested by</th><th>Result</th><th>Requests</th><th>Average time</th></tr></thead>
              <tbody>
                {d?.usage_24h.map((u) => (
                  <tr key={`${u.purpose}-${u.trigger}-${u.status}`}>
                    <td>{PURPOSE[u.purpose] ?? u.purpose}</td><td>{u.trigger === "auto" ? "Automatic" : "Analyst"}</td>
                    <td>{u.status}</td><td>{u.count}</td><td>{u.avg_seconds != null ? `${u.avg_seconds} s` : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted small">Every prompt and answer is kept in the AI audit trail (auditors: /api/v1/ai/requests).</p>
      </section>
    </>
  );
}
