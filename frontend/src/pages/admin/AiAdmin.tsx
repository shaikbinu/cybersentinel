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
  coverage?: { open: number; judged: number; scored_current: number; scored_ever: number; summarised: number; proposals_pending: number; raised_by_ai: number };
  proposals_30d?: { made: number; accepted: number; rejected: number };
  errors?: { id: number; created_at: string; purpose: string; object_id: string | null; error: string | null; completion_tokens: number | null; seconds: number | null }[];
}

function pct(n: number, of: number) {
  return of ? `${Math.round((n / of) * 100)}%` : "-";
}

// How much of the open work the AI has read, what people did with its proposals, and the latest failures.
function Coverage({ d }: { d: Admin }) {
  const c = d.coverage, p = d.proposals_30d;
  if (!c) return null;
  const decided = p ? p.accepted + p.rejected : 0;
  return (
    <section className="card" aria-label="AI coverage">
      <h2>AI coverage</h2>
      <div className="table-wrap">
        <table aria-label="AI coverage of open incidents">
          <thead><tr><th>Open incidents</th><th>Scored on the latest evidence</th><th>With an AI summary</th><th>Proposals waiting</th><th>Brought back by the AI</th></tr></thead>
          <tbody><tr>
            <td>{c.open}</td><td>{c.scored_current} of {c.judged} judged ({pct(c.scored_current, c.judged)})</td>
            <td>{c.summarised} ({pct(c.summarised, c.open)})</td><td>{c.proposals_pending}</td><td>{c.raised_by_ai}</td>
          </tr></tbody>
        </table>
      </div>
      {p && <p>Last 30 days: the AI made {p.made} proposal(s); people accepted {p.accepted} and rejected {p.rejected}
        {decided ? ` (${pct(p.accepted, decided)} accepted)` : ""}.</p>}
      <p className="muted small">One triage request per incident gives the risk score, the summary and a proposal. Proposals are never carried out on their own: an analyst accepts or rejects each one.</p>
      {d.errors && d.errors.length > 0 && (
        <details>
          <summary className="small">Latest failed AI requests ({d.errors.length})</summary>
          <div className="table-wrap">
            <table className="compact" aria-label="Failed AI requests">
              <thead><tr><th>When</th><th>Purpose</th><th>Incident</th><th>Error</th><th>Tokens</th><th>Time</th></tr></thead>
              <tbody>{d.errors.map((e) => (
                <tr key={e.id}><td>{fmtDateTime(e.created_at)}</td><td>{PURPOSE[e.purpose] ?? e.purpose}</td><td>{e.object_id ? `#${e.object_id}` : ""}</td>
                  <td className="small">{e.error}</td><td>{e.completion_tokens ?? ""}</td><td>{e.seconds != null ? `${e.seconds} s` : ""}</td></tr>
              ))}</tbody>
            </table>
          </div>
        </details>
      )}
    </section>
  );
}
interface Doc {
  id: number; title: string; body: string; created_by: string; updated_at: string; status: "approved" | "draft";
  origin: "human" | "ai"; source_incidents: number[]; approved_by: string | null; approved_at: string | null;
}

const PURPOSE: Record<string, string> = {
  incident_summary: "Incident summary", incident_risk: "Incident triage (score, summary, proposal)", knowledge_question: "Question", ai_check: "Health check",
  soc_briefing: "Daily SOC briefing", report_summary: "Report executive summary", noise_review: "Noise review",
};

export function AiAdmin() {
  const [d, setD] = useState<Admin | null>(null);
  const [docs, setDocs] = useState<Doc[]>([]);
  const [edit, setEdit] = useState<{ id: number | null; title: string; body: string } | null>(null);
  const [drafting, setDrafting] = useState(0);
  const [draftTitle, setDraftTitle] = useState<string | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const r = await api<{ docs: Doc[]; drafting: number }>("/ai/knowledge/docs");
      setDocs(r.docs);
      setDrafting(r.drafting);
    } catch (e) {
      setError((e as Error).message);
    }
    // SOC leads manage runbooks without AI administration rights: the status panels are then simply hidden
    api<Admin>("/ai/admin").then(setD).catch(() => undefined);
  }, []);
  useEffect(() => void load(), [load]);
  useEffect(() => {
    if (!drafting) return;
    const t = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(t);
  }, [drafting, load]);

  const draft = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api("/ai/knowledge/docs/draft", { method: "POST", body: { title: draftTitle } });
      setDraftTitle(null);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };
  const approve = async (doc: Doc) => {
    try { await api(`/ai/knowledge/docs/${doc.id}/approve`, { method: "POST" }); await load(); } catch (err) { setError((err as Error).message); }
  };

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
    if (!window.confirm(doc.status === "draft" ? `Reject the draft "${doc.title}"?` : `Delete the runbook "${doc.title}"?`)) return;
    try { await api(`/ai/knowledge/docs/${doc.id}`, { method: "DELETE" }); await load(); } catch (err) { setError((err as Error).message); }
  };

  const st = d?.status;
  return (
    <>
      <h1>AI providers</h1>
      {error && <p role="alert" className="error">{error}</p>}
      {d && <div className="grid-2">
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
      </div>}

      {d && <section className="card" aria-label="Knowledge">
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
        <p className="muted small">Closed incidents with a resolution, CISA KEV and the approved runbooks below are indexed automatically every few minutes.</p>
      </section>}

      <section className="card" aria-label="Runbooks">
        <div className="row-between">
          <h2>Runbooks</h2>
          {!edit && draftTitle === null && (
            <span className="row">
              <button className="ghost" onClick={() => setDraftTitle("")}>Draft with AI</button>
              <button onClick={() => setEdit({ id: null, title: "", body: "" })}>Add runbook</button>
            </span>
          )}
        </div>
        <p className="muted small">
          The AI drafts a runbook by itself once three or more incidents of the same kind have been closed with a
          resolution. Drafts are AI-generated and unverified: the AI does not use them until a SOC lead or AI
          administrator approves them.
        </p>
        {drafting > 0 && <p className="muted small">The local model is drafting {drafting === 1 ? "a runbook" : `${drafting} runbooks`}…</p>}
        {draftTitle !== null && (
          <form onSubmit={(e) => void draft(e)} aria-label="Draft with AI" className="row">
            <label className="grow">What should the runbook cover?
              <input value={draftTitle} onChange={(e) => setDraftTitle(e.target.value)} maxLength={200} placeholder="For example: Password spraying against the VPN" />
            </label>
            <button type="submit" disabled={draftTitle.trim().length < 5}>Draft from past incidents</button>
            <button type="button" className="ghost" onClick={() => setDraftTitle(null)}>Cancel</button>
          </form>
        )}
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
              <li key={doc.id}>
                <div className="row-between">
                  <span>
                    <strong>{doc.title}</strong>{" "}
                    {doc.status === "draft"
                      ? <span className="ai-badge">Draft · AI-generated, unverified</span>
                      : <span className="muted small">· approved by {doc.approved_by ?? doc.created_by}{doc.approved_at ? `, ${fmtDateTime(doc.approved_at)}` : ""}</span>}
                  </span>
                  <span className="row">
                    {doc.status === "draft" && <button onClick={() => void approve(doc)}>Approve</button>}
                    <button className="ghost" onClick={() => setEdit({ id: doc.id, title: doc.title, body: doc.body })}>Edit</button>
                    <button className="ghost" onClick={() => void remove(doc)}>{doc.status === "draft" ? "Reject" : "Delete"}</button>
                  </span>
                </div>
                {doc.source_incidents.length > 0 && (
                  <p className="muted small">From incidents {doc.source_incidents.map((i) => `#${i}`).join(", ")}</p>
                )}
                {doc.status === "draft" && <details><summary className="small">Read the draft</summary><div className="ai-text">{doc.body}</div></details>}
              </li>
            ))}
          </ul>
        )}
      </section>

      {d && <Coverage d={d} />}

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
