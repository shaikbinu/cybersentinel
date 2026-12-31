import { Fragment, useCallback, useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type AlertDetail, type Decision, type AiProposal, type AiRequestRow, type AiStatus, type EscalationPolicy, type Incident, type IncidentDetail, type IncidentStatus, type Issue, type Lane, type LaneSummary, type ReviewState, type Verdict } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";
import { IndicatorLookups } from "./IndicatorLookups";
import { EvidencePack } from "../components/EvidencePack";
import { InvestigationPanel } from "../components/InvestigationPanel";

// Incidents are opened automatically only by level 12+ alerts and by the correlation rules; suppressed alerts never
// open one. Analysts triage them here: status, owner, notes, and their decision (true positive, benign or false
// positive) with the reason. Each alert shows what it actually recorded and why its rule fired. Every change is
// written to the audit log.

const STATUS: Record<IncidentStatus, string> = {
  new: "New", acknowledged: "Acknowledged", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive",
};
const RULE: Record<string, string> = {
  high_level: "Level 12+ alert", known_bad_ip: "Known-bad address", web_threat: "Malicious web sites", cloud_spray: "Microsoft 365 sign-in attack", m365_account: "Microsoft 365 account", password_spray: "Password spraying", vpn_repeat: "Repeated failed VPN logins", attack_chain: "Attack chain", spread: "Spread across hosts", lateral_movement: "Lateral movement (Clear NDR)",
};
const CLOSED: IncidentStatus[] = ["resolved", "false_positive"];
const DECISION: Record<Decision, string> = { true_positive: "True positive", benign: "Benign", false_positive: "False positive" };
const MARK = { for: "▲", against: "▽", neutral: "•" };

// What one alert recorded: fixed checks on the facts first, then the facts, why the rule fired, and the log message.
function AlertFacts({ d }: { d: AlertDetail }) {
  return (
    <div className="alert-facts">
      {d.checks.length > 0 && (
        <ul className="plain small" aria-label="Checks on the facts">
          {d.checks.map((c, n) => <li key={n}><span aria-hidden="true">{MARK[c.weight]}</span> {c.text}</li>)}
        </ul>
      )}
      {d.fields.length > 0 ? (
        <dl className="facts">
          {d.fields.map((f, n) => <Fragment key={n}><dt>{f.label}</dt><dd className="mono small">{f.value}</dd></Fragment>)}
        </dl>
      ) : <p className="muted small">This alert carries no event fields.</p>}
      <p className="small"><strong>Why it fired:</strong> {d.why.join(" ")}</p>
      {d.message && <p className="mono small muted">{d.message}</p>}
    </div>
  );
}
export const VERDICT: Record<Verdict, { label: string; cls: string }> = {
  confirmed: { label: "Confirmed malicious", cls: "bad" }, likely: { label: "Likely malicious", cls: "bad" },
  check: { label: "Needs check", cls: "warn" }, patch: { label: "Patch needed", cls: "warn" }, expected: { label: "Expected / handled", cls: "good" },
  false_positive: { label: "False positive", cls: "muted" },
};

function VerdictPill({ v }: { v?: Verdict | null }) {
  if (!v) return <span className="pill muted">Not judged yet</span>;
  return <span className={`pill verdict ${VERDICT[v].cls}`}>{VERDICT[v].label}</span>;
}

// Escalation timers: an incident nobody picked up (owner or status) in time is escalated, then again at twice the timer.
function EscalationChip({ i }: { i: Incident }) {
  if (i.escalation_level && i.escalation_level > 0 && i.status === "new" && !i.assignee) {
    return <div className="small"><span className="pill verdict bad" title={i.escalated_at ? `Escalated ${fmtDateTime(i.escalated_at)}` : ""}>
      {i.escalation_level > 1 ? "Escalated twice" : "Escalated"}</span></div>;
  }
  if (!i.escalation_due_at) return null;
  const min = Math.round((new Date(i.escalation_due_at).getTime() - Date.now()) / 60000);
  return <div className="small muted" title={`Escalated at ${fmtDateTime(i.escalation_due_at)} unless someone takes it or changes the status`}>
    {min > 0 ? `Pick up within ${min < 120 ? `${min} min` : `${Math.round(min / 60)} h`}` : "Escalating"}</div>;
}

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

function EscalationSettings() {
  const { me } = useAuth();
  const edit = can(me, "detections.manage");
  const [pol, setPol] = useState<EscalationPolicy | null>(null);
  const [draft, setDraft] = useState<EscalationPolicy | null>(null);
  const [msg, setMsg] = useState("");
  useEffect(() => {
    api<EscalationPolicy>("/incidents/escalation").then((p) => { setPol(p); setDraft(p); }).catch(() => undefined);
  }, []);
  if (!pol || !draft) return null;
  const save = async () => {
    try {
      const p = await api<EscalationPolicy>("/incidents/escalation", { method: "PUT", body: {
        enabled: draft.enabled, critical: draft.critical, high: draft.high, medium: draft.medium, low: draft.low } });
      setPol(p); setDraft(p); setMsg("Saved.");
    } catch (e) {
      setMsg((e as Error).message);
    }
  };
  const changed = SEVERITIES.some((s) => draft[s] !== pol[s]) || draft.enabled !== pol.enabled;
  const summary = pol.enabled ? SEVERITIES.filter((s) => pol[s] > 0).map((s) => `${s} ${pol[s]} min`).join(", ") || "no timers" : "off";
  return (
    <details className="panel escalation-settings" aria-label="Escalation timers">
      <summary><strong>Escalation timers</strong> <span className="muted small">({summary})</span></summary>
      <div className="panel-body">
        <p className="muted small">An open incident that nobody takes or moves on from New within its severity's time is escalated: a timeline note, an audit record and a message to the notification channels (Teams, WhatsApp, email) set up under Integrations. If it is still not picked up at twice the time, it is escalated once more. Escalation never changes the status, severity or owner. 0 = no timer.</p>
        <div className="row filters">
          <label><input type="checkbox" checked={draft.enabled} disabled={!edit} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} /> Timers on</label>
          {SEVERITIES.map((s) => (
            <label key={s}>{s[0].toUpperCase() + s.slice(1)} (minutes)
              <input type="number" min={0} max={1440} value={draft[s]} disabled={!edit || !draft.enabled}
                onChange={(e) => setDraft({ ...draft, [s]: Math.max(0, Math.min(1440, Number(e.target.value) || 0)) })} />
            </label>
          ))}
          {edit && <button disabled={!changed} onClick={() => void save()}>Save timers</button>}
        </div>
        {!edit && <p className="muted small">A SOC lead or administrator can change the timers.</p>}
        {msg && <p className="small" role="status">{msg}</p>}
      </div>
    </details>
  );
}

const AGREE = { agree: "agrees with the rules", higher: "thinks it is more serious than the rules", lower: "thinks it is less serious than the rules" };

function riskCls(n?: number | null) {
  return n == null ? "muted" : n >= 70 ? "bad" : n >= 50 ? "warn" : "good";
}

// Combined risk in the list: the higher of the rule risk and the AI score, with the AI score beside it
function RiskCell({ i }: { i: Incident }) {
  if (i.risk == null) return <span className="muted">–</span>;
  const arrow = i.ai_agreement === "higher" ? "↑" : i.ai_agreement === "lower" ? "↓" : "";
  return (
    <span className="risk-cell">
      <span className={`risk-num ${riskCls(i.risk)}`}>{i.risk}</span>
      {i.ai_score != null && (
        <span className="ai-chip" title={`AI score ${i.ai_score}/100: the local AI ${AGREE[i.ai_agreement ?? "agree"]}`}>
          AI {i.ai_score}{arrow}{i.ai_needs_human ? " ⚑" : ""}
        </span>
      )}
    </span>
  );
}

// The AI's second opinion: a score with reasons. It can only raise attention, never hide or close anything.
function AiOpinion({ i }: { i: Incident }) {
  if (!i.verdict) return null;
  return (
    <section className="ai-opinion" aria-label="AI risk score">
      <div className="row-between">
        <h3>AI risk score: {i.ai_score != null
          ? <><span className={`risk-num ${riskCls(i.ai_score)}`}>{i.ai_score}</span><small className="muted"> / 100</small></>
          : <small className="muted">not scored yet</small>}</h3>
        <span className="small muted">Rule risk {i.verdict_score ?? "–"} · queue uses the higher: {i.risk ?? "–"}</span>
      </div>
      {i.ai_score != null && <>
        <p>The local AI {AGREE[i.ai_agreement ?? "agree"]}{i.ai_needs_human ? " and asks for a person to look at it" : ""}.</p>
        {i.ai_reasons && i.ai_reasons.length > 0 && <ul className="ai-reasons">{i.ai_reasons.map((r, n) => <li key={n}>{r}</li>)}</ul>}
        <p className="muted small">Scored {i.ai_at ? ago(i.ai_at) : ""}{i.ai_model ? ` by ${i.ai_model}` : ""}, from the same alerts and the verdict evidence. Every request is in the AI audit trail.</p>
      </>}
      <p className="muted small">What the AI does here: it reads every incident and gives a second opinion. A score of 70 or more, or a request for a person, brings an automatically handled incident back to Needs action. It never closes, hides or lowers anything, and when AI is off the rules work on their own.</p>
    </section>
  );
}

// The verdict: decided by fixed rules from the evidence of every source (never by the AI), with what to do.
function VerdictPanel({ i, write, onMoved }: { i: Incident; write: boolean; onMoved: () => void }) {
  const [error, setError] = useState("");
  const back = async () => {
    try {
      await api(`/incidents/${i.id}/needs-action`, { method: "POST" });
      onMoved();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  if (!i.verdict) return null;
  const mark = { against: "▲", for: "▽", neutral: "•" };
  return (
    <section className={`verdict-panel v-${i.verdict}`} aria-label="Verdict">
      <div className="row-between">
        <h3>Verdict: <VerdictPill v={i.verdict} /> {i.verdict_confidence ? <small className="muted">{i.verdict_confidence}% confidence</small> : null}</h3>
        {i.handled_auto && write && <button className="ghost" onClick={() => void back()}>Move back to Needs action</button>}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {i.handled_auto && <p className="small"><strong>Handled automatically.</strong> It stays off the Needs action list and comes back on its own if new evidence changes the verdict.</p>}
      <p>{i.verdict_reason}</p>
      {i.verdict_action && <p><strong>What to do:</strong> {i.verdict_action}</p>}
      {i.verdict_evidence && i.verdict_evidence.length > 0 && (
        <ul className="verdict-evidence" aria-label="Verdict evidence">
          {i.verdict_evidence.map((e, n) => (
            <li key={n} className={`w-${e.weight}`}><span aria-hidden="true">{mark[e.weight] ?? "•"}</span> <strong>{e.source}:</strong> {e.text}</li>
          ))}
        </ul>
      )}
      <p className="muted small">▲ points to an attack, ▽ points away from one. Decided by fixed rules from the evidence of every connected source; the AI score below is a second opinion that can only raise attention.</p>
    </section>
  );
}

const LANE: Record<Lane, { label: string; cls: string; means: string }> = {
  fast: { label: "Fast path", cls: "bad", means: "the evidence confirms it: act now" },
  alert: { label: "Alert", cls: "warn", means: "enough points to an attack to tell somebody now" },
  queue: { label: "Queue", cls: "muted", means: "a person looks at it in working hours" },
  drop: { label: "Drop", cls: "good", means: "explained and kept for audit" },
};

function LanePill({ i }: { i: Incident }) {
  if (!i.lane) return <span className="muted">–</span>;
  return <span className={`pill ${LANE[i.lane].cls}`} title={`Score ${i.score ?? "–"}: ${LANE[i.lane].means}`}>{LANE[i.lane].label}{i.score != null ? ` ${i.score}` : ""}</span>;
}

// The score: every factor counted from the evidence pack, with its points, and the lane that follows. Fixed rules,
// no AI. In the Drop lane a person records whether dropping it was right.
function ScorePanel({ i, write, onDone }: { i: Incident; write: boolean; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  if (!i.lane || i.score == null) return null;
  const answer = async (agree: boolean) => {
    setBusy(true);
    setError("");
    try {
      await api(`/incidents/${i.id}/drop-audit`, { method: "POST", body: { agree, note: note.trim() || null } });
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="score-panel" aria-label="Score and lane">
      <div className="row-between">
        <h3>Score: <span className={`risk-num ${riskCls(i.score)}`}>{i.score}</span><small className="muted"> / 100</small> · lane <span className={`pill ${LANE[i.lane].cls}`}>{LANE[i.lane].label}</span></h3>
        {i.score_at && <span className="small muted">scored {ago(i.score_at)}</span>}
      </div>
      {i.lane_reason && <p>{i.lane_reason}</p>}
      {i.score_factors && i.score_factors.length > 0 && (
        <table className="compact" aria-label="Score factors">
          <thead><tr><th>Points</th><th>Factor</th><th>From</th></tr></thead>
          <tbody>
            {i.score_factors.map((f) => (
              <tr key={f.key}>
                <td className={`risk-num ${f.points > 0 ? "bad" : f.points < 0 ? "good" : ""}`}>{f.points > 0 ? `+${f.points}` : f.points}</td>
                <td>{f.label}</td>
                <td className="small muted">{f.detail ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {i.drop_audit && <p className="small"><strong>Drop check: {i.drop_audit}</strong> by {i.drop_audit_by ?? "a person"}{i.drop_audit_at ? ` ${ago(i.drop_audit_at)}` : ""}{i.drop_audit_note ? `. ${i.drop_audit_note}` : ""}</p>}
      {i.lane === "drop" && !i.drop_audit && write && (
        <div className="drop-check">
          <label className="small">Was it right to drop this one? <input value={note} maxLength={500} placeholder="Note (optional)" onChange={(e) => setNote(e.target.value)} /></label>
          <button className="ghost" disabled={busy} onClick={() => void answer(true)}>Agree: rightly dropped</button>
          <button className="ghost" disabled={busy} onClick={() => void answer(false)}>Disagree: back to Needs action</button>
        </div>
      )}
      <p className="muted small">Counted by fixed rules from the evidence pack below; no AI. Lanes: Fast path (act now), Alert (tell somebody now), Queue (working hours), Drop (explained, kept for audit). An incident is only dropped when the rule verdict already handled it and the evidence leaves its score under 25.</p>
    </section>
  );
}

const REVIEW_CLS = { malicious: "bad", suspicious: "warn", benign: "good", unclear: "muted" } as const;
const LOCAL_ONLY = "The local model's opinion (AI triage) is the only AI opinion on this incident.";

// The Claude review: a second reading of the same evidence, next to the score engine. Shown for incidents in the
// Alert and Fast path lanes (the only ones sent) and wherever a review exists. Advisory: it changes nothing.
function ReviewPanel({ i, st, write, onDone }: { i: Incident; st?: ReviewState; write: boolean; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!st?.running) return undefined;
    const t = window.setTimeout(onDone, 5000);          // look again until the answer is stored
    return () => window.clearTimeout(t);
  }, [st]);                                             // eslint-disable-line react-hooks/exhaustive-deps
  const r = i.review;
  if (!r && !i.review_note && i.lane !== "alert" && i.lane !== "fast") return null;
  const ask = async () => {
    setBusy(true);
    setError("");
    try {
      await api(`/incidents/${i.id}/review`, { method: "POST" });
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const list = (title: string, items?: string[]) => items && items.length > 0 && (
    <><p className="small"><strong>{title}</strong></p><ul className="plain small">{items.map((x, n) => <li key={n}>{x}</li>)}</ul></>
  );
  return (
    <section className="score-panel" aria-label="Claude review">
      <div className="row-between">
        <h3>Claude review{r && <>: <span className={`pill ${REVIEW_CLS[r.verdict]}`}>{r.verdict}</span> · would choose <span className={`pill ${LANE[r.lane].cls}`}>{LANE[r.lane].label}</span></>}</h3>
        {i.review_at && <span className="small muted">{r && !i.review_note ? "reviewed" : "last tried"} {ago(i.review_at)}</span>}
      </div>
      {r && (
        <>
          <p>{i.review_agrees
            ? <>Agrees with the score engine{r.engine_lane ? ` (lane ${LANE[r.engine_lane].label})` : ""}.</>
            : <><strong>Disagrees with the score engine</strong>{r.engine_lane ? `, which chose ${LANE[r.engine_lane].label}` : ""}. {r.disagreement}</>}</p>
          <p>{r.summary}</p>
          {list("Why", r.reasons)}
          {list("What to look at", r.next_steps)}
          {list("What would settle it", r.missing)}
        </>
      )}
      {i.review_note && <p className="small">{i.review_note}</p>}
      {!r && !i.review_note && st && (
        <p className="small">{st.on && st.eligible ? "Not reviewed yet: the AI worker reviews it on its next round." : `${st.why ?? "No review."} ${LOCAL_ONLY}`}</p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {st?.running && <p className="small muted" role="status">Review running…</p>}
      {(r || i.review_note) && st && !st.running && !(st.on && st.eligible) && (
        <p className="small" role="status">No new review can be asked for now: {st.why ?? "reviews are not being made."}</p>
      )}
      {write && st?.on && st.eligible && !st.running && (
        <button className="ghost" disabled={busy} onClick={() => void ask()}>{r ? "Review again" : "Review now"}</button>
      )}
      <p className="muted small">
        {r && <>Written by {r.model ?? "Claude"} ({r.confidence} confidence){r.fallback ? ", a fallback model" : ""}; {r.masked ? "user names, computer names, email addresses and internal addresses were masked before sending" : "sent without masking"}. </>}
        A second reading of the evidence pack by Claude, for incidents in the Alert and Fast path lanes of clients that agreed to it. Advisory: it changes nothing on the incident.
        {st && st.cap ? ` ${st.used} of ${st.cap} reviews used in the last 24 hours.` : ""}
      </p>
    </section>
  );
}

export const PROPOSAL: Record<AiProposal, { label: string; button: string; short: string }> = {
  close_benign: { label: "Close as resolved (benign or already stopped)", button: "Accept: close as resolved", short: "Close" },
  close_false_positive: { label: "Close as a false positive", button: "Accept: close as false positive", short: "False positive" },
  escalate: { label: "Escalate: start investigating now", button: "Accept: investigate, assign to me", short: "Escalate" },
};

// The AI's triage proposal: a suggestion only. Nothing changes until an analyst accepts it, in their own name.
function AiProposalPanel({ i, write, onDone }: { i: Incident; write: boolean; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (!i.ai_proposal || !i.ai_proposal_state) return null;
  const p = PROPOSAL[i.ai_proposal];
  const decide = async (what: "accept" | "reject") => {
    setBusy(true);
    setError("");
    try {
      await api(`/incidents/${i.id}/ai-proposal/${what}`, { method: "POST" });
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  if (i.ai_proposal_state !== "pending") {
    return <p className="muted small">AI proposal "{p.label}" {i.ai_proposal_state} by {i.ai_proposal_by ?? "a person"}{i.ai_proposal_at ? ` ${ago(i.ai_proposal_at)}` : ""}.</p>;
  }
  const open = !CLOSED.includes(i.status);
  return (
    <section className="ai-proposal" aria-label="AI proposal">
      <h3>AI proposal: {p.label} <span className="ai-badge">Local model · you decide</span></h3>
      {i.ai_proposal_reason && <p>{i.ai_proposal_reason}</p>}
      {error && <p role="alert" className="error">{error}</p>}
      {write && open && (
        <div className="row">
          <button disabled={busy} onClick={() => void decide("accept")}>{p.button}</button>
          <button className="ghost" disabled={busy} onClick={() => void decide("reject")}>Reject</button>
        </div>
      )}
      <p className="muted small">Proposed {i.ai_proposal_at ? ago(i.ai_proposal_at) : ""}{i.ai_model ? ` by ${i.ai_model}` : ""}. Nothing is changed until a person accepts; accepting records the change in your name in the audit log. A rejected proposal is not made again for this incident.</p>
    </section>
  );
}

interface Rules { min_level: number; correlation: Record<string, string> }

// Local AI summary (module 5). Shown only when AI is switched on; the SOC works the same without it. The answer is
// labelled as AI-generated and is never acted on automatically: the analyst verifies it against the alerts below.
function AiSummary({ id }: { id: number }) {
  const { me } = useAuth();
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [req, setReq] = useState<AiRequestRow | null>(null);
  const [error, setError] = useState("");

  const loadLatest = useCallback(async () => {
    try { setReq(await api<AiRequestRow | null>(`/incidents/${id}/ai-summary`)); } catch { /* AI is optional */ }
  }, [id]);
  useEffect(() => {
    api<AiStatus>("/ai/status").then(setStatus).catch(() => undefined);
    void loadLatest();
  }, [loadLatest]);
  const running = req?.status === "running";
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(() => void loadLatest(), 4000);
    return () => window.clearInterval(t);
  }, [running, loadLatest]);

  if (!status?.enabled) return null;
  const ask = async () => {
    setError("");
    try {
      setReq(await api<AiRequestRow>(`/incidents/${id}/ai-summary`, { method: "POST" }));
    } catch (e) {
      setError((e as Error).message);
    }
  };
  return (
    <section className="ai-summary" aria-label="AI summary">
      <div className="row-between">
        <h3>AI summary <span className="ai-badge">Local model · verify before acting</span></h3>
        {can(me, "ai.investigate") && status.available && (
          <button className="ghost" disabled={running} onClick={() => void ask()}>
            {running ? "Summarising…" : req ? "Summarise again" : "Summarise with local AI"}
          </button>
        )}
      </div>
      {!status.available && <p className="muted small">Local AI is not available: {status.detail}</p>}
      {error && <p role="alert" className="error">{error}</p>}
      {running && <p className="muted small">The local model is reading the incident. On this server that can take a minute or two.</p>}
      {!req && status.available && <p className="muted small">A summary is written automatically for new incidents within a few minutes.</p>}
      {req?.status === "error" && <p role="alert" className="error">AI summary failed: {req.error}</p>}
      {req?.status === "ok" && (
        <>
          <div className="ai-text">{req.response}</div>
          {req.refs && req.refs.length > 0 && (
            <p className="muted small">Context given to the model: {req.refs.map((r) => r.label).join("; ")}</p>
          )}
          <p className="muted small">
            {req.model} · {req.trigger === "auto" ? "automatic" : `asked by ${req.username}`} · {fmtDateTime(req.finished_at ?? req.created_at)}
            {req.duration_ms ? ` · ${Math.round(req.duration_ms / 1000)} s` : ""} · AI-generated from this incident's alerts and notes
          </p>
        </>
      )}
    </section>
  );
}

function Detail({ id, onChange }: { id: number; onChange: () => void }) {
  const { me } = useAuth();
  const write = can(me, "incidents.write");
  const [d, setD] = useState<IncidentDetail | null>(null);
  const [status, setStatus] = useState<IncidentStatus>("new");
  const [resolution, setResolution] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [decision, setDecision] = useState<Decision | "">("");
  const [why, setWhy] = useState("");
  const [tab, setTab] = useState<"overview" | "ai" | "evidence" | "investigation" | "steps" | "notes">("overview");

  const load = useCallback(async () => {
    try {
      const r = await api<IncidentDetail>(`/incidents/${id}`);
      setD(r);
      setStatus(r.incident.status);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [id]);
  useEffect(() => void load(), [load]);

  const patch = async (body: Record<string, unknown>) => {
    try {
      await api(`/incidents/${id}`, { method: "PATCH", body });
      setResolution("");
      setDecision("");
      setWhy("");
      await load();
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const addNote = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api(`/incidents/${id}/notes`, { method: "POST", body: { text: note } });
      setNote("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  if (!d) return error ? <p role="alert" className="error">{error}</p> : <p className="muted">Loading…</p>;
  const i = d.incident;
  const closing = CLOSED.includes(status) && status !== i.status;
  return (
    <section className="panel incident-detail" aria-label="Incident detail">
      <div className="panel-head">
        <h2>#{i.id} {i.title}</h2>
        <span className={`sev sev-${i.severity}`}>{i.severity}</span>
      </div>
      <div className="panel-body">
        {error && <p role="alert" className="error">{error}</p>}
        {(i.code || i.subject) && <p className="muted">{[i.code, i.subject].filter(Boolean).join(" · ")}</p>}
        {/* What the analyst does stays on top; everything to read is in the tabs below. The panels stay
            mounted, so a collection or a check that is running is not started again on a tab change. */}
        {write && d.decisions && (
          <section aria-label="Your decision">
            <h3>Your decision</h3>
            <p className="muted small">Read what the alerts recorded (Evidence and alerts), then say what this was. It closes the incident in your name, and the next incident of the same detection shows your decision.</p>
            <div className="row filters">
              {d.decisions.map((x) => (
                <label key={x.key} title={x.meaning}><input type="radio" name="decision" checked={decision === x.key} onChange={() => setDecision(x.key)} /> {x.label}</label>
              ))}
              <label className="grow">Why<input value={why} maxLength={1000} onChange={(e) => setWhy(e.target.value)} placeholder="What you checked and what it showed" /></label>
              <button disabled={!decision || why.trim().length < 5} onClick={() => void patch({ disposition: decision, resolution: why.trim() })}>Record decision</button>
            </div>
            {decision && <p className="small">{DECISION[decision]}: {d.decisions.find((x) => x.key === decision)?.meaning}.</p>}
          </section>
        )}
        {write && (
          <div className="row filters">
            <label>Status
              <select value={status} onChange={(e) => setStatus(e.target.value as IncidentStatus)}>
                {Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </label>
            {closing && (
              <label>How was it resolved?<input value={resolution} onChange={(e) => setResolution(e.target.value)} placeholder="Root cause and action taken" /></label>
            )}
            <button disabled={status === i.status || (closing && resolution.trim().length < 5)}
              onClick={() => void patch({ status, ...(closing ? { resolution } : {}) })}>Update status</button>
            {i.assignee !== me?.username && <button className="ghost" onClick={() => void patch({ assignee: me?.username })}>Assign to me</button>}
          </div>
        )}
        <div className="tabs incident-tabs" role="tablist" aria-label="Incident sections">
          {([["overview", "Overview"], ["ai", "AI opinions"], ["evidence", `Evidence and alerts (${d.alerts.length})`],
            ["investigation", "Investigation"], ["steps", "Response steps"], ["notes", `Notes (${d.notes.length})`]] as const).map(([k, label]) => (
            <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}>{label}</button>
          ))}
        </div>
        <div role="tabpanel" data-tab="overview" className={tab === "overview" ? undefined : "tab-off"}>
        <AiProposalPanel i={i} write={write} onDone={() => { void load(); onChange(); }} />
        <VerdictPanel i={i} write={write} onMoved={() => { void load(); onChange(); }} />
        <ScorePanel i={i} write={write} onDone={() => { void load(); onChange(); }} />
        {d.earlier && d.earlier.length > 0 && (
          <section aria-label="Earlier decisions">
            <h3>Earlier decisions on the same detection</h3>
            <ul className="plain small">
              {d.earlier.map((e) => (
                <li key={e.id}>#{e.id}, closed {fmtDateTime(e.closed_at)}{e.by ? ` by ${e.by}` : ""}: <strong>{e.decision ? DECISION[e.decision] : "Resolved"}</strong>. {e.reason}</li>
              ))}
            </ul>
          </section>
        )}
        <Evidence d={d} />
        <dl className="facts">
          <dt>Opened by</dt><dd>{RULE[i.rule] ?? i.rule}</dd>
          <dt>Status</dt><dd>{STATUS[i.status]}{i.resolution ? `: ${i.resolution}` : ""}</dd>
          {i.disposition && (<><dt>Decision</dt><dd>{DECISION[i.disposition]}{i.disposition_by ? `, by ${i.disposition_by}` : ""}</dd></>)}
          <dt>Owner</dt><dd>{i.assignee ?? "Unassigned"}</dd>
          {(i.escalation_level || i.escalation_due_at) ? (<><dt>Escalation</dt><dd>
            {i.escalation_level ? `Escalated${i.escalation_level > 1 ? " twice" : ""}${i.escalated_at ? `, last ${fmtDateTime(i.escalated_at)}` : ""}. ` : ""}
            {i.escalation_due_at ? `Escalated${i.escalation_level ? " again" : ""} at ${fmtDateTime(i.escalation_due_at)} unless someone takes it or changes the status.` : ""}
          </dd></>) : null}
          <dt>{i.agent_name || i.src_ip ? "Asset" : "Hosts"}</dt>
          <dd>{i.agent_name ?? i.src_ip ?? ([...new Set(d.alerts.map((a) => a.agent).filter(Boolean))].join(", ") || "Unknown")}</dd>
          <dt>Alerts</dt><dd>{i.alert_count}, {fmtDateTime(i.first_seen)} to {fmtDateTime(i.last_seen)}</dd>
          {i.mitre_ids.length > 0 && (<><dt>ATT&amp;CK</dt><dd className="mono">{i.mitre_ids.join(", ")}</dd></>)}
        </dl>
        </div>
        <div role="tabpanel" data-tab="ai" className={tab === "ai" ? undefined : "tab-off"}>
        <ReviewPanel i={i} st={d.review_state} write={write} onDone={() => void load()} />
        <AiOpinion i={i} />
        <AiSummary id={id} />
        </div>
        <div role="tabpanel" data-tab="evidence" className={tab === "evidence" ? undefined : "tab-off"}>
        {d.evidence && (
          <section aria-label="Verified facts">
            <h3>Sign-ins in this incident (from the sign-in logs)</h3>
            <div className="table-wrap">
              <table className="compact" aria-label="Sign-ins in this incident">
                <thead><tr><th>Time</th><th>Account</th><th>Address</th><th>Country</th><th>Outcome</th><th>MFA</th><th>Why flagged</th></tr></thead>
                <tbody>
                  {d.evidence.rows.map((r, n) => (
                    <tr key={n}>
                      <td>{fmtDateTime(r.ts)}</td><td className="mono small">{r.account ?? ""}</td>
                      <td className="mono small">{r.src_ip ?? ""}</td><td>{r.country ?? ""}</td>
                      <td>{r.outcome}</td><td className="small">{r.mfa ?? ""}</td><td className="small">{r.why_flagged ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
        <EvidencePack id={id} key={`evidence-${id}`} />
        <h3>Alerts</h3>
        <p className="muted small">Under each alert: what the event recorded, fixed checks on those facts (▲ points to an attack, ▽ points away from one), and why the rule fired.</p>
        <div className="table-wrap">
          <table className="compact" aria-label="Incident alerts">
            <thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Endpoint</th><th>Source</th><th>ATT&amp;CK</th></tr></thead>
            <tbody>
              {d.alerts.map((a, n) => (
                <Fragment key={a.id}>
                <tr>
                  <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                  <td><span className={`sev sev-${a.severity}`}>{a.severity}</span> <small className="muted">L{a.level}</small></td>
                  <td>{a.rule} <small className="muted">#{a.rule_id}</small></td>
                  <td>{a.agent ?? ""}</td>
                  <td className="mono small">{a.src_ip ?? ""}</td>
                  <td className="mono small">{a.mitre.join(", ")}</td>
                </tr>
                {a.detail && (
                  <tr>
                    <td colSpan={6}>
                      <details open={n === 0}>
                        <summary>{a.detail.event ?? "What this alert recorded"}</summary>
                        <AlertFacts d={a.detail} />
                      </details>
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        </div>
        <div role="tabpanel" data-tab="investigation" className={tab === "investigation" ? undefined : "tab-off"}>
        <InvestigationPanel id={id} key={id} />
        <IndicatorLookups id={id} />
        </div>
        <div role="tabpanel" data-tab="steps" className={tab === "steps" ? undefined : "tab-off"}>
        {d.about && (
          <section className="about-rule" aria-label="About this rule">
            <h3>About {d.about.code}: {d.about.name}</h3>
            <p>{d.about.about}</p>
            <ol>{d.about.steps.map((x, n) => <li key={n}>{x}</li>)}</ol>
          </section>
        )}
        {d.playbooks && d.playbooks.length > 0 && (
          <section aria-label="What to do">
            <h3>What to do</h3>
            <p className="muted small">Checked steps for this kind of incident. Advice only: nothing is changed on any device. Apply in a change window and check against your firmware.</p>
            {d.playbooks.map((pb) => (
              <details key={pb.id} open={pb === d.playbooks?.[0]}>
                <summary><strong>{pb.title}</strong></summary>
                <ol>{pb.steps.map((s, n) => <li key={n}>{s}</li>)}</ol>
              </details>
            ))}
          </section>
        )}
        </div>
        <div role="tabpanel" data-tab="notes" className={tab === "notes" ? undefined : "tab-off"}>
        <h3>Timeline</h3>
        <ol className="timeline">
          {d.notes.map((n) => (
            <li key={n.id}><span className="muted small">{fmtDateTime(n.ts)} · {n.author}</span><br />{n.text}</li>
          ))}
        </ol>
        {write && (
          <form onSubmit={(e) => void addNote(e)} className="row" aria-label="Add note">
            <label className="grow">Note<input value={note} onChange={(e) => setNote(e.target.value)} placeholder="What you checked or did" /></label>
            <button type="submit" disabled={!note.trim()}>Add note</button>
          </form>
        )}
        </div>
      </div>
    </section>
  );
}

// The Evidence panel: the playbook first (what to do), then the facts it rests on, one per line.
function Evidence({ d }: { d: IncidentDetail }) {
  const i = d.incident;
  const f = d.facts;
  const e = d.evidence;
  const steps = d.playbooks?.[0]?.steps ?? d.about?.steps ?? [];
  const addresses = e?.addresses?.length ? e.addresses : f?.addresses ?? [];
  const countries = e?.countries?.length ? e.countries : f?.countries ?? [];
  return (
    <section className="evidence" aria-label="Evidence">
      <h3>Evidence</h3>
      {steps.length > 0 && (
        <div className="playbook">
          <strong>Playbook{d.playbooks?.[0] ? `: ${d.playbooks[0].title}` : ""}</strong>
          <ol>{steps.map((x, n) => <li key={n}>{x}</li>)}</ol>
        </div>
      )}
      <dl className="facts">
        <dt>Why</dt><dd>{i.summary}</dd>
        {i.subject && (<><dt>Subject</dt><dd className="mono">{i.subject}</dd></>)}
        <dt>First</dt><dd>{fmtDateTime(f?.first ?? i.first_seen)}</dd>
        <dt>Last</dt><dd>{fmtDateTime(f?.last ?? i.last_seen)}</dd>
        {e && (<><dt>Failed attempts</dt><dd>{e.failed_signins}{e.lockouts ? `, ${e.lockouts} lockout(s)` : ""}</dd></>)}
        {e && e.successful_signins_flagged > 0 && (<><dt>Suspicious successes</dt><dd>{e.successful_signins_flagged}</dd></>)}
        {addresses.length > 0 && (
          <><dt>Addresses ({addresses.length})</dt>
            <dd>
              <details open={addresses.length <= 6}>
                <summary>{addresses.slice(0, 3).join(", ")}{addresses.length > 3 ? ` and ${addresses.length - 3} more` : ""}</summary>
                <ul className="mono small plain-list">{addresses.map((a) => <li key={a}>{a}</li>)}</ul>
              </details>
            </dd></>
        )}
        {countries.length > 0 && (<><dt>Countries</dt><dd>{countries.join(", ")}</dd></>)}
        {f && f.hosts.length > 0 && (<><dt>Hosts</dt><dd>{f.hosts.join(", ")}</dd></>)}
        {e && Object.keys(e.mfa_results).length > 0 && (<><dt>MFA</dt><dd>{Object.entries(e.mfa_results).map(([k, v]) => `${k} (${v})`).join(", ")}</dd></>)}
      </dl>
    </section>
  );
}

export function Incidents() {
  const [params, setParams] = useSearchParams();
  const selected = Number(params.get("id")) || null;
  const [state, setState] = useState("attention");
  const [rows, setRows] = useState<Incident[] | null>(null);
  const [counts, setCounts] = useState<{ needs_action: number; handled: number; proposals?: number; attention?: number; patch?: number } | null>(null);
  const [rules, setRules] = useState<Rules | null>(null);
  const [lanes, setLanes] = useState<LaneSummary | null>(null);
  const [error, setError] = useState("");
  const [issues, setIssues] = useState<Issue[]>([]);
  const [cause, setCause] = useState<string | null>(null);
  const issue = issues.find((x) => x.key === cause) ?? null;

  const load = useCallback(async () => {
    try {
      api<{ issues: Issue[] }>("/incidents/issues").then((r) => setIssues(r.issues ?? [])).catch(() => undefined);
      if (cause) {
        setRows(await api<Incident[]>(`/incidents?state=open&limit=500&cause=${encodeURIComponent(cause)}`));
      } else if (state === "drop_check") {
        const l = await api<LaneSummary>("/incidents/lanes");
        setLanes(l);
        setRows(l.drop_audit.sample);
      } else {
        const q = ["attention", "needs_action", "patch", "handled", "proposals"].includes(state) ? `state=open&queue=${state}` : `state=${state}`;
        setRows(await api<Incident[]>(`/incidents?${q}`));
        api<LaneSummary>("/incidents/lanes").then(setLanes).catch(() => undefined);
      }
      api<{ needs_action: number; handled: number; proposals?: number; attention?: number; patch?: number }>("/incidents/queue").then(setCounts).catch(() => undefined);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [state, cause]);
  useEffect(() => void load(), [load]);
  useEffect(() => { api<Rules>("/incidents/rules").then(setRules).catch(() => undefined); }, []);
  useEffect(() => { if (selected) window.scrollTo({ top: 0 }); }, [selected]);

  // An incident opens on its own view (the list's filter is kept in the address for the way back).
  if (selected) {
    return (
      <>
        <p><button className="linklike" onClick={() => setParams({})}>← All incidents</button></p>
        <Detail key={selected} id={selected} onChange={() => void load()} />
      </>
    );
  }

  return (
    <>
      <div className="row-between">
        <h1>Incidents</h1>
      </div>
      <div className="tabs" role="tablist" aria-label="Incident queue">
        {([["attention", `Needs attention now${counts?.attention != null ? ` (${counts.attention})` : ""}`], ["needs_action", `All needing action${counts ? ` (${counts.needs_action})` : ""}`], ["patch", `To patch${counts?.patch != null ? ` (${counts.patch})` : ""}`], ["handled", `Handled automatically${counts ? ` (${counts.handled})` : ""}`],
          ["proposals", `AI proposals${counts?.proposals != null ? ` (${counts.proposals})` : ""}`], ["drop_check", `Drop check${lanes ? ` (${lanes.drop_audit.sample.length})` : ""}`],
          ["open", "All open"], ["closed", "Closed"], ["all", "All"]] as const).map(([k, label]) => (
          <button key={k} role="tab" aria-selected={!cause && state === k} onClick={() => { setCause(null); setState(k); }}>{label}</button>
        ))}
      </div>
      {lanes && (
        <p className="muted small" aria-label="Lanes of open incidents">
          Lanes of open incidents: {(Object.keys(LANE) as Lane[]).map((k) => `${LANE[k].label} ${lanes.lanes[k] ?? 0}`).join(" · ")}
          {lanes.unscored > 0 ? ` · not scored yet ${lanes.unscored}` : ""}
          {lanes.review && lanes.review.reviewed > 0 ? `. Claude review, last ${lanes.review.days} days: ${lanes.review.reviewed} reviewed, ${lanes.review.agreed} agreed with the score engine, ${lanes.review.disagreed} disagreed` : ""}
        </p>
      )}
      {cause && (
        <section className="card" aria-label="Issue">
          <p><button className="linklike" onClick={() => setCause(null)}>← Back to the queue</button></p>
          {issue ? (
            <>
              <h2><span className={`sev sev-${issue.severity}`}>{issue.severity}</span> {issue.title}</h2>
              <p>{issue.what}</p>
              <p className="small"><strong>What to fix</strong></p>
              <ol className="small">{issue.fix.map((f) => <li key={f}>{f}</li>)}</ol>
              <p className="muted small">The {issue.incidents} open incidents this explains are listed below. Each stays open and is judged again every few minutes; one that shows more than this cause explains goes back to the queue on its own.</p>
            </>
          ) : <p className="muted">No open incidents are grouped under this cause any more.</p>}
        </section>
      )}
      {!cause && (state === "attention" || state === "needs_action") && issues.length > 0 && (
        <section aria-label="Issues">
          {issues.map((x) => (
            <div className="card" key={x.key}>
              <p><span className={`sev sev-${x.severity}`}>{x.severity}</span> <strong>Issue: {x.title}</strong></p>
              <p className="small">{x.what}</p>
              <p className="small">
                Explains {x.incidents} open incidents (highest risk {x.risk}, last seen {ago(x.last_seen)}).{" "}
                <button className="linklike" onClick={() => setCause(x.key)}>Show the {x.incidents} incidents and what to fix</button>
              </p>
            </div>
          ))}
          <p className="muted small">An issue is one weakness that explains several incidents. Its incidents are listed under it, not one by one in this queue; none is closed or hidden (see All open).</p>
        </section>
      )}
      {!cause && state === "drop_check" && lanes && (
        <p className="muted small">
          A sample of the incidents the score engine put in the Drop lane in the last {lanes.drop_audit.days} days, for a person to check: {lanes.drop_audit.dropped} dropped,{" "}
          {lanes.drop_audit.agreed} checked and agreed, {lanes.drop_audit.disagreed} disagreed. Open one and say whether dropping it was right; disagreeing puts it back on Needs action for good.
        </p>
      )}
      {state === "proposals" && <p className="muted small">Open incidents where the local AI suggests closing or escalating, with its reason. Open one to accept or reject the proposal; nothing changes until you do.</p>}
      {state === "handled" && <p className="muted small">Incidents the rules judged expected or a false positive, each with the reason: blocked by the firewall with no other sign on the computer, internet attacks that failed, logins from a known site. Open one to see the evidence or move it back to Needs action.</p>}
      {state === "attention" && <p className="muted small">Only what a person should look at now: the Fast path and Alert lanes of the score engine{counts && counts.attention != null && counts.needs_action > counts.attention ? `. ${counts.needs_action - counts.attention} more wait in the Queue lane for working hours (All needing action)` : ""}. Nothing is hidden or closed by this view.</p>}
      {state === "patch" && <p className="muted small">Vulnerabilities found on your computers: planned patching work, not attacks in progress. Each one says whether attackers exploit it today (CISA KEV).</p>}
      {state === "needs_action" && counts && counts.handled > 0 && <p className="muted small">{counts.handled} more open incident(s) were handled automatically (see that tab).</p>}
      {rules && (
        <p className="muted small">
          Opened automatically by a single alert at Wazuh level {rules.min_level} or above, or by a correlation rule:{" "}
          {Object.values(rules.correlation).join("; ")}. Suppressed alerts never open an incident.
        </p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {rows && rows.length === 0 ? (
        <p className="muted">{state === "attention" ? "Nothing needs attention now." : state === "needs_action" ? "Nothing needs action." : state === "patch" ? "Nothing to patch." : state === "proposals" ? "No AI proposals waiting." : state === "drop_check" ? "Nothing in the Drop lane waits for a check." : state === "open" ? "No open incidents." : "No incidents."}</p>
      ) : (
        <div className="table-wrap">
          <table aria-label="Incidents">
            <thead><tr><th>Severity</th><th title="The higher of the rule risk and the AI score, 0-100">Risk</th><th title="Score engine: Fast path, Alert, Queue or Drop, with the score 0-100">Lane</th><th>Verdict</th><th>Incident</th><th>Asset</th><th>Alerts</th><th>Status</th><th>Owner</th><th>Last seen</th></tr></thead>
            <tbody>
              {rows?.map((i) => (
                <tr key={i.id}>
                  <td><span className={`sev sev-${i.severity}`}>{i.severity}</span></td>
                  <td><RiskCell i={i} /></td>
                  <td><LanePill i={i} /></td>
                  <td><VerdictPill v={i.verdict} /></td>
                  <td><button className="linklike" onClick={() => setParams({ id: String(i.id) })}>#{i.id} {i.title}</button>
                    {i.handled_auto && i.handled_reason ? <div className="small muted">{i.handled_reason}</div> : null}
                    {i.ai_proposal && i.ai_proposal_state === "pending" ? <div className="small"><span className="ai-chip" title={i.ai_proposal_reason ?? ""}>AI proposes: {PROPOSAL[i.ai_proposal].short}</span></div> : null}</td>
                  <td>{i.agent_name ?? i.src_ip ?? (i.rule === "spread" ? "Several hosts" : "")}</td>
                  <td>{i.alert_count}</td>
                  <td>{STATUS[i.status]}<EscalationChip i={i} /></td>
                  <td>{i.assignee ?? ""}</td>
                  <td title={fmtDateTime(i.last_seen)}>{ago(i.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <EscalationSettings />
    </>
  );
}
