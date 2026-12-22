import { type FormEvent, useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Response: containment actions with human approval. One person asks, another approves with a fresh authentication
// code, and every step is in the audit log. An approved action is done by hand in the system named and recorded here,
// together with how to undo it. One action can be carried out by Cyber Sentinel itself when an administrator switched
// that on: isolating a computer through SentinelOne (the SentinelOne connector sends it within about a minute).

type Status = "pending" | "approved" | "rejected" | "cancelled" | "expired" | "done" | "undone" | "failed" | "undoing";
type What = "approve" | "reject" | "cancel" | "done" | "undone" | "retry" | "reconnect";
interface ActionKind { key: string; label: string; system: string; target_label: string; about: string; by_hand: string; undo: string }
interface Agent { name: string; ip: string | null; os: string | null; last_seen: string | null; status: string }
interface Row {
  id: number; created_at: string; action: string; label: string; system: string; target: string; reason: string;
  incident_id: number | null; status: Status; requested_by: string; expires_at: string;
  decided_by: string | null; decided_at: string | null; decision_note: string | null; self_approved: boolean;
  closed_by: string | null; closed_at: string | null; closed_note: string | null;
  done_by: string | null; done_at: string | null; done_note: string | null;
  undone_by: string | null; undone_at: string | null; undone_note: string | null;
  by_hand: string; undo: string; can_approve: boolean; why_not: string | null; can_reject: boolean; can_cancel: boolean; can_record: boolean;
  // Carried out by Cyber Sentinel itself (isolation through SentinelOne)
  auto?: boolean; auto_why?: string; agent?: Agent | null; error?: string | null; undo_requested_by?: string | null;
  can_retry?: boolean; can_reconnect?: boolean;
}
interface Page {
  automatic: boolean; automatic_why?: string; auto_window_minutes?: number; can_request: boolean; can_approve: boolean;
  approvers: number; expiry_hours: number; actions: ActionKind[]; rows: Row[];
}

const WORD: Record<Status, string> = {
  pending: "Waiting for approval", approved: "Approved", rejected: "Rejected", cancelled: "Withdrawn", expired: "Expired",
  done: "Carried out", undone: "Undone", failed: "Failed", undoing: "Reconnecting",
};
const CHIP: Record<Status, string> = {
  pending: "warn", approved: "warn", rejected: "bad", cancelled: "", expired: "", done: "good", undone: "", failed: "bad", undoing: "warn",
};
const VERB: Record<What, string> = {
  approve: "Approve", reject: "Reject", cancel: "Withdraw", done: "Record as carried out", undone: "Record as undone",
  retry: "Approve again", reconnect: "Reconnect",
};
const NOTE_HINT: Record<What, string> = {
  approve: "Note, optional", reject: "Why it is rejected", cancel: "Why it is withdrawn, optional",
  done: "What exactly was done, and where", undone: "What was undone, and why",
  retry: "Note, optional", reconnect: "Why it can be reconnected, optional",
};
const NEEDS_CODE: What[] = ["approve", "retry", "reconnect"];
const WORKER = "cybersentinel";

function who(name: string | null): string {
  return name === WORKER ? "Cyber Sentinel" : name ?? "";
}

function Outcome({ r }: { r: Row }) {
  if (r.status === "rejected") return <>Rejected by {r.decided_by}{r.decision_note ? `: ${r.decision_note}` : ""}</>;
  if (r.status === "cancelled") return <>Withdrawn by {r.closed_by}{r.closed_note ? `: ${r.closed_note}` : ""}</>;
  if (r.status === "expired") return <>Nobody decided before {fmtDateTime(r.expires_at)}</>;
  if (r.status === "undone") return <>Carried out by {who(r.done_by)}, undone by {r.undone_by}{r.undone_note ? `: ${r.undone_note}` : ""}</>;
  return null;
}

export function ResponsePage() {
  const [data, setData] = useState<Page | null>(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ action: "", target: "", reason: "", incident: "" });
  const [act, setAct] = useState<{ id: number; what: What } | null>(null);
  const [code, setCode] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => {
    api<Page>("/response").then(setData).catch((x: Error) => setError(x.message));
  }, []);
  useEffect(() => load(), [load]);
  // While the connector is carrying something out, look again every 15 seconds.
  const inFlight = (data?.rows ?? []).some((r) => (r.status === "approved" && r.auto) || r.status === "undoing");
  useEffect(() => {
    if (!inFlight) return;
    const t = window.setInterval(load, 15000);
    return () => window.clearInterval(t);
  }, [inFlight, load]);

  const kind = data?.actions.find((a) => a.key === form.action) ?? data?.actions[0];
  const ask = async (e: FormEvent) => {
    e.preventDefault();
    if (!kind) return;
    setError(""); setBusy(true);
    try {
      const body: Record<string, unknown> = { action: kind.key, target: form.target, reason: form.reason };
      if (form.incident) body.incident_id = Number(form.incident);
      setData(await api<Page>("/response", { method: "POST", body }));
      setForm({ action: kind.key, target: "", reason: "", incident: "" });
    } catch (x) { setError((x as Error).message); } finally { setBusy(false); }
  };
  const start = (id: number, what: What) => { setAct({ id, what }); setCode(""); setNote(""); setError(""); };
  const stop = () => { setAct(null); setCode(""); setNote(""); };
  const send = async () => {
    if (!act) return;
    setError(""); setBusy(true);
    try {
      const body = NEEDS_CODE.includes(act.what) ? { code, note: note.trim() } : { note: note.trim() };
      setData(await api<Page>(`/response/${act.id}/${act.what}`, { method: "POST", body }));
      stop();
    } catch (x) { setError((x as Error).message); } finally { setBusy(false); }
  };
  const ready = act !== null && (NEEDS_CODE.includes(act.what) ? code.length === 6
    : act.what === "cancel" ? true : note.trim().length >= 5);

  const panel = (r: Row) => act?.id === r.id && (
    <div className="row">
      {NEEDS_CODE.includes(act.what) && (
        <input aria-label={`Authentication code for request ${r.id}`} inputMode="numeric" autoComplete="one-time-code" maxLength={6}
          value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} placeholder="6-digit code" />
      )}
      <input aria-label={`Note for request ${r.id}`} maxLength={500} value={note} onChange={(e) => setNote(e.target.value)}
        placeholder={NOTE_HINT[act.what]} />
      <button className="small" disabled={!ready || busy} onClick={() => void send()}>Confirm: {VERB[act.what].toLowerCase()}</button>
      <button className="ghost small" onClick={stop}>Cancel</button>
    </div>
  );
  const head = (r: Row) => (
    <>
      <div className="row-between">
        <strong>{r.label}: <span className="mono">{r.target}</span></strong>
        <span className={`chip ${CHIP[r.status]}`}>{WORD[r.status]}</span>
      </div>
      <p className="small">{r.reason}</p>
      <p className="small muted">
        Request {r.id} · {r.system} · asked by {r.requested_by} <span title={fmtDateTime(r.created_at)}>{ago(r.created_at)}</span>
        {r.incident_id !== null && <> · incident {r.incident_id}</>}
        {r.decided_by && r.status !== "rejected" && <> · approved by {r.decided_by}{r.self_approved ? " (own request: the only approver)" : ""}{r.decision_note ? `: ${r.decision_note}` : ""}</>}
        {r.done_by && <> · carried out by {who(r.done_by)} <span title={fmtDateTime(r.done_at ?? "")}>{ago(r.done_at ?? "")}</span>: {r.done_note}</>}
      </p>
    </>
  );
  // For an isolation that is still to be approved: who will carry it out, and on which agent.
  const how = (r: Row) => r.action === "isolate_endpoint" && (r.auto && r.agent ? (
    <p className="small">
      <strong>On approval Cyber Sentinel disconnects this computer itself</strong>, through SentinelOne, within about a minute:{" "}
      {r.agent.name}{r.agent.ip ? `, ${r.agent.ip}` : ""}{r.agent.os ? `, ${r.agent.os}` : ""}
      {r.agent.last_seen ? <>, last seen <span title={fmtDateTime(r.agent.last_seen)}>{ago(r.agent.last_seen)}</span></> : ""}.
    </p>
  ) : r.auto_why ? <p className="small muted">To be carried out by hand: {r.auto_why}.</p> : null);

  const rows = data?.rows ?? [];
  const pending = rows.filter((r) => r.status === "pending");
  const approved = rows.filter((r) => r.status === "approved" || r.status === "failed");
  const done = rows.filter((r) => r.status === "done" || r.status === "undoing");
  const closed = rows.filter((r) => ["rejected", "cancelled", "expired", "undone"].includes(r.status));

  return (
    <>
      <div className="row-between">
        <h1>Response</h1>
        <button className="ghost small" onClick={load}>Refresh</button>
      </div>
      <p className="muted small">
        Containment actions with human approval: one person asks and gives the reason, another approves with a fresh code from
        their authenticator app, and every step is written to the audit log.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && (
        <>
          <section className="card notice" aria-label="How it works now">
            <h2>{data.automatic ? "Cyber Sentinel isolates a computer itself, after approval" : "Cyber Sentinel changes nothing on your systems yet"}</h2>
            <p className="small">
              {data.automatic
                ? `An approved isolation is sent to SentinelOne by Cyber Sentinel within about a minute, for that one computer only, and only within ${data.auto_window_minutes ?? 30} minutes of the approval. Reconnecting needs an approver and a fresh code. Every other action is carried out by hand in the system named on the request, then recorded here.`
                : "An approved action is carried out by hand in the system named on the request, then recorded here with what was done."}
              {" "}Each action also says how to undo it. A request nobody decides within {data.expiry_hours} hours expires.
              {data.approvers < 2
                ? " Only one person can approve at the moment, so they may approve their own request; that is recorded. Give a second person the approval right to require two people."
                : " The person who asked cannot approve their own request."}
            </p>
          </section>

          {data.can_request && kind && (
            <section className="card" aria-label="New request">
              <h2>Ask for an action</h2>
              <form className="row filters" onSubmit={(e) => void ask(e)} aria-label="Ask for an action">
                <label>Action
                  <select value={kind.key} onChange={(e) => setForm({ ...form, action: e.target.value })}>
                    {data.actions.map((a) => <option key={a.key} value={a.key}>{a.label}</option>)}
                  </select>
                </label>
                <label>{kind.target_label}<input required maxLength={256} value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} /></label>
                <label>Reason<input required minLength={10} maxLength={1000} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} placeholder="What was seen, and why this is needed now" /></label>
                <label>Incident number<input inputMode="numeric" value={form.incident} onChange={(e) => setForm({ ...form, incident: e.target.value.replace(/\D/g, "") })} placeholder="optional" /></label>
                <button type="submit" disabled={busy}>Ask for approval</button>
              </form>
              <p className="small muted">{kind.about} System: {kind.system}.</p>
            </section>
          )}

          <section className="card" aria-label="Waiting for approval">
            <h2>Waiting for approval {pending.length > 0 && <span className="pill warn">{pending.length}</span>}</h2>
            {pending.length === 0 ? <p className="muted small">Nothing is waiting.</p> : (
              <ul className="plain">{pending.map((r) => (
                <li key={r.id} className="card">
                  {head(r)}
                  {how(r)}
                  <p className="small muted">Expires <span title={fmtDateTime(r.expires_at)}>{fmtDateTime(r.expires_at)}</span>.{r.why_not && data.can_approve ? ` ${r.why_not}.` : ""}</p>
                  {panel(r) || (
                    <div className="row">
                      {data.can_approve && <button className="small" disabled={!r.can_approve} title={r.why_not ?? undefined} onClick={() => start(r.id, "approve")}>Approve</button>}
                      {r.can_reject && <button className="ghost small" onClick={() => start(r.id, "reject")}>Reject</button>}
                      {r.can_cancel && <button className="ghost small" onClick={() => start(r.id, "cancel")}>Withdraw</button>}
                    </div>
                  )}
                </li>
              ))}</ul>
            )}
          </section>

          <section className="card" aria-label="Approved">
            <h2>Approved: to carry out</h2>
            {approved.length === 0 ? <p className="muted small">Nothing is approved and still to do.</p> : (
              <ul className="plain">{approved.map((r) => (
                <li key={r.id} className="card">
                  {head(r)}
                  {r.status === "failed" ? (
                    <>
                      <p className="small error">Cyber Sentinel could not carry this out: {r.error ?? "no reason recorded"}.</p>
                      <p className="small">Approve it again to have Cyber Sentinel try once more, or do it by hand and record that. <strong>By hand:</strong> {r.by_hand}</p>
                    </>
                  ) : r.auto ? (
                    <p className="small">Cyber Sentinel is sending this to SentinelOne. It shows as carried out or failed here within about a minute.</p>
                  ) : (
                    <p className="small"><strong>How:</strong> {r.by_hand}</p>
                  )}
                  {panel(r) || (
                    <div className="row">
                      {r.status === "failed" && data.can_approve && <button className="small" disabled={!r.can_retry} onClick={() => start(r.id, "retry")}>Approve again</button>}
                      {!(r.status === "approved" && r.auto) && <button className="small" onClick={() => start(r.id, "done")}>Record as carried out</button>}
                      {r.can_cancel && <button className="ghost small" onClick={() => start(r.id, "cancel")}>Withdraw</button>}
                    </div>
                  )}
                </li>
              ))}</ul>
            )}
          </section>

          <section className="card" aria-label="Carried out">
            <h2>Carried out</h2>
            {done.length === 0 ? <p className="muted small">No action is in force.</p> : (
              <ul className="plain">{done.map((r) => (
                <li key={r.id} className="card">
                  {head(r)}
                  {r.status === "undoing" ? (
                    <p className="small">Cyber Sentinel is reconnecting this computer through SentinelOne, asked by {r.undo_requested_by}. It shows as undone here within about a minute.</p>
                  ) : (
                    <>
                      {r.error && <p className="small error">Reconnecting did not work, so the computer is still isolated: {r.error}.</p>}
                      <p className="small"><strong>To undo:</strong> {r.can_reconnect ? "Reconnect lets Cyber Sentinel do it through SentinelOne. By hand: " : ""}{r.undo}</p>
                      {panel(r) || (
                        <div className="row">
                          {r.can_reconnect && <button className="small" onClick={() => start(r.id, "reconnect")}>Reconnect</button>}
                          <button className="ghost small" onClick={() => start(r.id, "undone")}>Record as undone</button>
                        </div>
                      )}
                    </>
                  )}
                </li>
              ))}</ul>
            )}
          </section>

          <section className="card" aria-label="History">
            <h2>History</h2>
            {closed.length === 0 ? <p className="muted small">No closed request yet.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>Asked</th><th>Action</th><th>Target</th><th>Asked by</th><th>Result</th><th>Detail</th></tr></thead>
                <tbody>{closed.map((r) => (
                  <tr key={r.id}><td title={fmtDateTime(r.created_at)}>{ago(r.created_at)}</td><td>{r.label}</td>
                    <td className="mono">{r.target}</td><td>{r.requested_by}</td>
                    <td><span className={`chip ${CHIP[r.status]}`}>{WORD[r.status]}</span></td>
                    <td className="small"><Outcome r={r} /></td></tr>
                ))}</tbody></table></div>
            )}
            <p className="small muted">The latest 200 requests. Every step is also in the audit log, which cannot be changed.</p>
          </section>
        </>
      )}
    </>
  );
}
