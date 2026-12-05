import { Fragment, useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Integrations: add a source from a template, edit or remove it, switch it on or off (off stops collection, keeps
// the data), enter credentials (stored in OpenBao; never shown back) and test the connection. A new internet
// destination is only requested here: an administrator approves it on the server (deploy step 35). Administrators
// only; every change is in the audit log.

interface FieldDef {
  key: string; label: string; secret: boolean; kind: "text" | "password" | "int" | "bool" | "select" | "url";
  required: boolean; help: string; min: number | null; max: number | null; vault: boolean;
  default: string | number | null; options: string[];
}
interface TestResult { ok: boolean; message: string; at: string; requested_at: string | null; presented?: Record<string, string>; pinned_match?: boolean }
interface Card {
  name: string; template: string; label: string; category: string; about: string; available: boolean; removable: boolean;
  planned: string | null; notes: string[]; fields: FieldDef[]; enabled: boolean; settings: Record<string, string | number | null>;
  secrets_set: string[]; secret_updated_at: string | null; secret_updated_by: string | null; test_requested_at: string | null;
  test_result: TestResult | null; egress: { host: string; status: "pending" | "approved" | "rejected" }[];
  lookups: string[]; feed: boolean;
  status: { last_success: string | null; last_attempt: string | null; last_error: string | null; items?: number; lookups_24h?: number; detail?: Record<string, unknown> } | null;
}
interface Template {
  name: string; label: string; category: string; about: string; available: boolean; planned: string | null;
  hosts: string[]; notes: string[]; fields: FieldDef[]; lookups: string[]; feed: boolean; added: boolean;
}
interface Page { integrations: Card[]; templates: Template[] }

const OPTION: Record<string, string> = {
  lines: "One per line", csv: "CSV", auto: "Detect automatically", ip: "IP addresses", cidr: "Networks (CIDR)",
  domain: "Domains", sha256: "SHA-256 hashes", md5: "MD5 hashes", critical: "Critical", high: "High", medium: "Medium",
};

const testPending = (c: Card) =>
  !!c.test_requested_at && (!c.test_result?.requested_at || new Date(c.test_result.requested_at) < new Date(c.test_requested_at));

function FieldInput({ f, value, placeholder, onChange }: { f: FieldDef; value: string; placeholder?: string; onChange: (v: string) => void }) {
  if (f.kind === "bool") {
    return (
      <label className="check">
        <input type="checkbox" checked={value === "1"} onChange={(e) => onChange(e.target.checked ? "1" : "0")} /> {f.label}
        {f.help && <span className="muted small"> {f.help}</span>}
      </label>
    );
  }
  return (
    <label>{f.label}
      {f.kind === "select" ? (
        <select value={value} onChange={(e) => onChange(e.target.value)}>
          {f.options.map((o) => <option key={o} value={o}>{OPTION[o] ?? o}</option>)}
        </select>
      ) : (
        <input type={f.secret ? "password" : f.kind === "int" ? "number" : f.kind === "url" ? "url" : "text"} autoComplete="off"
          min={f.min ?? undefined} max={f.max ?? undefined} value={value} placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)} />
      )}
      {f.help && <span className="muted small">{f.help}</span>}
    </label>
  );
}

const asStr = (v: string | number | null | undefined) => (v === null || v === undefined ? "" : String(v));
const toValue = (f: FieldDef, v: string) => (f.kind === "int" || f.kind === "bool" ? Number(v) : v);

function Egress({ items }: { items: Card["egress"] }) {
  if (items.length === 0) return null;
  const waiting = items.filter((e) => e.status !== "approved");
  return (
    <div className="egress small">
      Internet access:{" "}
      {items.map((e) => (
        <span key={e.host} className={`pill ${e.status === "approved" ? "good" : e.status === "rejected" ? "bad" : "warn"}`}>
          {e.host} · {e.status === "approved" ? "approved" : e.status === "rejected" ? "refused" : "waiting for approval"}
        </span>
      ))}
      {waiting.some((e) => e.status === "pending") && (
        <p className="muted small">Nothing is sent until an administrator approves this on the server: <code>sudo deploy/steps/35-egress.sh</code></p>
      )}
    </div>
  );
}

function IntegrationCard({ c, reload }: { c: Card; reload: () => Promise<void> }) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [label, setLabel] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  const credFields = c.fields.filter((f) => f.vault);
  const settingFields = c.fields.filter((f) => !f.vault);
  const current = (f: FieldDef) => values[f.key] ?? asStr(c.settings[f.key]);
  const settingsChanged = settingFields.some((f) => values[f.key] !== undefined && values[f.key] !== asStr(c.settings[f.key])) || (label !== "" && label !== c.label);

  const call = async (path: string, method: string, body?: unknown, done?: string) => {
    setError(""); setSaved("");
    try {
      await api(`/integrations/${c.name}${path}`, { method, body });
      if (done) setSaved(done);
      await reload();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    }
  };
  const saveCreds = async () => {
    const v = Object.fromEntries(credFields.map((f) => [f.key, values[f.key] ?? ""]).filter(([, x]) => x !== ""));
    if (await call("/credentials", "PUT", { values: v }, "Saved in OpenBao. Testing the connection…"))
      setValues((old) => Object.fromEntries(Object.entries(old).filter(([k]) => !credFields.some((f) => f.key === k))));
  };
  const saveSettings = async () => {
    const v: Record<string, string | number> = Object.fromEntries(settingFields.filter((f) => values[f.key] !== undefined && values[f.key] !== "")
      .map((f) => [f.key, toValue(f, values[f.key])]));
    if (label && label !== c.label) v.label = label;
    if (await call("/settings", "PUT", { values: v }, "Settings saved")) { setValues({}); setLabel(""); }
  };
  const remove = async () => {
    if (!window.confirm(`Remove ${c.label}? Its stored credentials and the indicators it imported are deleted. Lookup results already shown in incidents stay.`)) return;
    await call("", "DELETE");
  };

  const st = c.status;
  const off = !c.enabled;
  const egressWaiting = c.egress.some((e) => e.status !== "approved");
  const state = off ? "Switched off" : egressWaiting ? "Waiting for approval" : st?.last_error ? "Error"
    : st?.last_success || (c.test_result?.ok && !testPending(c)) ? "Connected" : "Not connected yet";
  const pill = off || state === "Not connected yet" ? "muted" : state === "Error" ? "bad" : state === "Waiting for approval" ? "warn" : "good";
  const pending = testPending(c);
  const byDeployment = c.secret_updated_by === "deployment";
  return (
    <section className="card integration" aria-label={c.label}>
      <div className="row-between">
        <h2>{c.label} <span className={`pill ${pill}`}>{state}</span></h2>
        <label className="check">
          <input type="checkbox" role="switch" aria-label={`Collect from ${c.label}`} checked={c.enabled}
            onChange={(e) => {
              if (!e.target.checked && !window.confirm(`Stop using ${c.label}? Data already collected is kept.`)) return;
              void call("/enabled", "PUT", { enabled: e.target.checked });
            }} />
          {c.enabled ? "On" : "Off"}
        </label>
      </div>
      <p className="muted small">{c.about}</p>
      {st && (
        <p className="small">
          {st.last_success ? <>Last data {ago(st.last_success)}</> : c.feed ? "No data yet" : ""}
          {typeof st.items === "number" && st.items > 0 && <> · {st.items} indicators</>}
          {typeof st.lookups_24h === "number" && c.lookups.length > 0 && <> {st.last_success ? "·" : ""} {st.lookups_24h} lookups in 24 h</>}
          {st.last_error && <span className="error"> · {st.last_error}</span>}
        </p>
      )}
      <Egress items={c.egress} />
      {c.notes.map((n) => <p key={n} className="muted small">{n}</p>)}
      {error && <p role="alert" className="error">{error}</p>}
      {saved && <p className="small">{saved}</p>}

      {credFields.length > 0 && (
        <fieldset>
          <legend>Credentials (stored in OpenBao, never shown again)</legend>
          {credFields.map((f) => (
            <FieldInput key={f.key} f={f} value={values[f.key] ?? ""}
              placeholder={c.secrets_set.includes(f.key) ? (byDeployment ? "Set at deployment. Leave blank to keep it" : "Set. Leave blank to keep it") : "Not set"}
              onChange={(v) => setValues({ ...values, [f.key]: v })} />
          ))}
          {c.secret_updated_at && <p className="muted small">Last changed by {c.secret_updated_by} on {fmtDateTime(c.secret_updated_at)}</p>}
          {byDeployment && <p className="muted small">Set at deployment. Type a new value only to replace it.</p>}
          <button disabled={!credFields.some((f) => (values[f.key] ?? "") !== "")} onClick={() => void saveCreds()}>Save credentials</button>
        </fieldset>
      )}
      {(settingFields.length > 0 || c.removable) && (
        <fieldset>
          <legend>Settings</legend>
          {c.removable && (
            <label>Name<input value={label || c.label} onChange={(e) => setLabel(e.target.value)} maxLength={80} /></label>
          )}
          {settingFields.map((f) => (
            <FieldInput key={f.key} f={f} value={current(f)} placeholder={f.default != null ? `Default ${f.default}` : "Default"}
              onChange={(v) => setValues({ ...values, [f.key]: v })} />
          ))}
          <button className="ghost" disabled={!settingsChanged} onClick={() => void saveSettings()}>Save settings</button>
        </fieldset>
      )}
      <div className="test">
        <div className="row">
          <button className="ghost" disabled={pending} onClick={() => void call("/test", "POST")}>{pending ? "Testing…" : "Test connection"}</button>
          {c.removable && <button className="ghost danger" onClick={() => void remove()}>Remove</button>}
        </div>
        {c.test_result && !pending && (
          <div className={c.test_result.ok ? "small" : "small error"} role="status">
            {c.test_result.ok ? "Test passed" : "Test failed"} ({fmtDateTime(c.test_result.at)}): {c.test_result.message}
            {c.test_result.presented && c.test_result.pinned_match === false && (
              <div className="certs">
                <p className="muted small">Certificates Wazuh presents now (SHA-256). Compare them on the Wazuh server before trusting them.</p>
                <dl className="kv mono small">
                  {Object.entries(c.test_result.presented).map(([k, v]) => (<Fragment key={k}><dt>{k.replace("_fingerprint", "")}</dt><dd>{v}</dd></Fragment>))}
                </dl>
                <button onClick={() => { if (window.confirm("Trust these certificates? Only if they match the Wazuh server.")) void call("/trust-certificates", "POST"); }}>Trust these certificates</button>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

function AddIntegration({ templates, onDone, onCancel }: { templates: Template[]; onDone: () => Promise<void>; onCancel: () => void }) {
  const [pick, setPick] = useState<Template | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  const [label, setLabel] = useState("");
  const [error, setError] = useState("");
  const choose = (t: Template) => {
    setPick(t); setError(""); setLabel("");
    setValues(Object.fromEntries(t.fields.filter((f) => !f.vault && f.default != null).map((f) => [f.key, String(f.default)])));
  };
  const add = async () => {
    if (!pick) return;
    const settings = Object.fromEntries(pick.fields.filter((f) => !f.vault && (values[f.key] ?? "") !== "").map((f) => [f.key, toValue(f, values[f.key])]));
    const credentials = Object.fromEntries(pick.fields.filter((f) => f.vault && (values[f.key] ?? "") !== "").map((f) => [f.key, values[f.key]]));
    setError("");
    try {
      await api("/integrations", { method: "POST", body: { template: pick.name, label: label || undefined, values: settings, credentials } });
      await onDone();
    } catch (e) { setError((e as Error).message); }
  };
  const hosts = pick ? (pick.name === "feed" ? (() => { try { return [new URL(values.url ?? "").hostname]; } catch { return []; } })() : pick.hosts) : [];
  const missing = pick ? pick.fields.some((f) => f.required && (values[f.key] ?? "") === "") : true;
  return (
    <section className="card add-integration" aria-label="Add integration">
      <div className="row-between"><h2>Add integration</h2><button className="ghost" onClick={onCancel}>Close</button></div>
      {!pick ? (
        <ul className="templates plain">
          {templates.map((t) => (
            <li key={t.name}>
              <button className="ghost" disabled={!t.available || t.added} onClick={() => choose(t)} aria-label={`Add ${t.label}`}>
                {t.label}
              </button>
              <span className="muted small"> {t.about}</span>
              {!t.available && <span className="pill muted">Coming soon</span>}
              {t.added && <span className="pill muted">Added</span>}
            </li>
          ))}
        </ul>
      ) : (
        <div className="add-form">
          <h3>{pick.label}</h3>
          <p className="muted small">{pick.about}</p>
          {pick.notes.map((n) => <p key={n} className="muted small">{n}</p>)}
          <label>Name<input value={label} placeholder={pick.label} maxLength={80} onChange={(e) => setLabel(e.target.value)} /></label>
          {pick.fields.map((f) => (
            <FieldInput key={f.key} f={f} value={values[f.key] ?? ""} placeholder={f.vault ? "Stored in OpenBao, never shown again" : f.default != null ? `Default ${f.default}` : ""}
              onChange={(v) => setValues({ ...values, [f.key]: v })} />
          ))}
          {hosts.length > 0 && (
            <p className="small notice">
              This needs internet access to <strong>{hosts.join(", ")}</strong>. Nothing is sent until an administrator approves
              it on the server with <code>sudo deploy/steps/35-egress.sh</code>.
            </p>
          )}
          {error && <p role="alert" className="error">{error}</p>}
          <div className="row">
            <button disabled={missing} onClick={() => void add()}>Add</button>
            <button className="ghost" onClick={() => setPick(null)}>Back</button>
          </div>
        </div>
      )}
    </section>
  );
}

export function Integrations() {
  const [page, setPage] = useState<Page | null>(null);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setPage(await api<Page>("/integrations")); } catch (e) { setError((e as Error).message); }
  }, []);
  useEffect(() => void load(), [load]);
  const waiting = page?.integrations.some(testPending);
  useEffect(() => {
    if (!waiting) return;
    const t = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(t);
  }, [waiting, load]);

  const cards = page?.integrations ?? [];
  const groups = [...new Set(cards.map((c) => c.category))];
  return (
    <>
      <div className="row-between">
        <h1>Integrations</h1>
        {page && !adding && <button onClick={() => setAdding(true)}>Add integration</button>}
      </div>
      <p className="muted small">
        Switch a source off to stop collecting from it; data already collected stays. Credentials are stored in OpenBao and
        are never shown again. A new internet destination is approved on the server before anything is sent. Every change
        is recorded in the audit log.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {adding && page && <AddIntegration templates={page.templates} onCancel={() => setAdding(false)} onDone={async () => { setAdding(false); await load(); }} />}
      {groups.map((g) => (
        <div key={g}>
          <h2 className="group">{g}</h2>
          <div className="grid-2">{cards.filter((c) => c.category === g).map((c) => <IntegrationCard key={c.name} c={c} reload={load} />)}</div>
        </div>
      ))}
    </>
  );
}
