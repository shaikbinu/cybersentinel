import { Fragment, useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Integrations: switch each source on or off (off stops collection, keeps the data), enter credentials (stored in
// OpenBao; never shown back), adjust settings and test the connection. Administrators only; every change is in the
// audit log.

interface FieldDef { key: string; label: string; secret: boolean; kind: "text" | "password" | "int"; required: boolean; help: string; min: number | null; max: number | null }
interface TestResult { ok: boolean; message: string; at: string; requested_at: string | null; presented?: Record<string, string>; pinned_match?: boolean }
interface Card {
  name: string; label: string; category: string; about: string; available: boolean; planned: string | null; notes: string[];
  fields: FieldDef[]; enabled: boolean; settings: Record<string, string | number | null>; secrets_set: string[];
  secret_updated_at: string | null; secret_updated_by: string | null; test_requested_at: string | null; test_result: TestResult | null;
  status: { last_success: string | null; last_attempt: string | null; last_error: string | null; detail?: Record<string, unknown> } | null;
}

const testPending = (c: Card) =>
  !!c.test_requested_at && (!c.test_result?.requested_at || new Date(c.test_result.requested_at) < new Date(c.test_requested_at));

function IntegrationCard({ c, reload }: { c: Card; reload: () => Promise<void> }) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  const credFields = c.fields.filter((f) => f.kind !== "int");
  const settingFields = c.fields.filter((f) => f.kind === "int");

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
    const v = Object.fromEntries(settingFields.map((f) => [f.key, values[f.key] ?? ""]).filter(([, x]) => x !== "").map(([k, x]) => [k, Number(x)]));
    await call("/settings", "PUT", { values: v }, "Settings saved");
  };

  const st = c.status;
  const off = !c.enabled;
  const state = !c.available ? "Coming soon" : off ? "Switched off" : st?.last_error ? "Error" : st?.last_success ? "Connected" : "Not connected yet";
  const pending = testPending(c);
  return (
    <section className="card integration" aria-label={c.label}>
      <div className="row-between">
        <h2>{c.label} <span className={`pill ${!c.available || off ? "muted" : st?.last_error ? "bad" : st?.last_success ? "good" : "muted"}`}>{state}</span></h2>
        {c.available && (
          <label className="check">
            <input type="checkbox" role="switch" aria-label={`Collect from ${c.label}`} checked={c.enabled}
              onChange={(e) => {
                if (!e.target.checked && !window.confirm(`Stop collecting from ${c.label}? Data already collected is kept.`)) return;
                void call("/enabled", "PUT", { enabled: e.target.checked });
              }} />
            {c.enabled ? "On" : "Off"}
          </label>
        )}
      </div>
      <p className="muted small">{c.about}</p>
      {c.available && st && (
        <p className="small">
          {st.last_success ? <>Last data {ago(st.last_success)}</> : "No data yet"}
          {st.last_error && <span className="error"> · {st.last_error}</span>}
        </p>
      )}
      {c.notes.map((n) => <p key={n} className="muted small">{n}</p>)}
      {error && <p role="alert" className="error">{error}</p>}
      {saved && <p className="small">{saved}</p>}

      {c.available && credFields.length > 0 && (
        <fieldset>
          <legend>Credentials (stored in OpenBao, never shown again)</legend>
          {credFields.map((f) => (
            <label key={f.key}>{f.label}
              <input type={f.secret ? "password" : "text"} autoComplete="off" value={values[f.key] ?? ""}
                placeholder={c.secrets_set.includes(f.key) ? "Set. Leave blank to keep it" : "Not set"}
                onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
            </label>
          ))}
          {c.secret_updated_at && <p className="muted small">Last changed by {c.secret_updated_by} on {fmtDateTime(c.secret_updated_at)}</p>}
          <button disabled={!credFields.some((f) => (values[f.key] ?? "") !== "")} onClick={() => void saveCreds()}>Save credentials</button>
        </fieldset>
      )}
      {c.available && settingFields.length > 0 && (
        <fieldset>
          <legend>Settings</legend>
          {settingFields.map((f) => (
            <label key={f.key}>{f.label}
              <input type="number" min={f.min ?? undefined} max={f.max ?? undefined} value={values[f.key] ?? ""}
                placeholder={c.settings[f.key] != null ? String(c.settings[f.key]) : "Default"}
                onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
              {f.help && <span className="muted small">{f.help}</span>}
            </label>
          ))}
          <button className="ghost" disabled={!settingFields.some((f) => (values[f.key] ?? "") !== "")} onClick={() => void saveSettings()}>Save settings</button>
        </fieldset>
      )}
      {c.available && (
        <div className="test">
          <button className="ghost" disabled={pending} onClick={() => void call("/test", "POST")}>{pending ? "Testing…" : "Test connection"}</button>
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
      )}
    </section>
  );
}

export function Integrations() {
  const [cards, setCards] = useState<Card[] | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setCards(await api<Card[]>("/integrations")); } catch (e) { setError((e as Error).message); }
  }, []);
  useEffect(() => void load(), [load]);
  const waiting = cards?.some(testPending);
  useEffect(() => {
    if (!waiting) return;
    const t = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(t);
  }, [waiting, load]);

  const groups = [...new Set((cards ?? []).map((c) => c.category))];
  return (
    <>
      <h1>Integrations</h1>
      <p className="muted small">
        Switch a source off to stop collecting from it; data already collected stays. Credentials are stored in OpenBao and
        are never shown again. Every change is recorded in the audit log.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {groups.map((g) => (
        <div key={g}>
          <h2 className="group">{g}</h2>
          <div className="grid-2">{cards!.filter((c) => c.category === g).map((c) => <IntegrationCard key={c.name} c={c} reload={load} />)}</div>
        </div>
      ))}
    </>
  );
}
