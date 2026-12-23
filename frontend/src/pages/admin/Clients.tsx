import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, ApiError, type ClientRow } from "../../api";
import { useAuth } from "../../auth";
import { fmtDateTime } from "../../time";

// The organisations this installation monitors. Each one sees only its own data; the database enforces that.
export function Clients() {
  const { refresh } = useAuth();
  const [rows, setRows] = useState<ClientRow[]>([]);
  const [error, setError] = useState("");
  const [renaming, setRenaming] = useState<ClientRow | null>(null);
  const [adding, setAdding] = useState(false);

  const load = useCallback(async () => {
    try {
      setRows(await api<ClientRow[]>("/admin/customers"));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => void load(), [load]);

  async function saved() {
    setRenaming(null);
    setAdding(false);
    await load();
    await refresh();   // the client names in the top bar
  }

  return (
    <>
      <div className="row-between">
        <h1>Clients</h1>
        <button onClick={() => { setAdding(true); setRenaming(null); }}>Add client</button>
      </div>
      <p className="muted">
        Each client is an organisation whose estate is monitored. A client's users see only that client's alerts,
        incidents, assets and reports. Provider staff see every client, or pick one in the top bar.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {(adding || renaming) && <ClientForm client={renaming} onCancel={() => { setAdding(false); setRenaming(null); }} onSaved={saved} />}
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Client</th><th>Short name</th><th>Users</th><th>Added</th><th /></tr>
          </thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.id}>
                <td><strong>{c.name}</strong></td>
                <td><code>{c.slug}</code></td>
                <td>{c.users}</td>
                <td>{fmtDateTime(c.created_at)}</td>
                <td className="actions">
                  <button className="ghost" onClick={() => { setRenaming(c); setAdding(false); }}>Rename</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="small muted">
        A new client starts empty. Everything collected so far belongs to the first client, and the collectors keep
        writing to it until each client has its own integrations. Add a client's users under Users and roles.
      </p>
    </>
  );
}

function ClientForm({ client, onCancel, onSaved }: { client: ClientRow | null; onCancel: () => void; onSaved: () => Promise<void> }) {
  const [name, setName] = useState(client?.name ?? "");
  const [slug, setSlug] = useState("");
  const [error, setError] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      if (client) await api(`/admin/customers/${client.id}`, { method: "PATCH", body: { name } });
      else await api("/admin/customers", { method: "POST", body: { name, slug } });
      await onSaved();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Request failed");
    }
  }

  return (
    <form className="card form-grid" onSubmit={submit}>
      <h2>{client ? `Rename ${client.name}` : "Add client"}</h2>
      <label>Name<input value={name} onChange={(e) => setName(e.target.value)} required minLength={2} maxLength={120} /></label>
      {!client && (
        <label>Short name
          <input value={slug} onChange={(e) => setSlug(e.target.value.toLowerCase())} required pattern="[a-z0-9][a-z0-9\-]{1,38}"
            title="Lower-case letters, digits and hyphens; it cannot be changed later" />
        </label>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      <div className="row">
        <button type="submit">{client ? "Save" : "Create client"}</button>
        <button type="button" className="ghost" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}
