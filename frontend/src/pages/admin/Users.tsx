import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, ApiError, type ClientRef, type RoleRow, type UserRow } from "../../api";
import { useAuth } from "../../auth";
import { ROLE_NAMES } from "../../nav";
import { fmtDateTime } from "../../time";

function fmt(ts: string | null) {
  return ts ? fmtDateTime(ts) : "never";
}

export function Users() {
  const { me } = useAuth();
  const [users, setUsers] = useState<UserRow[]>([]);
  const [roles, setRoles] = useState<RoleRow[]>([]);
  const [error, setError] = useState("");
  const [secret, setSecret] = useState<{ username: string; password: string } | null>(null);
  const [editing, setEditing] = useState<UserRow | null>(null);
  const [creating, setCreating] = useState(false);
  const clients = me?.customers ?? [];
  const clientName = (id?: number | null) => clients.find((c) => c.id === id)?.name;

  const load = useCallback(async () => {
    try {
      const [u, r] = await Promise.all([api<UserRow[]>("/admin/users"), api<RoleRow[]>("/admin/roles")]);
      setUsers(u);
      setRoles(r);
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => void load(), [load]);

  async function act(fn: () => Promise<void>) {
    setError("");
    try {
      await fn();
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Request failed");
    }
  }

  const resetPassword = (u: UserRow) =>
    act(async () => {
      if (!confirm(`Reset the password of ${u.username}? Their sessions end now.`)) return;
      const r = await api<{ temporary_password: string }>(`/admin/users/${u.id}/reset-password`, { method: "POST" });
      setSecret({ username: u.username, password: r.temporary_password });
    });
  const resetMfa = (u: UserRow) =>
    act(async () => {
      if (!confirm(`Reset MFA for ${u.username}? They must enrol again at next sign-in.`)) return;
      await api(`/admin/users/${u.id}/reset-mfa`, { method: "POST" });
    });
  const toggle = (u: UserRow) =>
    act(async () => {
      await api(`/admin/users/${u.id}`, { method: "PATCH", body: { disabled: !u.disabled } });
    });

  return (
    <>
      <div className="row-between">
        <h1>Users and roles</h1>
        <button onClick={() => { setCreating(true); setEditing(null); }}>Add user</button>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {secret && (
        <div className="card notice" role="status">
          <p>
            One-time password for <strong>{secret.username}</strong>: <code className="secret">{secret.password}</code>
          </p>
          <p className="small muted">Give it to the user over a separate channel. It is shown only once; they must change it and set up MFA at first sign-in.</p>
          <button className="ghost" onClick={() => setSecret(null)}>I have recorded it</button>
        </div>
      )}
      {(creating || editing) && (
        <UserForm
          roles={roles}
          clients={me?.org === "provider" ? clients : []}
          user={editing}
          onCancel={() => { setCreating(false); setEditing(null); }}
          onSaved={async (pw, username) => {
            setCreating(false);
            setEditing(null);
            if (pw) setSecret({ username, password: pw });
            await load();
          }}
        />
      )}
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>User</th><th>Organisation</th><th>Roles</th><th>Status</th><th>Last sign-in</th><th /></tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td><strong>{u.display_name}</strong><br /><small className="muted">{u.username}{u.email ? ` · ${u.email}` : ""}</small></td>
                <td>{u.org === "provider" ? "SOC provider" : clientName(u.customer_id) ?? "Customer"}</td>
                <td>{u.roles.map((r) => ROLE_NAMES[r] ?? r).join(", ")}</td>
                <td>
                  {u.disabled ? <span className="chip bad">Disabled</span> : u.locked ? <span className="chip warn">Locked</span> : <span className="chip good">Active</span>}{" "}
                  {!u.mfa_enrolled && <span className="chip warn">MFA pending</span>}
                </td>
                <td>{fmt(u.last_login_at)}</td>
                <td className="actions">
                  {u.id !== me?.id && (
                    <>
                      <button className="ghost" onClick={() => { setEditing(u); setCreating(false); }}>Edit</button>
                      <button className="ghost" onClick={() => void toggle(u)}>{u.disabled ? "Enable" : "Disable"}</button>
                      <button className="ghost" onClick={() => void resetPassword(u)}>Reset password</button>
                      <button className="ghost" onClick={() => void resetMfa(u)}>Reset MFA</button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h2>Roles</h2>
      <div className="role-grid">
        {roles.map((r) => (
          <div key={r.code} className="card role">
            <strong>{r.name}</strong>
            <small className="muted">{r.org === "provider" ? "SOC provider" : "Customer"}</small>
            <p className="small">{r.description}</p>
            <details><summary className="small">{r.permissions.length} permissions</summary>
              <ul className="small">{r.permissions.map((p) => <li key={p}><code>{p}</code></li>)}</ul>
            </details>
          </div>
        ))}
      </div>
    </>
  );
}

function UserForm({ roles, clients, user, onCancel, onSaved }: {
  roles: RoleRow[];
  clients: ClientRef[];   // the clients a new customer user can be added to; empty when there is no choice to make
  user: UserRow | null;
  onCancel: () => void;
  onSaved: (tempPassword: string | null, username: string) => Promise<void>;
}) {
  const orgs = Array.from(new Set(roles.map((r) => r.org)));
  const [username, setUsername] = useState(user?.username ?? "");
  const [name, setName] = useState(user?.display_name ?? "");
  const [email, setEmail] = useState(user?.email ?? "");
  const [org, setOrg] = useState<string>(user?.org ?? orgs[0] ?? "customer");
  const [picked, setPicked] = useState<string[]>(user?.roles ?? []);
  const [client, setClient] = useState("");
  const [error, setError] = useState("");
  const askClient = !user && org === "customer" && clients.length > 1;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      if (user) {
        await api(`/admin/users/${user.id}`, { method: "PATCH", body: { display_name: name, email: email || null, roles: picked } });
        await onSaved(null, user.username);
      } else {
        const r = await api<{ temporary_password: string }>("/admin/users", {
          method: "POST",
          body: { username, display_name: name, email: email || null, org, roles: picked,
            ...(askClient ? { customer_id: Number(client) } : {}) },
        });
        await onSaved(r.temporary_password, username);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Request failed");
    }
  }

  const available = roles.filter((r) => r.org === org);
  return (
    <form className="card form-grid" onSubmit={submit}>
      <h2>{user ? `Edit ${user.username}` : "Add user"}</h2>
      {!user && (
        <label>Username<input value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} required pattern="[a-z0-9][a-z0-9._\-]{1,63}" /></label>
      )}
      <label>Display name<input value={name} onChange={(e) => setName(e.target.value)} required maxLength={128} /></label>
      <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
      {!user && orgs.length > 1 && (
        <label>Organisation
          <select value={org} onChange={(e) => { setOrg(e.target.value); setPicked([]); }}>
            {orgs.map((o) => <option key={o} value={o}>{o === "provider" ? "SOC provider" : "Customer"}</option>)}
          </select>
        </label>
      )}
      {askClient && (
        <label>Client
          <select value={client} onChange={(e) => setClient(e.target.value)} required>
            <option value="">Choose a client</option>
            {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
        </label>
      )}
      <fieldset>
        <legend>Roles</legend>
        {available.map((r) => (
          <label key={r.code} className="check">
            <input type="checkbox" checked={picked.includes(r.code)}
              onChange={(e) => setPicked(e.target.checked ? [...picked, r.code] : picked.filter((p) => p !== r.code))} />
            {r.name}
          </label>
        ))}
      </fieldset>
      {error && <p role="alert" className="error">{error}</p>}
      <div className="row">
        <button type="submit" disabled={picked.length === 0}>{user ? "Save" : "Create user"}</button>
        <button type="button" className="ghost" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}
