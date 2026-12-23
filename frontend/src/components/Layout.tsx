import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { api, ApiError } from "../api";
import { useAuth } from "../auth";
import { ROLE_NAMES, visibleNav } from "../nav";
import { Icon } from "./Icon";
import { Brand } from "./Logo";
import { getTheme, nextTheme, setTheme, THEME_NAMES, type Theme } from "../theme";
import { displayZone, fmtDate, fmtTime, now as serverNow } from "../time";

function ThemeSwitch() {
  const [theme, set] = useState<Theme>(getTheme);
  const next = nextTheme(theme);
  return (
    <button className="ghost theme-btn" onClick={() => { setTheme(next); set(next); }}
      title="Switch between the command, glass and classic looks (saved in this browser)">
      {THEME_NAMES[next]}
    </button>
  );
}

// Which client the console is showing. A client's own users see their organisation's name; provider staff with
// more than one client choose one, or all. The API enforces the choice: this only asks for it.
function ClientScope({ onChanged }: { onChanged: () => void }) {
  const { me, refresh } = useAuth();
  const [error, setError] = useState("");
  const clients = me?.customers ?? [];
  if (!me || clients.length === 0) return null;
  if (me.org !== "provider") return <div className="clock" aria-label="Organisation"><span>{clients[0].name}</span></div>;
  if (clients.length < 2) return null;

  async function choose(value: string) {
    setError("");
    try {
      await api("/auth/scope", { method: "POST", body: { customer_id: value === "" ? null : Number(value) } });
      await refresh();
      onChanged();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not switch client");
    }
  }

  return (
    <label className="row small" style={{ gap: "0.5rem", alignItems: "center" }}>
      <span className="muted">Client</span>
      <select aria-label="Client" value={me.customer ? String(me.customer.id) : ""} onChange={(e) => void choose(e.target.value)}>
        <option value="">All clients</option>
        {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
      </select>
      {error && <span role="alert" className="error">{error}</span>}
    </label>
  );
}

function Clock() {
  const [now, setNow] = useState(() => serverNow());
  useEffect(() => {
    const t = window.setInterval(() => setNow(serverNow()), 1000);
    return () => window.clearInterval(t);
  }, []);
  const city = displayZone().split("/").pop()?.replace(/_/g, " ");
  return (
    <div className="clock" aria-label="Current time">
      <span>{fmtTime(now, true)}</span>
      <small>{fmtDate(now)} · {city}</small>
    </div>
  );
}

export function Layout() {
  const { me, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [scopeChanges, setScopeChanges] = useState(0);   // a new client: every page loads its data again
  const groups = visibleNav(me?.permissions ?? []);
  const initials = (me?.display_name ?? "?").split(/\s+/).map((p) => p[0]).slice(0, 2).join("").toUpperCase();

  return (
    <div className={`shell ${open ? "nav-open" : ""}`}>
      <aside className="sidebar" aria-label="Main navigation">
        <Brand />
        <nav>
          {groups.map((g) => (
            <div key={g.title} className="nav-group">
              <div className="nav-title">{g.title}</div>
              <ul>
                {g.items.map((i) => (
                  <li key={i.path}>
                    <NavLink to={i.path} end={i.path === "/"} onClick={() => setOpen(false)}
                      className={({ isActive }) => `${isActive ? "active" : ""} ${i.live ? "" : "dim"}`}
                      title={i.live ? i.about : `${i.about} (coming soon)`}>
                      <Icon name={i.icon} />
                      <span>{i.label}</span>
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="ghost menu-btn" onClick={() => setOpen(!open)} aria-label="Toggle menu">☰</button>
          <div className="spacer" />
          <ClientScope onChanged={() => setScopeChanges((n) => n + 1)} />
          <Clock />
          <ThemeSwitch />
          {me && (
            <div className="who">
              <div className="avatar" aria-hidden="true">{initials}</div>
              <div className="who-text">
                <strong>{me.display_name}</strong>
                <small>{me.roles.map((r) => ROLE_NAMES[r] ?? r).join(", ")}</small>
              </div>
              <NavLink to="/account" className="ghost btn-link">Account</NavLink>
              <button className="ghost" onClick={() => void logout()}>Sign out</button>
            </div>
          )}
        </header>
        <main className="content" key={scopeChanges}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
