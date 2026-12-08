import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../auth";
import { ROLE_NAMES, visibleNav } from "../nav";
import { Icon } from "./Icon";
import { Brand } from "./Logo";
import { getTheme, setTheme, type Theme } from "../theme";
import { displayZone, fmtDate, fmtTime, now as serverNow } from "../time";

function ThemeSwitch() {
  const [theme, set] = useState<Theme>(getTheme);
  const next: Theme = theme === "glass" ? "classic" : "glass";
  return (
    <button className="ghost theme-btn" onClick={() => { setTheme(next); set(next); }}
      title="Switch between the glass and the classic look (saved in this browser)">
      {next === "classic" ? "Classic look" : "Glass look"}
    </button>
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
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
