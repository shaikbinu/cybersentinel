import { useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../auth";
import { visibleNav, ROLE_NAMES } from "../nav";
import { Brand } from "./Logo";

export function Layout() {
  const { me, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  const items = visibleNav(me?.permissions ?? []);

  return (
    <div className={`shell ${open ? "nav-open" : ""}`}>
      <aside className="sidebar" aria-label="Main navigation">
        <Brand />
        <nav>
          <ul>
            {items.map((i) => (
              <li key={i.path}>
                <NavLink to={i.path} end={i.path === "/"} onClick={() => setOpen(false)}>
                  <span className="num">{i.n}</span>
                  <span>{i.label}</span>
                  {i.module > 1 && <span className="soon" title={`Arrives with module ${i.module}`}>M{i.module}</span>}
                </NavLink>
                {i.children && loc.pathname.startsWith(i.path) && (
                  <ul className="sub">
                    {i.children.map((c) => (
                      <li key={c.path}>
                        <NavLink to={c.path} onClick={() => setOpen(false)}>
                          {c.label}
                          {c.module > 1 && <span className="soon">M{c.module}</span>}
                        </NavLink>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            ))}
          </ul>
        </nav>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="ghost menu-btn" onClick={() => setOpen(!open)} aria-label="Toggle menu">
            ☰
          </button>
          <div className="spacer" />
          {me && (
            <div className="who">
              <div>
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
