import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./auth";
import { Layout } from "./components/Layout";
import { allowed, NAV, type NavItem } from "./nav";
import { Account } from "./pages/Account";
import { ComingSoon, NotFound } from "./pages/ComingSoon";
import { Overview, PlatformHealth } from "./pages/Overview";
import { SignIn } from "./pages/SignIn";
import { Audit } from "./pages/admin/Audit";
import { Users } from "./pages/admin/Users";

const LIVE: Record<string, () => React.JSX.Element> = {
  "/": Overview,
  "/admin/users": Users,
  "/admin/audit": Audit,
  "/admin/health": PlatformHealth,
};

function flat(items: NavItem[]): NavItem[] {
  return items.flatMap((i) => [i, ...(i.children ?? [])]);
}

function Console() {
  const { me, loading } = useAuth();
  if (loading) return <div className="signin"><p className="muted">Loading…</p></div>;
  if (!me || me.stage !== "active") return <SignIn />;

  const items = flat(NAV).filter((i) => allowed(i, me.permissions));
  const adminFirst = items.find((i) => i.path.startsWith("/admin/"));
  return (
    <Routes>
      <Route element={<Layout />}>
        {items.map((i) => {
          if (i.path === "/admin") {
            return <Route key={i.path} path="/admin" element={<Navigate to={adminFirst?.path ?? "/"} replace />} />;
          }
          const Page = LIVE[i.path];
          return <Route key={i.path} path={i.path} element={Page ? <Page /> : <ComingSoon item={i} />} />;
        })}
        <Route path="/account" element={<Account />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Console />
      </BrowserRouter>
    </AuthProvider>
  );
}
