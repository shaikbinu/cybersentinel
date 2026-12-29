import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./auth";
import { Layout } from "./components/Layout";
import { ALL_ITEMS, allowed } from "./nav";
import { Account } from "./pages/Account";
import { ActiveDirectory, PasswordAudit } from "./pages/ActiveDirectory";
import { AlertNoise } from "./pages/AlertNoise";
import { Alerts } from "./pages/Alerts";
import { Incidents } from "./pages/Incidents";
import { Integrations } from "./pages/Integrations";
import { Identity } from "./pages/Identity";
import { Intel } from "./pages/Intel";
import { DarkWeb } from "./pages/DarkWeb";
import { DarkWebReport } from "./pages/DarkWebReport";
import { PostureReport } from "./pages/PostureReport";
import { ActivityReport } from "./pages/ActivityReport";
import { Reports } from "./pages/Reports";
import { Endpoints } from "./pages/Endpoints";
import { Assets } from "./pages/Assets";
import { EmailSecurity } from "./pages/EmailSecurity";
import { Hunting } from "./pages/Hunting";
import { ResponsePage } from "./pages/Response";
import { Settings } from "./pages/Settings";
import { Compliance } from "./pages/Compliance";
import { AttackSurface } from "./pages/AttackSurface";
import { Validation } from "./pages/Validation";
import { PaloAlto } from "./pages/PaloAlto";
import { Switches } from "./pages/Switches";
import { Backup } from "./pages/Backup";
import { CloudAws, CloudAzure, CloudGoogle, CloudOracle } from "./pages/Cloud";
import { Vulnerabilities } from "./pages/Vulnerabilities";
import { Network } from "./pages/Network";
import { ComingSoon, NotFound } from "./pages/ComingSoon";
import { Overview, PlatformHealth } from "./pages/Overview";
import { SignIn } from "./pages/SignIn";
import { AiAnalyst } from "./pages/AiAnalyst";
import { AiAdmin } from "./pages/admin/AiAdmin";
import { Audit } from "./pages/admin/Audit";
import { Clients } from "./pages/admin/Clients";
import { Users } from "./pages/admin/Users";

const LIVE: Record<string, () => React.JSX.Element> = {
  "/": Overview,
  "/soc": Alerts,
  "/soc/noise": AlertNoise,
  "/incidents": Incidents,
  "/intel": Intel,
  "/network": Network,
  "/paloalto": PaloAlto,
  "/switches": Switches,
  "/endpoints": Endpoints,
  "/assets": Assets,
  "/darkweb": DarkWeb,
  "/vulnerabilities": Vulnerabilities,
  "/email": EmailSecurity,
  "/backup": Backup,
  "/hunting": Hunting,
  "/response": ResponsePage,
  "/compliance": Compliance,
  "/attack-surface": AttackSurface,
  "/validation": Validation,
  "/cloud/azure": CloudAzure,
  "/cloud/aws": CloudAws,
  "/cloud/google": CloudGoogle,
  "/cloud/oracle": CloudOracle,
  "/identity": Identity,
  "/ai": AiAnalyst,
  "/integrations": Integrations,
  "/ad": ActiveDirectory,
  "/passwords": PasswordAudit,
  "/admin/ai": AiAdmin,
  "/admin/clients": Clients,
  "/admin/users": Users,
  "/admin/audit": Audit,
  "/admin/health": PlatformHealth,
  "/admin/settings": Settings,
  "/reports": Reports,
};

function Console() {
  const { me, loading } = useAuth();
  if (loading) return <div className="signin"><p className="muted">Loading…</p></div>;
  if (!me || me.stage !== "active") return <SignIn />;

  const items = ALL_ITEMS.filter((i) => allowed(i, me.permissions));
  const adminFirst = items.find((i) => i.path.startsWith("/admin/"));
  return (
    <Routes>
      {items.some((i) => i.path === "/darkweb") && <Route path="/darkweb/report" element={<DarkWebReport />} />}
      {me.permissions.includes("incidents.read") && <Route path="/report/posture" element={<PostureReport />} />}
      {me.permissions.includes("incidents.read") && <Route path="/report/activity" element={<ActivityReport />} />}
      <Route element={<Layout />}>
        <Route path="/admin" element={<Navigate to={adminFirst?.path ?? "/"} replace />} />
        {items.map((i) => {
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
