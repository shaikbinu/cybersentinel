import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "./App";

type Handler = (init: RequestInit | undefined) => { status: number; body?: unknown };
let routes: Record<string, Handler>;
let calls: { url: string; init?: RequestInit }[];

function json(status: number, body?: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  calls = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const key = `${init?.method ?? "GET"} ${url.split("?")[0]}`;
    const h = routes[key];
    if (!h) return json(404, { detail: `no mock for ${key}` });
    const r = h(init);
    return json(r.status, r.body);
  }));
  window.history.pushState({}, "", "/");
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const ME = {
  id: "1", username: "jdoe", display_name: "J Doe", org: "provider",
  roles: ["soc_analyst"], permissions: ["dashboard.read", "incidents.read", "ai.investigate"], stage: "active",
  server_time: new Date().toISOString(), display_timezone: "Asia/Dubai",
};
const HEALTH = { status: "ok", version: "0.2.0", components: [{ name: "Database", status: "ok" }] };
const now = Date.now();
const OVERVIEW = {
  generated_at: new Date(now).toISOString(),
  kpis: [
    { key: "open_incidents", label: "Open incidents", value: null },
    { key: "console_failures", label: "Failed console sign-ins (24 h)", value: 3, hint: "x" },
  ],
  sources: [
    { key: "wazuh", name: "Wazuh", kind: "Endpoint and log events", status: "not_connected" },
    { key: "public_feeds", name: "CISA KEV and NVD", kind: "Public threat feeds", status: "not_connected" },
  ],
  incidents_visible: true, incidents: [], severity: null, alert_trend: null, top_assets: [], threat_origins: [],
  sites: [{ lat: 25.2, lon: 55.27, label: "Dubai" }], threat_feed: [],
  console_activity: { key: "c", label: "Console sign-ins", points: Array.from({ length: 24 }, (_, i) => ({ ts: new Date(now - (23 - i) * 3600e3).toISOString(), value: i === 23 ? 1 : 0 })) },
  health: [{ name: "API", status: "ok" }, { name: "Wazuh connector", status: "not_installed" }],
};

describe("console", () => {
  it("shows the sign-in form when there is no session", async () => {
    routes = { "GET /api/v1/auth/me": () => ({ status: 401, body: { detail: "Sign in required" } }) };
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.getByText("Cyber Sentinel")).toBeInTheDocument();
  });

  it("signs in through the MFA step and sends the CSRF header", async () => {
    let stage = "none";
    routes = {
      "GET /api/v1/auth/me": () =>
        stage === "none" ? { status: 401, body: {} } : { status: 200, body: { ...ME, stage, permissions: stage === "active" ? ME.permissions : [] } },
      "POST /api/v1/auth/login": () => { stage = "mfa"; return { status: 200, body: { stage } }; },
      "POST /api/v1/auth/mfa/verify": () => { stage = "active"; return { status: 200, body: { stage } }; },
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: OVERVIEW }),
    };
    const user = userEvent.setup();
    render(<App />);
    await user.type(await screen.findByLabelText("Username"), "jdoe");
    await user.type(screen.getByLabelText("Password"), "Secret-Pass-123");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await user.type(await screen.findByLabelText("Authentication code"), "123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Security Operations" })).toBeInTheDocument();
    // A KPI without a data source shows a dash, never an invented number.
    expect(screen.getByText("Open incidents").parentElement).toHaveTextContent("—");
    expect(screen.getByText("Failed console sign-ins (24 h)").parentElement).toHaveTextContent("3");
    expect(screen.getByText(/No security events are flowing yet/)).toBeInTheDocument();
    const login = calls.find((c) => c.url === "/api/v1/auth/login");
    expect((login?.init?.headers as Record<string, string>)["X-CS-Request"]).toBe("1");
  });

  it("shows the API's generic error on a failed sign-in", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 401, body: {} }),
      "POST /api/v1/auth/login": () => ({ status: 401, body: { detail: "Invalid username or password" } }),
    };
    const user = userEvent.setup();
    render(<App />);
    await user.type(await screen.findByLabelText("Username"), "x");
    await user.type(screen.getByLabelText("Password"), "y");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid username or password");
  });

  it("renders the menu for the user's role and a coming-soon page for areas without data", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/health": () => ({ status: 200, body: HEALTH }),
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Incidents" })).toBeInTheDocument();
    expect(screen.getByText("Coming soon")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/module \d/i);
    const nav = screen.getByRole("navigation");
    expect(nav).toHaveTextContent("AI Analyst");
    expect(nav).not.toHaveTextContent("Users and roles");
  });

  it("shows the live threat ticker from the public feeds, or a clear not-connected state", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: OVERVIEW }),
    };
    render(<App />);
    expect(await screen.findByText(/Not connected yet\. CISA Known Exploited/)).toBeInTheDocument();
    cleanup();
    const feed = [
      { id: "CVE-2026-0001", title: "CVE-2026-0001 · Example gateway auth bypass", source: "CISA KEV", severity: "critical", exploited: true, published_at: new Date(now - 7200e3).toISOString(), url: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001" },
      { id: "CVE-2026-0002", title: "CVE-2026-0002 · Example library overflow", source: "NVD", severity: "high", exploited: false, published_at: new Date(now - 86400e3 * 3).toISOString(), url: null },
    ];
    routes["GET /api/v1/dashboard/overview"] = () => ({ status: 200, body: { ...OVERVIEW, threat_feed: feed, sources: [{ ...OVERVIEW.sources[1], status: "connected" }] } });
    render(<App />);
    const ticker = await screen.findByLabelText("Latest security threats");
    expect(ticker).toHaveTextContent("LIVE THREATS");
    expect(ticker).toHaveTextContent("EXPLOITED");
    expect(ticker).toHaveTextContent("CVE-2026-0002");
    expect(screen.getByRole("link", { name: /Example gateway auth bypass/ })).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("toggles wall mode for a TV display", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: OVERVIEW }),
    };
    const user = userEvent.setup();
    render(<App />);
    const btn = await screen.findByRole("button", { name: /wall/i });
    await user.click(btn);
    expect(document.documentElement.classList.contains("wall")).toBe(true);
    await user.click(screen.getByRole("button", { name: /wall/i }));
    expect(document.documentElement.classList.contains("wall")).toBe(false);
  });

  it("shows Wazuh data once the connector is connected", async () => {
    const wazuh = {
      ...OVERVIEW,
      sources: [{ key: "wazuh", name: "Wazuh", kind: "Endpoint and log events", status: "connected" }],
      kpis: [{ key: "alerts_24h", label: "Alerts (24 h)", value: 42 }, { key: "endpoints", label: "Monitored endpoints", value: 19 }],
      severity: { critical: 2, high: 10, medium: 20, low: 10 },
      top_assets: [{ name: "web-01", count: 30 }],
      recent_alerts: [{ id: 1, ts: new Date(now - 60e3).toISOString(), severity: "critical", level: 13, rule: "Multiple authentication failures", rule_id: "5763", agent: "web-01", mitre: ["T1110"] }],
    };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: wazuh }),
    };
    render(<App />);
    const table = await screen.findByRole("table", { name: "Latest Wazuh alerts" });
    expect(table).toHaveTextContent("Multiple authentication failures");
    expect(table).toHaveTextContent("T1110");
    expect(screen.getByText("Alerts (24 h)").parentElement).toHaveTextContent("42");
    expect(screen.getByText("Alerts (24 h)").parentElement).toHaveTextContent("Wazuh");
    expect(screen.queryByText(/No security events are flowing yet/)).not.toBeInTheDocument();
  });
});
