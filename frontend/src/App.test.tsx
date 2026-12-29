import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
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
  vi.restoreAllMocks();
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

  it("renders the menu for the user's role, and the Response page asks, approves and records by hand", async () => {
    const kinds = [
      { key: "isolate_endpoint", label: "Isolate a computer from the network", system: "SentinelOne", target_label: "Computer name", about: "Cuts the computer off from the network.", by_hand: "Disconnect it in the SentinelOne console.", undo: "Reconnect it in the SentinelOne console." },
      { key: "block_address", label: "Block an address on the firewall", system: "Firewall", target_label: "IP address", about: "Stops traffic at the firewall.", by_hand: "Add it to the blocked group.", undo: "Remove it from the blocked group." },
    ];
    const row = {
      id: 7, created_at: new Date(now - 600e3).toISOString(), action: "isolate_endpoint", label: kinds[0].label, system: "SentinelOne",
      target: "PC-FINANCE-01", reason: "Ransomware note found on this computer", incident_id: 12, status: "pending", requested_by: "ana",
      expires_at: new Date(now + 23 * 3600e3).toISOString(), decided_by: null, decided_at: null, decision_note: null, self_approved: false,
      closed_by: null, closed_at: null, closed_note: null, done_by: null, done_at: null, done_note: null, undone_by: null, undone_at: null, undone_note: null,
      by_hand: kinds[0].by_hand, undo: kinds[0].undo, can_approve: true, why_not: null, can_reject: true, can_cancel: true, can_record: false,
    };
    const page = (rows: unknown[]) => ({ automatic: false, can_request: true, can_approve: true, approvers: 2, expiry_hours: 24, actions: kinds, rows });
    let sent: Record<string, unknown> = {};
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "response.request", "response.approve"] } }),
      "GET /api/v1/dashboard/health": () => ({ status: 200, body: HEALTH }),
      "GET /api/v1/response": () => ({ status: 200, body: page([row]) }),
      "POST /api/v1/response": (init) => { sent = JSON.parse(String(init?.body)); return { status: 200, body: page([row]) }; },
      "POST /api/v1/response/7/approve": (init) => {
        sent = JSON.parse(String(init?.body));
        return { status: 200, body: page([{ ...row, status: "approved", decided_by: "jdoe", can_approve: false, can_reject: false, can_record: true }]) };
      },
    };
    window.history.pushState({}, "", "/response");
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Response" })).toBeInTheDocument();
    expect(screen.queryByText("Coming soon")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/module \d/i);
    const nav = screen.getByRole("navigation");
    expect(nav).toHaveTextContent("AI Analyst");
    expect(nav).not.toHaveTextContent("Users and roles");
    expect(await screen.findByRole("heading", { name: "Cyber Sentinel changes nothing on your systems yet" })).toBeInTheDocument();
    expect(screen.getByText(/The person who asked cannot approve their own request/)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Action"), "block_address");
    await user.type(screen.getByLabelText("IP address"), "203.0.113.7");
    await user.type(screen.getByLabelText("Reason"), "Command and control address in incident 12");
    await user.click(screen.getByRole("button", { name: "Ask for approval" }));
    await vi.waitFor(() => expect(sent).toEqual({ action: "block_address", target: "203.0.113.7", reason: "Command and control address in incident 12" }));

    const waiting = screen.getByRole("region", { name: "Waiting for approval" });
    expect(waiting).toHaveTextContent("PC-FINANCE-01");
    expect(waiting).toHaveTextContent("asked by ana");
    await user.click(within(waiting).getByRole("button", { name: "Approve" }));
    const confirm = within(waiting).getByRole("button", { name: "Confirm: approve" });
    expect(confirm).toBeDisabled();
    await user.type(within(waiting).getByLabelText("Authentication code for request 7"), "123456");
    await user.click(confirm);
    const approved = screen.getByRole("region", { name: "Approved" });
    expect(await within(approved).findByText(/Disconnect it in the SentinelOne console/)).toBeInTheDocument();
    expect(sent).toEqual({ code: "123456", note: "" });
    expect(approved).toHaveTextContent("approved by jdoe");
    expect(within(approved).getByRole("button", { name: "Record as carried out" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Waiting for approval" })).toHaveTextContent("Nothing is waiting.");
  });

  it("shows an isolation Cyber Sentinel carries out itself: the agent before approval, a failure, and reconnecting", async () => {
    const base = {
      created_at: new Date(now - 600e3).toISOString(), action: "isolate_endpoint", label: "Isolate a computer from the network", system: "SentinelOne",
      reason: "Ransomware note found on this computer", incident_id: null, requested_by: "ana", expires_at: new Date(now + 23 * 3600e3).toISOString(),
      decided_by: null, decided_at: null, decision_note: null, self_approved: false, closed_by: null, closed_at: null, closed_note: null,
      done_by: null, done_at: null, done_note: null, undone_by: null, undone_at: null, undone_note: null,
      by_hand: "Disconnect it in the SentinelOne console.", undo: "Reconnect it in the SentinelOne console.",
      can_approve: false, why_not: null, can_reject: false, can_cancel: true, can_record: false,
      auto: false, auto_why: "", agent: null, error: null, undo_requested_by: null, can_retry: false, can_reconnect: false,
    };
    const rows = [
      { ...base, id: 3, target: "PC-HR-02", status: "pending", can_approve: true, can_reject: true, auto: true,
        agent: { name: "PC-HR-02", ip: "172.16.40.12", os: "Windows 11", last_seen: new Date(now - 120e3).toISOString(), status: "active" } },
      { ...base, id: 2, target: "PC-LAB-09", status: "failed", decided_by: "lead", auto: true, can_retry: true, can_record: true,
        error: "SentinelOne refused the response token (403)" },
      { ...base, id: 1, target: "PC-FINANCE-01", status: "done", decided_by: "lead", auto: true, done_by: "cybersentinel",
        done_at: new Date(now - 300e3).toISOString(), done_note: "Disconnected from the network by Cyber Sentinel through SentinelOne", can_reconnect: true, can_record: true },
    ];
    const page = (r: unknown[]) => ({ automatic: true, automatic_why: "", auto_window_minutes: 30, can_request: false, can_approve: true, approvers: 2, expiry_hours: 24, actions: [], rows: r });
    let sent: Record<string, unknown> = {};
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "response.approve"] } }),
      "GET /api/v1/dashboard/health": () => ({ status: 200, body: HEALTH }),
      "GET /api/v1/response": () => ({ status: 200, body: page(rows) }),
      "POST /api/v1/response/1/reconnect": (init) => {
        sent = JSON.parse(String(init?.body));
        return { status: 200, body: page([rows[0], rows[1], { ...rows[2], status: "undoing", undo_requested_by: "jdoe", can_reconnect: false }]) };
      },
    };
    window.history.pushState({}, "", "/response");
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Cyber Sentinel isolates a computer itself, after approval" })).toBeInTheDocument();
    const waiting = screen.getByRole("region", { name: "Waiting for approval" });
    expect(waiting).toHaveTextContent("On approval Cyber Sentinel disconnects this computer itself");
    expect(waiting).toHaveTextContent("PC-HR-02, 172.16.40.12, Windows 11");
    const approved = screen.getByRole("region", { name: "Approved" });
    expect(approved).toHaveTextContent("Cyber Sentinel could not carry this out: SentinelOne refused the response token (403).");
    expect(within(approved).getByRole("button", { name: "Approve again" })).toBeEnabled();
    expect(within(approved).getByRole("button", { name: "Record as carried out" })).toBeInTheDocument();
    const done = screen.getByRole("region", { name: "Carried out" });
    expect(done).toHaveTextContent("carried out by Cyber Sentinel");
    await user.click(within(done).getByRole("button", { name: "Reconnect" }));
    await user.type(within(done).getByLabelText("Authentication code for request 1"), "654321");
    await user.click(within(done).getByRole("button", { name: "Confirm: reconnect" }));
    expect(await within(done).findByText(/Cyber Sentinel is reconnecting this computer through SentinelOne, asked by jdoe/)).toBeInTheDocument();
    expect(sent).toEqual({ code: "654321", note: "" });
    expect(within(done).queryByRole("button", { name: "Reconnect" })).not.toBeInTheDocument();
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

  it("shows the command center: incident queue, security area panels and coverage gauges for the user's role", async () => {
    const t = new Date(now).toISOString();
    const body = {
      ...OVERVIEW,
      sources: [{ key: "wazuh", name: "Wazuh", kind: "Endpoint and log events", status: "connected" }],
      severity: { critical: 1, high: 3, medium: 5, low: 0 },
      incidents: [{ id: 179, title: "PowerShell ran an encoded command on FILESRV", severity: "critical", status: "new", created_at: t, last_seen: t, asset: "FILESRV", alert_count: 2 }],
    };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body }),
      "GET /api/v1/endpoints/summary": () => ({ status: 200, body: {
        tiles: { hosts: 30, agents: 25, active: 24, offline: 1, outdated: 2, edr_coverage: 92 }, threats: [], attention: [],
        sysmon: { started: true, counts: { ok: 3, missing: 19 } } } }),
      "GET /api/v1/network/summary": () => ({ status: 200, body: {
        totals: { fortigate: { alerts: 900, blocked: 18400, critical: 0, high: 2 } },
        trend: { fortigate: { key: "fortigate", label: "FortiGate", points: [{ ts: t, value: 4 }, { ts: t, value: 9 }] } },
        kpis: { vpn_failed: 41, vpn_ok_after_fail: 0, web_blocked: 3, ips: 312, bad_sources: 5 } } }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 1, handled: 3 } }),
    };
    render(<App />);
    expect(await screen.findByText("Threat level · High")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Open incidents" })).toHaveTextContent("PowerShell ran an encoded command on FILESRV");
    const ep = await screen.findByRole("region", { name: "Endpoints" });
    expect(ep).toHaveTextContent("24/25");
    expect(ep).toHaveTextContent("Watch");   // one agent offline
    const nw = await screen.findByRole("region", { name: "Network" });
    expect(nw).toHaveTextContent("18.4k");
    expect(within(nw).getByRole("img", { name: "FortiGate events per hour" })).toBeInTheDocument();
    const gauges = screen.getByLabelText("Coverage and automation");
    expect(gauges).toHaveTextContent("3 of 22");
    expect(gauges).toHaveTextContent("75%");   // 3 of 4 open incidents handled automatically
    // An analyst without assessments.read never asks for the assessment summaries
    expect(calls.some((c) => c.url.startsWith("/api/v1/vulnerabilities/summary"))).toBe(false);
    expect(screen.queryByRole("region", { name: "Vulnerabilities" })).not.toBeInTheDocument();
  });

  it("shows Wazuh data once the connector is connected", async () => {
    const wazuh = {
      ...OVERVIEW,
      sources: [{ key: "wazuh", name: "Wazuh", kind: "Endpoint and log events", status: "connected" }],
      kpis: [{ key: "alerts_24h", label: "Alerts (24 h)", value: 42 }, { key: "endpoints", label: "Monitored endpoints", value: 19 }],
      severity: { critical: 2, high: 10, medium: 20, low: 10 },
      top_assets: [{ name: "web-01", count: 30 }],
      recent_alerts: [{ id: 1, ts: new Date(now - 60e3).toISOString(), severity: "critical", level: 13, rule: "Multiple authentication failures", rule_id: "5763", agent: "web-01", mitre: ["T1110"], count: 12, first_ts: new Date(now - 3600e3).toISOString() }],
      suppressed_24h: 57,
    };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: wazuh }),
    };
    render(<App />);
    const table = await screen.findByRole("table", { name: "Latest Wazuh alerts" });
    expect(table).toHaveTextContent("Multiple authentication failures");
    expect(table).toHaveTextContent("T1110");
    expect(table).toHaveTextContent("×12");
    expect(screen.getByText("Alerts (24 h)").parentElement).toHaveTextContent("42");
    expect(screen.getByText("Alerts (24 h)").parentElement).toHaveTextContent("Wazuh");
    expect(screen.queryByText(/No security events are flowing yet/)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "57 suppressed (24 h)" })).toHaveAttribute("href", "/soc/noise");
  });

  it("shows alert noise and lets a SOC lead add a suppression", async () => {
    const lead = { ...ME, roles: ["soc_lead"], permissions: [...ME.permissions, "detections.manage"] };
    const posted: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: lead }),
      "GET /api/v1/alerts/noise": () => ({ status: 200, body: {
        hours: 24, total: 120, suppressed: 100,
        top_rules: [
          { rule_id: "204", description: "Agent event queue is flooded", level: 12, suppressed: true, count: 100, agents: 1 },
          { rule_id: "61110", description: "Multiple System error events", level: 10, suppressed: false, count: 20, agents: 1 },
        ],
        top_agents: [{ agent: "tsh-ntd", count: 100, suppressed: 100, rules: 1 }],
        agent_health: [{ agent: "tsh-ntd", rule_id: "204", description: "Agent event queue is flooded", count: 100, last: new Date(now).toISOString() }],
        operational: [{ agent: "TSH-HV03", rule_id: "60602", description: "Windows application error event", count: 7, last: new Date(now).toISOString() }],
        protected_groups: ["authentication_failures", "syscheck"],
      } }),
      "GET /api/v1/alerts/suppressions": () => ({ status: 200, body: [
        { id: 1, source: "wazuh", rule_id: "204", agent_name: null, rule_group: null, reason: "Agent queue flooded", category: "agent_health", created_by: "system", created_at: new Date(now).toISOString(), matched_24h: 100 },
      ] }),
      "POST /api/v1/alerts/suppressions": (init) => { posted.push(JSON.parse(String(init?.body))); return { status: 201, body: {} }; },
    };
    window.history.pushState({}, "", "/soc/noise");
    render(<App />);
    expect(await screen.findByText("100 suppressed")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Agent health" })).toHaveTextContent("tsh-ntd");
    expect(screen.getByRole("table", { name: "Operational events" })).toHaveTextContent("TSH-HV03");
    expect(screen.getByText(/Never suppressed/).parentElement).toHaveTextContent("syscheck");
    expect(screen.getByRole("table", { name: "Suppression list" })).toHaveTextContent("rule 204");
    await userEvent.click(screen.getByRole("button", { name: "Suppress…" }));
    expect(screen.getByLabelText("Rule id")).toHaveValue("61110");
    await userEvent.type(screen.getByLabelText("Reason"), "Known noisy RDP host");
    await userEvent.click(screen.getByRole("button", { name: "Suppress" }));
    expect(posted).toEqual([{ source: "wazuh", rule_id: "61110", reason: "Known noisy RDP host", category: "noise" }]);
  });

  it("shows what an alert recorded, why its rule fired and earlier decisions, and records the analyst's decision", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 225, title: "Sysmon - Suspicious Process - explorer.exe on TSH-FILESRV01", severity: "critical", status: "new", rule: "high_level",
      summary: "Wazuh rule 61640 at level 12.", agent_name: "TSH-FILESRV01", src_ip: null, mitre_ids: ["T1055"], alert_count: 1,
      first_seen: t, last_seen: t, assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null,
      disposition: null as string | null, disposition_by: null as string | null };
    const detail = { event: "Sysmon event 1: a program was started",
      fields: [{ label: "Program", value: "C:\\Windows\\explorer.exe" }, { label: "Started by", value: "C:\\Windows\\System32\\userinit.exe" }, { label: "Run as", value: "TSH\\j.smith" }],
      message: "Process Create: Image: C:\\Windows\\explorer.exe",
      why: ['Wazuh rule 61640 matched this event: "Sysmon - Suspicious Process - explorer.exe" (level 12).', "This is a stock Wazuh rule that goes by the program's name."],
      checks: [{ weight: "against", text: "It was started by userinit.exe, which normally starts explorer.exe." }] };
    const patches: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/225": () => ({ status: 200, body: { incident: inc, notes: [], playbooks: [],
        alerts: [{ id: 1, ts: t, severity: "critical", level: 12, rule_id: "61640", rule: "Sysmon - Suspicious Process - explorer.exe", agent: "TSH-FILESRV01",
          src_ip: null, mitre: ["T1055"], tactics: [], location: null, source: "wazuh", detail }],
        earlier: [{ id: 179, closed_at: t, status: "false_positive", decision: "false_positive", by: "ana", reason: "Admin RDP logon" }],
        decisions: [{ key: "true_positive", label: "True positive", meaning: "a real attack or a real breach of policy" },
          { key: "benign", label: "Benign", meaning: "real activity, but expected or authorised" },
          { key: "false_positive", label: "False positive", meaning: "the detection is wrong about what happened" }] } }),
      "PATCH /api/v1/incidents/225": (init) => {
        patches.push(JSON.parse(String(init?.body)));
        inc.status = "resolved"; inc.disposition = "benign"; inc.disposition_by = "jdoe";
        return { status: 200, body: inc };
      },
    };
    window.history.pushState({}, "", "/incidents?id=225");
    render(<App />);
    const page = await screen.findByRole("region", { name: "Incident detail" });
    const alerts = within(page).getByRole("table", { name: "Incident alerts" });
    expect(alerts).toHaveTextContent("Sysmon event 1: a program was started");
    expect(alerts).toHaveTextContent("Started byC:\\Windows\\System32\\userinit.exe");
    expect(alerts).toHaveTextContent("Why it fired: Wazuh rule 61640 matched this event");
    expect(within(alerts).getByRole("list", { name: "Checks on the facts" })).toHaveTextContent("It was started by userinit.exe, which normally starts explorer.exe.");
    expect(within(page).getByRole("region", { name: "Earlier decisions" })).toHaveTextContent("#179, closed");
    expect(within(page).getByRole("region", { name: "Earlier decisions" })).toHaveTextContent("by ana: False positive. Admin RDP logon");
    const mine = within(page).getByRole("region", { name: "Your decision" });
    expect(within(mine).getByRole("button", { name: "Record decision" })).toBeDisabled();
    await userEvent.click(within(mine).getByLabelText("Benign"));
    expect(mine).toHaveTextContent("Benign: real activity, but expected or authorised.");
    await userEvent.type(within(mine).getByLabelText("Why"), "Admin RDP logon, started by userinit.exe");
    await userEvent.click(within(mine).getByRole("button", { name: "Record decision" }));
    expect(patches).toEqual([{ disposition: "benign", resolution: "Admin RDP logon, started by userinit.exe" }]);
    expect(await within(page).findByText("Benign, by jdoe")).toBeInTheDocument();
  });

  it("lists incidents and lets an analyst triage one", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 7, title: "Rootkit detected on web-01", severity: "critical", status: "new", rule: "high_level",
      summary: "Wazuh rule 510 at level 12.", agent_name: "web-01", src_ip: null, mitre_ids: ["T1014"], alert_count: 2,
      first_seen: t, last_seen: t, assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null };
    const patches: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: { spread: "Same rule on 3+ hosts" } } }),
      "GET /api/v1/incidents/7": () => ({ status: 200, body: { incident: inc, notes: [{ id: 1, ts: t, author: "system", kind: "system", text: "Opened automatically" }],
        alerts: [{ id: 1, ts: t, severity: "critical", level: 12, rule_id: "510", rule: "Rootkit", agent: "web-01", src_ip: null, mitre: ["T1014"], tactics: [], location: null }],
        playbooks: [{ id: "fgt_sslvpn_bruteforce", title: "SSL VPN brute force: harden the VPN portal on the FortiGate", steps: ["set login-attempt-limit 3"] }] } }),
      "PATCH /api/v1/incidents/7": (init) => { patches.push(JSON.parse(String(init?.body))); return { status: 200, body: inc }; },
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(screen.queryByRole("region", { name: "Incident detail" })).not.toBeInTheDocument();
    expect(await screen.findByText(/level 12 or above/)).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "#7 Rootkit detected on web-01" }));
    const detail = await screen.findByRole("region", { name: "Incident detail" });
    expect(screen.queryByRole("table", { name: "Incidents" })).not.toBeInTheDocument();   // its own view
    expect(screen.getByRole("button", { name: "← All incidents" })).toBeInTheDocument();
    expect(detail).toHaveTextContent("Opened automatically");
    expect(screen.getByRole("region", { name: "What to do" })).toHaveTextContent("set login-attempt-limit 3");
    await userEvent.click(screen.getByRole("button", { name: "Assign to me" }));
    await userEvent.selectOptions(screen.getByLabelText("Status"), "false_positive");
    expect(screen.getByRole("button", { name: "Update status" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("How was it resolved?"), "Admin test tool");
    await userEvent.click(screen.getByRole("button", { name: "Update status" }));
    expect(patches).toEqual([{ assignee: "jdoe" }, { status: "false_positive", resolution: "Admin test tool" }]);
    await userEvent.click(screen.getByRole("button", { name: "← All incidents" }));
    expect(await screen.findByRole("table", { name: "Incidents" })).toBeInTheDocument();
  });

  it("shows AI noise suggestions and adds a suppression only when a SOC lead accepts", async () => {
    const lead = { ...ME, roles: ["soc_lead"], permissions: [...ME.permissions, "detections.manage"] };
    const t = new Date(now).toISOString();
    const decided: string[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: lead }),
      "GET /api/v1/alerts/noise": () => ({ status: 200, body: { hours: 24, total: 500, suppressed: 0, top_rules: [], top_agents: [], agent_health: [], operational: [], protected_groups: [] } }),
      "GET /api/v1/alerts/suppressions": () => ({ status: 200, body: [] }),
      "GET /api/v1/alerts/noise/proposals": () => ({ status: 200, body: {
        pending: [{ id: 5, created_at: t, source: "wazuh", rule_id: "60602", agent_name: "TSH-HV03", description: "Windows application error event", level: 9,
          count_24h: 480, agents: 1, category: "operational", reason: "Routine application crashes on one host.", status: "pending", model: "qwen3:30b", decided_by: null, decided_at: null }],
        recent: [] } }),
      "POST /api/v1/alerts/noise/proposals/5/accept": () => { decided.push("accept"); return { status: 200, body: {} }; },
    };
    window.history.pushState({}, "", "/soc/noise");
    render(<App />);
    const table = await screen.findByRole("table", { name: "AI noise suggestions" });
    expect(table).toHaveTextContent("rule 60602 on TSH-HV03");
    expect(table).toHaveTextContent("Routine application crashes on one host.");
    expect(decided).toEqual([]);
    await userEvent.click(within(table).getByRole("button", { name: "Accept" }));
    expect(decided).toEqual(["accept"]);
  });

  it("shows the daily SOC briefing on the Overview with links to the incidents it names", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: OVERVIEW }),
      "GET /api/v1/ai/briefing": () => ({ status: 200, body: { enabled: true, running: false, error: null, briefing: {
        id: 1, created_at: t, model: "qwen3:30b", trigger: "auto", username: "system",
        headline: "One confirmed sign-in attack needs action.", summary: "1,200 alerts and 3 new incidents in 24 hours.",
        priorities: [{ incident_id: 4, action: "Reset alice's password and check her sign-ins.", title: "Password spraying against alice", severity: "critical", open: true }],
        watch: ["Rule 60602 is firing 480 times a day on TSH-HV03."] } } }),
    };
    render(<App />);
    const b = await screen.findByRole("region", { name: "Daily SOC briefing" });
    expect(b).toHaveTextContent("One confirmed sign-in attack needs action.");
    expect(within(b).getByRole("link", { name: "#4 Password spraying against alice" })).toHaveAttribute("href", "/incidents?id=4");
    expect(b).toHaveTextContent("Rule 60602 is firing 480 times a day");
    expect(within(b).getByRole("button", { name: "Write a new briefing" })).toBeInTheDocument();
  });

  it("shows an AI triage proposal and applies it only when the analyst accepts", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 9, title: "Blocked scan from 203.0.113.5", severity: "medium", status: "new", rule: "known_bad_ip",
      summary: "x", agent_name: null, src_ip: "203.0.113.5", mitre_ids: [], alert_count: 3, first_seen: t, last_seen: t,
      assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null,
      verdict: "expected", verdict_score: 10, ai_score: 12, ai_agreement: "agree", ai_reasons: ["Every connection was blocked."],
      ai_proposal: "close_benign", ai_proposal_reason: "All 3 connections were blocked by the firewall.", ai_proposal_state: "pending", ai_proposal_at: t };
    const posts: string[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 0, handled: 1, proposals: 1 } }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/9": () => ({ status: 200, body: { incident: inc, notes: [], alerts: [], playbooks: [] } }),
      "POST /api/v1/incidents/9/ai-proposal/accept": () => { posts.push("accept"); return { status: 200, body: inc }; },
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(await screen.findByRole("tab", { name: "AI proposals (1)" })).toBeInTheDocument();
    expect(await screen.findByText("AI proposes: Close")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "#9 Blocked scan from 203.0.113.5" }));
    const panel = await screen.findByRole("region", { name: "AI proposal" });
    expect(panel).toHaveTextContent("All 3 connections were blocked by the firewall.");
    expect(posts).toEqual([]);                                     // nothing happens on its own
    await userEvent.click(within(panel).getByRole("button", { name: "Accept: close as resolved" }));
    expect(posts).toEqual(["accept"]);
  });

  it("shows escalation timers on incidents and lets a SOC lead change them", async () => {
    const t = new Date(now - 20 * 60e3).toISOString();
    const base = { severity: "critical", status: "new", rule: "high_level", summary: "x", agent_name: "web01", src_ip: null,
      mitre_ids: [], alert_count: 2, first_seen: t, last_seen: t, assignee: null, resolution: null, created_by: "system",
      created_at: t, updated_at: t, closed_at: null };
    const rows = [{ ...base, id: 21, title: "Ransomware on web01", escalation_level: 1, escalated_at: t },
      { ...base, id: 22, title: "Brute force on vpn", severity: "high", escalation_level: 0, escalation_due_at: new Date(now + 40 * 60e3).toISOString() }];
    const puts: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write", "detections.manage"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: rows }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 2, handled: 0, proposals: 0 } }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/escalation": () => ({ status: 200, body: { enabled: true, critical: 15, high: 60, medium: 0, low: 0 } }),
      "PUT /api/v1/incidents/escalation": (init) => { const b = JSON.parse(String(init?.body)); puts.push(b); return { status: 200, body: b }; },
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(await screen.findByText("Escalated")).toBeInTheDocument();
    expect(screen.getByText(/Pick up within (39|40) min/)).toBeInTheDocument();
    const panel = await screen.findByRole("group", { name: "Escalation timers" });
    expect(panel).toHaveTextContent("critical 15 min, high 60 min");
    await userEvent.click(within(panel).getByText("Escalation timers"));
    const crit = within(panel).getByLabelText("Critical (minutes)");
    await userEvent.clear(crit);
    await userEvent.type(crit, "10");
    await userEvent.click(within(panel).getByRole("button", { name: "Save timers" }));
    expect(puts).toEqual([{ enabled: true, critical: 10, high: 60, medium: 0, low: 0 }]);
  });

  it("shows one issue for incidents that share a root cause, with the incidents under it", async () => {
    const t = new Date(now).toISOString();
    const base = { severity: "high", status: "new", rule: "m365_account", summary: "x", agent_name: "Microsoft 365", src_ip: null,
      mitre_ids: [], alert_count: 1, first_seen: t, last_seen: t, assignee: null, resolution: null, created_by: "system",
      created_at: t, updated_at: t, closed_at: null, cause: "m365_mfa_not_enforced" };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/incidents": () => ({ status: 200, body: calls[calls.length - 1].url.includes("cause=m365_mfa_not_enforced") ? [{ ...base, id: 31, title: "Suspicious sign-in to a@corp.example" }] : [] }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 1, handled: 0, proposals: 0, attention: 1 } }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/issues": () => ({ status: 200, body: { issues: [{ key: "m365_mfa_not_enforced", title: "Microsoft 365 does not ask for MFA", severity: "high",
        what: "No policy requires MFA.", fix: ["Require MFA for all users."], incidents: 3, risk: 55, lane: "queue", subjects: [], first_seen: t, last_seen: t }] } }),
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(await screen.findByText("Issue: Microsoft 365 does not ask for MFA")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show the 3 incidents and what to fix" }));
    expect(await screen.findByText("Require MFA for all users.")).toBeInTheDocument();
    expect(await screen.findByText(/#31 Suspicious sign-in to a@corp.example/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "← Back to the queue" }));
    expect(await screen.findByText("Issue: Microsoft 365 does not ask for MFA")).toBeInTheDocument();
  });
  it("shows FortiGate and Clear NDR activity on the Network Security page", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/network/summary": () => ({ status: 200, body: {
        hours: 24,
        devices: [
          { source: "fortigate", label: "FortiGate", configured: true, enabled: true, last_success: t, last_error: null,
            device: { hostname: "ATH-FW-01", model: "FortiGate", version: "v7.4.14" }, address: "172.16.101.2:8443", unavailable: ["anomaly"],
            snapshot: { at: t, health: { cpu: 7, memory: 41, sessions: 1532, disk: null }, ha: null,
              ssl_vpn: [{ user: "j.doe", from: "94.200.1.1", since: null, tunnel_ip: "10.212.133.5", duration: 600 }],
              ipsec: [{ name: "to-DR", peer: "94.200.2.2", up: 1, total: 2, in_bytes: 2048, out_bytes: 0 }],
              policies: [{ id: 3, name: "LAN-to-WAN", action: "accept", bytes: 5000, hits: 9, sessions: 2 }],
              denied: { sessions: 2, sources: [{ value: "185.220.101.3", count: 2 }], source_countries: [], destinations: [], services: [], policies: [] } } },
          { source: "clear_ndr", label: "Clear NDR", configured: false, enabled: false, last_success: null, last_error: null, device: null, address: null, unavailable: [] },
        ],
        totals: { fortigate: { alerts: 12, blocked: 11, critical: 0, high: 1 } },
        rules: [{ source: "fortigate", rule_id: "fgt-ips-1", description: "IPS: Port.Scan (dropped)", level: 6, count: 11, blocked: 11 }],
        talkers: [{ ip: "45.88.186.7", count: 4, blocked: 4, last: t, sources: ["fortigate"], listed_by: "Spamhaus DROP" }],
        recent: [{ id: 1, ts: t, source: "fortigate", severity: "medium", level: 6, rule_id: "fgt-ips-1", rule: "IPS: Port.Scan (dropped)",
          device: "ATH-FW-01", src_ip: "45.88.186.7", flow: "45.88.186.7 -> 172.16.101.10:443", blocked: true }],
        admin: [{ id: 9, ts: t, severity: "medium", rule_id: "fgt-config-change", rule: "FortiGate configuration changed: firewall.policy (12)",
          device: "ATH-FW-01", src_ip: "172.16.30.5", user: "admin", interface: "GUI", object: "12", change: "action[accept->deny]" }],
      } }),
    };
    window.history.pushState({}, "", "/network");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Network Security" })).toBeInTheDocument();
    expect(await screen.findByText("FortiGate: ATH-FW-01")).toBeInTheDocument();
    expect(screen.getByLabelText("Network summary")).toHaveTextContent("Network events12FortiGate 12, Clear NDR 0");
    expect(screen.getByRole("heading", { name: "Firewall (FortiGate)" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Network detection (Clear NDR)" })).not.toBeInTheDocument();
    expect(screen.getByText("Not configured (Integrations page)")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Source addresses" })).toHaveTextContent("Spamhaus DROP");
    expect(screen.getByRole("table", { name: "Latest network events" })).toHaveTextContent("Blocked");
    expect(screen.queryByText("Coming soon")).not.toBeInTheDocument();
    routes["GET /api/v1/network/events"] = () => ({ status: 200, body: {
      total: 11, distinct_sources: 4, top_sources: [{ value: "45.88.186.7", count: 4 }], top_countries: [{ value: "Netherlands", count: 11 }],
      top_users: [{ value: "postmaster", count: 6 }], top_destinations: [], directions: [{ value: "inbound", count: 11 }],
      events: [{ id: 1, ts: t, severity: "medium", rule: "IPS: Port.Scan (dropped)", direction: "inbound", src_ip: "45.88.186.7",
        src_country: "Netherlands", user: null, dst_ip: "172.16.101.10", dst_port: 443, category: null, action: "dropped", policy: 12 }],
    } });
    await userEvent.click(screen.getByRole("button", { name: /IPS: Port.Scan/ }));
    const det = await screen.findByLabelText("Detection details");
    expect(det).toHaveTextContent("11 from 4 source address(es)");
    expect(det).toHaveTextContent("Netherlands (11)");
    expect(screen.getByRole("list", { name: "Traffic" })).toHaveTextContent("#3 LAN-to-WAN4.9 KB");
    expect(screen.getByRole("table", { name: "SSL VPN sessions" })).toHaveTextContent("j.doe");
    expect(screen.getByRole("table", { name: "IPsec tunnels" })).toHaveTextContent("1 of 2 up");
    expect(screen.getByRole("table", { name: "Administrator activity" })).toHaveTextContent("action[accept->deny]");
    expect(screen.getByLabelText("Device health")).toHaveTextContent("41%");
    expect(screen.getByRole("table", { name: "Latest events of this detection" })).toHaveTextContent("172.16.101.10:443");
  });

  it("shows Microsoft 365 posture and sign-in activity on M365 Security", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/identity/summary": () => ({ status: 200, body: {
        configured: true, enabled: true, last_success: t, last_error: null, skipped: ["risk: 403 requires P2"], posture_at: t, missing: [],
        checks: [{ key: "admin_mfa", status: "fail", text: "1 administrator(s) not registered for MFA", steps: "Register MFA for these administrators now" },
          { key: "mfa_policy", status: "pass", text: "A Conditional Access policy requires MFA for all users", steps: null }],
        posture: { mfa: { users: 10, without_mfa: 1, admins: 2, admins_without_mfa: ["admin@corp.example", "Sync_DC01_1@corp.onmicrosoft.com"] }, roles: null, conditional_access: null, security_defaults: null },
        organisation_addresses: [{ address: "2.50.5.121", accounts: 40, source: "learned" }],
        analytics: { accounts_signed_in: 900, addresses_signed_in: 60, failed: 40, failed_accounts: 9, legacy_failed: 4,
          top_ips: [{ ip: "185.220.101.4", country: "DE", failed: 12, accounts_failed: 3, accounts_signed_in: 0, organisation: null }],
          top_users: [{ account: "bob@corp.example", failed: 8, failed_from: 5, signed_in_from: 1, last: t }] },
        days: 7, rules: [{ rule_id: "m365-signin-50126", description: "Microsoft 365 sign-in failed: invalid user name or password", level: 5, count: 40, addresses: 6, last: t }],
        failed_signins: { total: 40, addresses: 6, accounts: 9, top_countries: [{ value: "NL", count: 30 }], top_accounts: [{ value: "info@corp.example", count: 12 }] },
        recent: [],
        dashboard: { tiles: { attacked_accounts: 2, accounts_5_failures: 3, mfa_coverage: 90, users: 10, without_mfa: 1, risky_signins: 1, risk_detections: 0,
          flagged_successes: 1, failed: 40, accounts_signed_in: 900, admin_changes: 4 },
          trend: [{ day: "2026-12-05", failed: 30, flagged: 1 }, { day: "2026-12-06", failed: 10, flagged: 0 }],
          gaps: [{ key: "admin_mfa", status: "fail", severity: "high", text: "1 administrator(s) not registered for MFA", steps: null }] },
        activity: { state: "no_permission", message: "401" },
        mail_share: [{ id: 9, ts: t, severity: "critical", rule_id: "m365-mail-fwd-ext", rule: "Inbox rule forwards mail outside the organisation: bob@corp.example to x@evil.example", user: "bob@corp.example", src_ip: "203.0.113.9", kind: "Mailbox" }],
      } }),
      "GET /api/v1/identity/failed-signins": () => ({ status: 200, body: { days: 7, rows: [
        { id: 1, ts: t, account: "info@corp.example", src_ip: "185.220.101.4", country: "NL", city: "Amsterdam", reason: "wrong password", error_code: 50126,
          client: "Browser", app: "Office 365", mfa: "not reached (the password step failed)", success_after: false, success_after_same_address: false, organisation_address: null },
        { id: 2, ts: t, account: "bob@corp.example", src_ip: "2.50.5.121", country: "AE", city: "Dubai", reason: "locked out", error_code: 50053,
          client: "Browser", app: "Office 365", mfa: "not reached (the password step failed)", success_after: true, success_after_same_address: true, organisation_address: "40 accounts signed in from it in 30 days" },
      ] } }),
    };
    window.history.pushState({}, "", "/identity");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "M365 Security" })).toBeInTheDocument();
    const kpis = await screen.findByLabelText("M365 summary");
    expect(screen.getByText(/ActivityFeed.Read/)).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Mailbox and SharePoint alerts" })).toHaveTextContent("x@evil.example");
    expect(kpis).toHaveTextContent("Accounts under attack2");
    expect(kpis).toHaveTextContent("90%");
    expect(screen.getByLabelText("Posture gaps")).toHaveTextContent("1 administrator(s) not registered for MFA");
    expect(screen.getByRole("img", { name: "Failed and flagged sign-ins per day" })).toBeInTheDocument();
    expect(screen.getByLabelText("Top attacking countries (failed sign-ins)")).toHaveTextContent("NL30");
    const checks = await screen.findByRole("list", { name: "Posture checks" });
    expect(checks).toHaveTextContent("Fix 1 administrator(s) not registered for MFA");
    expect(screen.getByText("admin@corp.example")).toBeInTheDocument();
    expect(screen.getByText("40 from 6 address(es) for 9 account(s)")).toBeInTheDocument();
    expect(screen.getByText(/Not readable \(permission or licence\): risk/)).toBeInTheDocument();
    expect(checks).toHaveTextContent("How: Register MFA for these administrators now");
    expect(screen.getByText(/directory sync account, Entra Connect: no MFA by design/)).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Failed sign-ins" });
    expect(table).toHaveTextContent("info@corp.example");
    expect(table).toHaveTextContent("Yes, same address");
    expect(table).toHaveTextContent("2.50.5.121 (organisation)");
    expect(screen.getByRole("link", { name: "Export CSV" })).toHaveAttribute("href", "/api/v1/identity/failed-signins?days=7&format=csv");
    await userEvent.type(screen.getByLabelText("Filter"), "locked");
    expect(table).not.toHaveTextContent("info@corp.example");
    expect(screen.getByLabelText("Sign-in analytics")).toHaveTextContent("900");
    await userEvent.click(within(screen.getByRole("table", { name: "Top users" })).getByText("bob@corp.example"));
    expect(screen.getByLabelText("Filter")).toHaveValue("bob@corp.example");
  });

  it("shows exploited CVEs first on Vulnerabilities and expands hosts", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/vulnerabilities/summary": () => ({ status: 200, body: {
        status: { last_success: t, last_attempt: t, last_error: null, rows: 3 },
        tiles: { cves: 2, critical: 1, high: 1, exploited: 1, ransomware: 1, hosts_affected: 2, hosts_with_exploited: 2, hosts_scanned: 2, wazuh_agents: 25, findings: 3 },
        cves: [
          { cve: "CVE-2024-3094", severity: "critical", score: 10, hosts: 2, packages: ["xz-utils"], published: null, description: "xz backdoor", reference: null, exploited: true, ransomware: true, kev_added: "2024-04-01", kev_due: "2024-04-22" },
          { cve: "CVE-2025-2222", severity: "high", score: 7.5, hosts: 1, packages: ["curl"], published: null, description: null, reference: null, exploited: false, ransomware: false, kev_added: null, kev_due: null }],
        hosts: [{ host: "srv-web", os: "Ubuntu 24.04", critical: 1, high: 1, medium: 0, low: 0, exploited: 1, total: 2 }] } }),
      "GET /api/v1/vulnerabilities/cve/CVE-2024-3094": () => ({ status: 200, body: { hosts: [{ host: "srv-db", os: "Ubuntu", package: "xz-utils", version: "5.6.0", detected_at: t }] } }),
    };
    window.history.pushState({}, "", "/vulnerabilities");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Vulnerabilities" })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Vulnerabilities by CVE" });
    expect(table).toHaveTextContent("CVE-2024-3094");
    expect(table).not.toHaveTextContent("CVE-2025-2222");
    await userEvent.click(within(table).getByText("CVE-2024-3094"));
    expect(await screen.findByRole("table", { name: "Hosts with CVE-2024-3094" })).toHaveTextContent("srv-db");
    expect(screen.getByLabelText("Vulnerability summary")).toHaveTextContent("used by ransomware");
  });

  it("renders the printable dark web report for one account", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/identity/exposure": () => ({ status: 200, body: { checked: 1, exposed: 0, accounts: [] } }),
      "GET /api/v1/darkweb/detail": () => ({ status: 200, body: { tiles: { for_sale: 0, leaks: 0 }, own_domains: ["corp.example"], domains: [], domain_events: [],
        infections: [{ id: 1, account: "itsupport@corp.example", severity: "medium", infected_at: "2024-10-29T19:25:47Z", age_days: 770, machine: "DELL", os: "Windows 11 Pro",
          malware_path: "C:\\Temp\\AB1.exe", antivirus: [], ip: null, corporate_logins: 0, personal_logins: 7, top_logins: [], m365_active: true, m365_last_signin: t, failed_signins_30d: 2, site: "", site_host: "" },
          { id: 2, account: "other@corp.example", severity: "high", infected_at: t, age_days: 1, machine: "PC", os: null, malware_path: null, antivirus: [], ip: null,
            corporate_logins: 1, personal_logins: 1, top_logins: [], m365_active: false, m365_last_signin: null, failed_signins_30d: 0, site: "", site_host: "" }] } }),
    };
    window.history.pushState({}, "", "/darkweb/report?account=itsupport%40corp.example");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Detailed findings" })).toBeInTheDocument();
    expect(screen.getAllByText("itsupport@corp.example").length).toBeGreaterThan(0);
    expect(screen.queryByText("other@corp.example")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Print / save as PDF" })).toBeInTheDocument();
  });

  it("renders the security posture report with areas and priorities", async () => {
    const t = new Date(now).toISOString();
    const item = { kind: "finding", code: "VU-01", severity: "critical", title: "Actively exploited CVE-2024-3094 on 2 host(s)", subject: "CVE-2024-3094", steps: "Patch the package. Isolate the service.", seen: t, impact: "Exploited today.", area: "vulns", area_title: "Vulnerabilities and patching" };
    const area = (key: string, title: string, monitored: boolean, items: unknown[]) => ({ key, title, weight: 15, monitored, sources: monitored ? ["wazuh_vulns"] : [], score: monitored ? 67 : null, grade: monitored ? "C" : null,
      counts: { critical: items.length, high: 0, medium: 0, low: 0 }, incidents: 0, impact: `${title} impact`, items, more: 0 });
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/reports/posture": () => ({ status: 200, body: {
        generated_at: t, organisation: ["corp.example"], overall: { score: 53, grade: "D", label: "Weak" }, totals: { critical: 1, high: 0, medium: 0, low: 0 }, open_incidents: 0,
        areas: [area("vulns", "Vulnerabilities and patching", true, [item]), area("network", "Network and firewall", false, [])], priorities: [item],
        monitoring: { alerts_30d: 1200, incidents_opened_30d: 3, incidents_closed_30d: 2, mean_hours_to_close: 5.5, agents: { wazuh: 25 }, areas_monitored: 1, areas: 2 },
        method: { text: "Each open finding counts." }, soc: ["Attacks happen at night."] } }),
    };
    window.history.pushState({}, "", "/report/posture");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "What to fix first" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Rating by area" })).toHaveTextContent("not monitored");
    expect(screen.getAllByText("Actively exploited CVE-2024-3094 on 2 host(s)").length).toBe(2);
    expect(screen.getByText("Why regular SOC monitoring matters")).toBeInTheDocument();
  });

  it("lists reports and exports by group with options, readiness and last generated", async () => {
    const t = new Date(now - 2 * 3600e3).toISOString();
    const entry = (key: string, group: string, format: string, title: string, href: string, extra: object = {}) =>
      ({ key, group, format, title, description: `${title} description`, href, permission: "incidents.read", available: true, ready: true, note: null, last: null, ...extra });
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "reports.read"] } }),
      "GET /api/v1/reports": () => ({ status: 200, body: {
        scope: "own",
        reports: [
          entry("posture", "Executive", "pdf", "Security posture report", "/report/posture", { last: { at: t, by: "jdoe" } }),
          entry("activity", "Executive", "pdf", "SOC activity report", "/report/activity", { options: { days: [7, 30, 90] } }),
          entry("incidents_csv", "Operations", "csv", "Incidents", "/api/v1/reports/incidents.csv", { options: { days: [7, 30, 90, 365], status: ["all", "open", "closed"] } }),
          entry("failed_signins_csv", "Identity", "csv", "Failed Microsoft 365 sign-ins", "/api/v1/identity/failed-signins?format=csv",
            { ready: false, note: "Microsoft 365 is not connected", options: { days: [7, 14, 30] } }),
          entry("vulnerabilities_csv", "Exposure", "csv", "Vulnerabilities", "/api/v1/vulnerabilities/export.csv", { available: false, ready: false }),
        ],
        recent: [{ ts: t, actor: "jdoe", action: "report.posture", object_id: "posture", details: { score: 61 } }],
      } }),
    };
    window.history.pushState({}, "", "/reports");
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    expect(screen.queryByText("Coming soon")).not.toBeInTheDocument();
    const posture = screen.getByRole("article", { name: "Security posture report" });
    expect(posture).toHaveTextContent("Last generated 2 h ago by jdoe");
    expect(within(posture).getByRole("link", { name: "Open report" })).toHaveAttribute("href", "/report/posture");
    const activity = screen.getByRole("article", { name: "SOC activity report" });
    expect(within(activity).getByRole("link", { name: "Open report" })).toHaveAttribute("href", "/report/activity?days=30");
    await user.selectOptions(within(activity).getByLabelText("Period"), "7");
    expect(within(activity).getByRole("link", { name: "Open report" })).toHaveAttribute("href", "/report/activity?days=7");
    const inc = screen.getByRole("article", { name: "Incidents" });
    await user.selectOptions(within(inc).getByLabelText("Incidents"), "open");
    expect(within(inc).getByRole("link", { name: "Download CSV" })).toHaveAttribute("href", "/api/v1/reports/incidents.csv?days=30&status=open");
    const m365 = screen.getByRole("article", { name: "Failed Microsoft 365 sign-ins" });
    expect(m365).toHaveTextContent("Microsoft 365 is not connected");
    expect(within(m365).queryByRole("link")).not.toBeInTheDocument();
    expect(screen.queryByRole("article", { name: "Vulnerabilities" })).not.toBeInTheDocument();
    expect(screen.getByText("1 more report(s) need a role you do not have.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Your recent reports" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Recent report activity" })).toHaveTextContent("Security posture report (score 61)");
  });

  it("renders the SOC activity report for the chosen period", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/reports/activity": () => ({ status: 200, body: {
        generated_at: t, days: 7, since: new Date(now - 7 * 86400e3).toISOString(), until: t, organisation: ["corp.example"],
        totals: { alerts: 1500, opened: 3, closed: 2, open_now: 2, opened_still_open: 1, handled_auto: 0, false_positive: 1, mean_hours_to_close: 18, median_hours_to_close: 18, truncated: false },
        severity: { critical: 1, high: 1, medium: 1, low: 0 }, verdicts: { confirmed: 1, none: 2 },
        rules: [{ code: "ID-01", title: "Password spraying against alice", count: 2 }],
        assets: [{ name: "alice@corp.example", count: 2 }], addresses: [{ name: "203.0.113.9", count: 1 }], mitre: [],
        daily: Array.from({ length: 8 }, (_, i) => ({ day: new Date(now - (7 - i) * 86400e3).toISOString().slice(0, 10), opened: i % 2, closed: 0 })),
        incidents: [{ id: 4, code: "ID-01", title: "Password spraying against alice", severity: "critical", status: "new", verdict: "confirmed", subject: "alice@corp.example", created_at: t, closed_at: null, resolution: null }],
        more: 0,
      } }),
      "GET /api/v1/reports/ai-summary": () => ({ status: 200, body: { id: 3, status: "ok", created_at: t, finished_at: t, model: "qwen3:30b", trigger: "auto", username: "system", error: null,
        summary: { summary: "A quiet week with one confirmed password-spraying attack.", highlights: ["3 incidents opened"], recommendations: ["Enforce MFA for alice"] } } }),
    };
    window.history.pushState({}, "", "/report/activity?days=7");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Summary" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Executive summary" })).toBeInTheDocument();
    expect(screen.getByText("A quiet week with one confirmed password-spraying attack.")).toBeInTheDocument();
    expect(screen.getByText("Enforce MFA for alice")).toBeInTheDocument();
    expect(calls.some((c) => c.url === "/api/v1/reports/ai-summary?report=activity&days=7")).toBe(true);
    expect(calls.some((c) => c.url === "/api/v1/reports/activity?days=7")).toBe(true);
    expect(screen.getByRole("table", { name: "Top detections" })).toHaveTextContent("ID-01");
    expect(screen.getByRole("table", { name: "Verdicts" })).toHaveTextContent("Confirmed malicious");
    expect(screen.getByText("Top ATT&CK techniques: none in this period.")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Incidents in the period" })).toHaveTextContent("Password spraying against alice");
    expect(screen.getByRole("img", { name: "Incidents opened and resolved per day" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Print / save as PDF" })).toBeInTheDocument();
  });

  it("lists exposed accounts on Dark Web Monitoring", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read", "connectors.manage"] } }),
      "GET /api/v1/identity/exposure": () => ({ status: 200, body: { checked: 40, exposed: 1, last_check: t, sources: ["XposedOrNot (free breach check)"], accounts: [
          { account: "carol@corp.example", severity: "high", first_seen: t, checked_at: t, latest: "2021", sources: ["xposedornot"],
            breaches: [{ name: "ExampleLeak", date: "2021", data: "Email addresses;Passwords", password_risk: "plaintext" }] }] } }),
    };
    routes["GET /api/v1/darkweb/detail"] = () => ({ status: 200, body: {
      tiles: { stolen_credentials: 2, accounts: 1, important: 1, for_sale: 1, leaks: 0, mentions: 0, latest_infection: t, machines: 1 },
      accounts: [{ account: "dana@corp.example", subject: "dana@corp.example", severity: "critical", sites: ["portal.corp.example"], categories: ["own"], latest: t, machines: ["DESKTOP-1"], count: 1 }],
      domains: [{ domain: "corp.example", employees: 3, users: 117, third_parties: 4, last_employee: t, last_user: t, employee_urls: [{ url: "https://portal.corp.example/login", count: 2 }],
        user_urls: [], families: [{ name: "Lumma", count: 2 }], employee_passwords: { total: 3, too_weak: 1, weak: 0, medium: 0, strong: 2 }, antivirus: [], checked_at: t }],
      own_domains: ["corp.example"], imports: [],
      progress: [{ name: "hudsonrock", domains: ["corp.example"], addresses: 40, checked: 12, waiting: 28, checked_24h: 12, per_day: 1000, days_to_finish: 1, failed_signin_accounts: 3, last_check: t, enabled: true }],
      infections: [{ id: 9, kind: "stealer_log", account: "itsupport@corp.example", site: "", site_host: "", category: "own", severity: "medium", infected_at: "2024-10-29T19:25:47Z",
        machine: "DELL", ip: "2.49.***.**", venue: null, status: "email check", password_included: false, age_days: 770, os: "Windows 11 Pro", malware_path: "C:\\Users\\DELL\\AppData\\Local\\Temp\\AB1.exe",
        antivirus: ["Windows Defender"], corporate_logins: 0, personal_logins: 7, top_logins: ["i********@corp.example"], top_passwords: ["N**********0"],
        m365_last_signin: t, m365_active: true, failed_signins_30d: 2 }] } });
    window.history.pushState({}, "", "/darkweb");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Dark Web Monitoring" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Infostealer summary corp.example")).toHaveTextContent("Employee logins stolen3");
    expect(await screen.findByRole("table", { name: "Stolen logins by account" })).toHaveTextContent("dana@corp.example");
    expect(screen.getByLabelText("Import a report")).toBeInTheDocument();
    expect(screen.getByLabelText("Lookup progress")).toHaveTextContent("checked 12 of 40");
    const comp = screen.getByRole("table", { name: "Compromised accounts" });
    expect(comp).toHaveTextContent("itsupport@corp.example");
    expect(comp).toHaveTextContent("770 d");
    expect(screen.getByRole("table", { name: "Affected URLs corp.example" })).toHaveTextContent("https://portal.corp.example/login");
    const exposed = await screen.findByRole("table", { name: "Exposed accounts" });
    expect(exposed).toHaveTextContent("carol@corp.example");
    await userEvent.click(within(exposed).getByText("carol@corp.example"));
    expect(exposed).toHaveTextContent("exposed, in clear text");
    expect(within(screen.getByRole("navigation")).getByRole("link", { name: /Dark Web Monitoring/ })).toBeInTheDocument();
  });

  it("lists the asset register and opens one computer with everything known about it", async () => {
    const t = new Date(now).toISOString();
    const pc = { name: "pc-01", kind: "workstation", os: "Windows 11 Pro", ips: ["10.0.0.6"], last_user: "CORP\\jdoe",
      agents: { sentinelone: { status: "active", version: "25.1", last_seen: t, stale: false, mode: "detect", state: null, infected: false, groups: ["Default site"] } },
      ad: { enabled: true, last_logon: t, is_dc: false, dns: "pc-01.corp.example" }, last_seen: t, open_incidents: 1, alerts_7d: 4,
      vulns: { critical: 2, high: 1, exploited: 1, total: 9 }, gaps: ["No Wazuh agent"] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/endpoints/assets": () => ({ status: 200, body: {
        generated_at: t, sources: { wazuh: true, sentinelone: true, ad: true },
        tiles: { assets: 2, servers: 0, domain_controllers: 0, workstations: 1, unknown: 1, unknown_quiet: 3, unknown_min_alerts: 10, with_gaps: 1, with_open_incidents: 1 },
        assets: [pc, { ...pc, name: "10.0.0.99", kind: "unknown device", os: null, ips: ["10.0.0.99"], last_user: null, agents: {}, ad: null, open_incidents: 0,
          vulns: { critical: 0, high: 0, exploited: 0, total: 0 }, gaps: [] }] } }),
      "GET /api/v1/endpoints/assets/pc-01": () => ({ status: 200, body: {
        asset: pc, generated_at: t, backup: null,
        incidents: [{ id: 12, code: "NET-02", severity: "high", title: "10.0.0.6 reached a malicious site", status: "new", verdict: "likely", lane: "alert", handled_auto: false, last_seen: t, alerts: 3 }],
        alerts: [{ source: "fortigate", rule_id: "fgt-web-26", rule: "Blocked malicious site", level: 8, count: 4, last: t }],
        vulnerabilities: [{ cve: "CVE-2026-0001", severity: "critical", score: 9.8, package: "openssl", version: "3.0", exploited: true, ransomware: false, fix_by: null }] } }),
    };
    window.history.pushState({}, "", "/assets");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Assets" })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Asset register" });
    expect(table).toHaveTextContent("No Wazuh agent");
    expect(table).not.toHaveTextContent("10.0.0.99");
    const user = userEvent.setup();
    await user.click(screen.getByRole("tab", { name: "Unknown devices (1)" }));
    expect(screen.getByRole("table", { name: "Asset register" })).toHaveTextContent("10.0.0.99");
    expect(screen.getByText(/3 quieter addresses are left out/)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Computers (1)" }));
    await user.click(within(screen.getByRole("table", { name: "Asset register" })).getByRole("button", { name: "pc-01" }));
    expect(await screen.findByRole("heading", { name: "pc-01" })).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Incidents on this asset" })).toHaveTextContent("#12 10.0.0.6 reached a malicious site");
    expect(screen.getByRole("table", { name: "Protection" })).toHaveTextContent("mode detect");
    expect(screen.getByRole("table", { name: "Vulnerabilities on this asset" })).toHaveTextContent("CVE-2026-0001");
    expect(screen.getByLabelText("Coverage gaps")).toHaveTextContent("No Wazuh agent");
  });

  it("shows SentinelOne activity, agents, AD coverage and attention items on Endpoint Security", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/endpoints/summary": () => ({ status: 200, body: {
        days: 30, threats: [],
        tiles: { hosts: 3, agents: 4, active: 4, offline: 1, outdated: 1, edr_coverage: 50, edr_coverage_basis: "ad" },
        breakdown: { sentinelone: { os: [{ value: "Windows 11 Pro", count: 2 }], groups: [{ value: "Default site / Default Group", count: 2 }], versions: [{ value: "25.1.4.434", count: 1 }, { value: "25.1.3.334", count: 1 }] } },
        attention: [{ kind: "duplicate", source: "sentinelone", name: "TSH-DT232", ip: "172.16.10.5", last_seen: t, detail: "2 agents share this host name" }],
        ad: { assessed_at: t, computers: 4, active: 2, active_days: 30, with_sentinelone: 1, with_wazuh: 1, sentinelone_not_in_ad: 0,
          missing_sentinelone: [{ name: "pc-03", dns: "pc-03.corp.example", os: "Windows 11 Pro", last_logon: t }], missing_wazuh: [] },
        coverage: { both: 1, wazuh_only: ["srv-db"], sentinelone_only: [] },
        open_incidents: [{ id: 7, code: "EP-05", severity: "high", title: "SentinelOne: pup.exe on WS-9", status: "new", subject: "WS-9", last_seen: t, alerts: 1 }],
        top_alerts: [{ source: "sentinelone", rule_id: "s1-pua", rule: "SentinelOne: pup.exe", host: "WS-9", level: 8, count: 1, last: t }],
        missing_edr: [{ name: "pc-03", os: "Windows 11 Pro", seen: t, why: "Active Directory logon" }],
        sysmon: { checked_at: t, error: null, started: true, counts: { ok: 1, not_collected: 0, missing: 1, unknown: 0 },
          computers: [{ name: "PC-01", ip: null, os: "Windows 11", state: "ok", detail: "x", last_event: t }, { name: "PC-07", ip: null, os: "Windows 10", state: "missing", detail: "x", last_event: null }] },
        connectors: [
          { source: "wazuh", label: "Wazuh", state: "connected", problem: null, configured: true, enabled: true, last_success: t, last_attempt: t, agents: 2, active: 2, stale: 0, outdated: 0, latest_version: "Wazuh v4.14.1", agents_updated: t, threats: null, threats_last_pass: null, new_last_pass: null, console: null },
          { source: "sentinelone", label: "SentinelOne", state: "connected", problem: null, configured: true, enabled: true, last_success: t, last_attempt: t, agents: 2, active: 2, stale: 0, outdated: 1, latest_version: "25.1.4.434", agents_updated: t, threats: 0, threats_last_pass: 0, new_last_pass: 0, console: "https://x.sentinelone.net",
            reported: { at: t, threats_30d: 0, threats_365d: 0, threats_all: 0, unresolved: 0, star_30d: null, star_error: "403" } }],
        agents: [
          { source: "wazuh", name: "srv-db", ip: "172.16.30.5", os: "Ubuntu 24.04", status: "active", version: "4.14.1", groups: ["default"], last_seen: t, stale: false },
          { source: "sentinelone", name: "PC-01", ip: "172.16.40.9", os: "Windows 11", status: "active", version: "25.1.3.334", groups: ["Default site"], last_seen: t, stale: false, outdated: true }],
      } }),
    };
    window.history.pushState({}, "", "/endpoints");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Endpoint Security" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Endpoint summary")).toHaveTextContent("50%");
    const cards = screen.getByLabelText("Endpoint connectors");
    expect(cards).toHaveTextContent("Console reports (every status): 0 threats in 30 days, 0 in a year, 0 ever, 0 unresolved");
    expect(cards).toHaveTextContent("not readable with this token (403)");
    expect(screen.getByLabelText("Agent version")).toHaveTextContent("25.1.3.334");
    expect(screen.getByText(/Without SentinelOne \(1\)/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Export CSV" })[0]).toHaveAttribute("href", "/api/v1/endpoints/ad-gaps.csv?agent=sentinelone");
    expect(screen.getByRole("table", { name: "Needs attention" })).toHaveTextContent("TSH-DT232");
    expect(screen.getByRole("table", { name: "Open endpoint incidents" })).toHaveTextContent("SentinelOne: pup.exe on WS-9");
    expect(screen.getByRole("table", { name: "Without SentinelOne" })).toHaveTextContent("pc-03");
    expect(screen.getByRole("table", { name: "Top endpoint detections" })).toHaveTextContent("WS-9");
    await userEvent.selectOptions(screen.getByLabelText("Source"), "sentinelone");
    const agents = screen.getByRole("table", { name: "Agents" });
    expect(agents).toHaveTextContent("PC-01");
    expect(agents).toHaveTextContent("(older)");
    expect(agents).not.toHaveTextContent("srv-db");
    const sm = screen.getByRole("region", { name: "Sysmon coverage" });
    expect(sm).toHaveTextContent("1 of 2 Windows computer(s) run Sysmon and Wazuh collects it; 1 without Sysmon.");
    expect(within(sm).getAllByRole("row")[1]).toHaveTextContent("PC-07Not running");
  });

  it("lists threats and findings on Alerts and opens a threat with its evidence", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 21, title: "Account under attack has no MFA: bob@corp.example - 3 failed sign-ins from 3 addresses in 3 countries (24 h)",
      severity: "high", status: "new", rule: "m365_account", code: "ID-01", subject: "bob@corp.example", summary: "Correlation (24 hours, one account): 3 failed sign-ins.",
      agent_name: "Microsoft 365", src_ip: null, mitre_ids: [], alert_count: 3, first_seen: t, last_seen: t, assignee: null, resolution: null,
      created_by: "system", created_at: t, updated_at: t, closed_at: null };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/alerts/queue": () => ({ status: 200, body: {
        counts: { critical: 0, high: 1, medium: 0, low: 0 }, categories: ["Active Directory", "Endpoint", "Identity", "Network"],
        threats: [{ id: 21, code: "ID-01", severity: "high", category: "Identity", source: "Microsoft 365", subject: "bob@corp.example",
          title: inc.title, status: "new", owner: null, alerts: 3, first_seen: t, last_seen: t }],
        findings: [{ code: "PS-01", severity: "high", category: "Identity", source: "Microsoft 365", subject: "tenant",
          title: "No enabled Conditional Access policy requires MFA for all users", steps: "Create the policy from the template", seen: t, link: "/identity" }],
        alerts: [],
      } }),
      "GET /api/v1/incidents/21": () => ({ status: 200, body: { incident: inc, alerts: [], notes: [], playbooks: [],
        about: { code: "ID-01", name: "Microsoft 365 account under attack", about: "Somebody is trying passwords.", steps: ["Check MFA."] },
        facts: { first: t, last: t, hosts: [], addresses: ["45.9.20.1", "45.9.20.2", "45.9.20.3"], countries: ["BR", "US", "FR"], rules: [] } } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/ai/status": () => ({ status: 200, body: { enabled: false, available: false, models: [], detail: null } }),
    };
    window.history.pushState({}, "", "/soc");
    render(<App />);
    expect(await screen.findByLabelText("Open threats")).toHaveTextContent("1 high");
    const threats = await screen.findByRole("table", { name: "Threats" });
    expect(threats).toHaveTextContent("ID-01");
    expect(threats).toHaveTextContent("bob@corp.example");
    await userEvent.click(screen.getByRole("tab", { name: /Findings/ }));
    const findings = screen.getByRole("table", { name: "Findings" });
    await userEvent.click(within(findings).getByText("PS-01"));
    expect(findings).toHaveTextContent("How to fix: Create the policy from the template");
    await userEvent.click(screen.getByRole("tab", { name: /Threats/ }));
    await userEvent.click(within(screen.getByRole("table", { name: "Threats" })).getByText(/Account under attack/));
    const ev = await screen.findByLabelText("Evidence");
    expect(ev).toHaveTextContent("Check MFA.");
    expect(ev).toHaveTextContent("45.9.20.3");
    expect(screen.getByLabelText("About this rule")).toHaveTextContent("About ID-01: Microsoft 365 account under attack");
  });

  it("asks the local model for an incident summary, labelled as AI", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 8, title: "Password spraying from 203.0.113.7", severity: "high", status: "new", rule: "password_spray",
      summary: "3 hosts.", agent_name: null, src_ip: "203.0.113.7", mitre_ids: [], alert_count: 3,
      first_seen: t, last_seen: t, assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null };
    let latest: unknown = null;
    const done = { id: 1, created_at: t, finished_at: t, username: "jdoe", purpose: "incident_summary", object_type: "incident",
      object_id: "8", status: "ok", model: "qwen3:30b", response: "What happened\nSSH password spraying.", error: null,
      prompt_tokens: 900, completion_tokens: 80, duration_ms: 42000 };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/8": () => ({ status: 200, body: { incident: inc, notes: [], alerts: [] } }),
      "GET /api/v1/ai/status": () => ({ status: 200, body: { enabled: true, available: true, models: ["qwen3:30b"], detail: null } }),
      "GET /api/v1/incidents/8/ai-summary": () => ({ status: 200, body: latest }),
      "POST /api/v1/incidents/8/ai-summary": () => { latest = done; return { status: 202, body: done }; },
    };
    window.history.pushState({}, "", "/incidents?id=8");
    render(<App />);
    const ai = await screen.findByRole("region", { name: "AI summary" });
    expect(ai).toHaveTextContent("verify before acting");
    await userEvent.click(await screen.findByRole("button", { name: "Summarise with local AI" }));
    expect(await screen.findByText(/SSH password spraying/)).toBeInTheDocument();
    expect(ai).toHaveTextContent("qwen3:30b");
    expect(screen.getByRole("button", { name: "Summarise again" })).toBeEnabled();
  });

  it("hides the AI summary when AI is switched off", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 9, title: "x", severity: "high", status: "new", rule: "spread", summary: "", agent_name: "a", src_ip: null,
      mitre_ids: [], alert_count: 1, first_seen: t, last_seen: t, assignee: null, resolution: null, created_by: "system",
      created_at: t, updated_at: t, closed_at: null };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/9": () => ({ status: 200, body: { incident: inc, notes: [], alerts: [] } }),
      "GET /api/v1/ai/status": () => ({ status: 200, body: { enabled: false, available: false, models: [], detail: "AI is switched off" } }),
      "GET /api/v1/incidents/9/ai-summary": () => ({ status: 200, body: null }),
    };
    window.history.pushState({}, "", "/incidents?id=9");
    render(<App />);
    await screen.findByRole("region", { name: "Incident detail" });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("region", { name: "AI summary" })).toBeNull();
  });

  it("asks the AI analyst a question and shows its sources", async () => {
    const t = new Date(now).toISOString();
    let rows: unknown[] = [];
    const posted: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/ai/status": () => ({ status: 200, body: { enabled: true, available: true, models: ["qwen3:30b"], embed_model: "qwen3-embedding:0.6b", detail: null } }),
      "GET /api/v1/ai/ask": () => ({ status: 200, body: rows }),
      "POST /api/v1/ai/ask": (init) => {
        posted.push(JSON.parse(String(init?.body)));
        rows = [{ id: 3, created_at: t, finished_at: t, username: "jdoe", purpose: "knowledge_question", object_type: null, object_id: null,
          status: "ok", model: "qwen3:30b", response: "We blocked the range on the FortiGate.\n\nSources: incident #1", error: null,
          prompt_tokens: 1, completion_tokens: 1, duration_ms: 1, question: "Password spraying before?", refs: [{ source: "incident", ref: "1", title: "x", label: "incident #1", score: 0.8 },
            { source: "query", ref: "incident_counts", title: "q", label: "query: incident_counts (days=7, group_by=severity)", score: 1, rows: 3 }] }];
        return { status: 202, body: rows[0] };
      },
    };
    window.history.pushState({}, "", "/ai");
    render(<App />);
    await userEvent.type(await screen.findByLabelText("Question"), "Password spraying before?");
    await userEvent.click(screen.getByRole("button", { name: "Ask" }));
    expect(posted).toEqual([{ question: "Password spraying before?" }]);
    const list = await screen.findByRole("list", { name: "Questions" });
    expect(list).toHaveTextContent("blocked the range");
    expect(list).toHaveTextContent("material given: incident #1");
    expect(list).not.toHaveTextContent("material given: incident #1; query");
    expect(list).toHaveTextContent("Live data used (1 read-only query)");
    expect(screen.getByRole("list", { name: "Live data queries", hidden: true })).toHaveTextContent("incident_counts (days=7, group_by=severity) · 3 rows");
  });

  it("switches between the command, glass and classic looks and remembers it", async () => {
    localStorage.removeItem("cs-theme");
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/ai/status": () => ({ status: 200, body: { enabled: false, available: false, models: [], embed_model: null, detail: "off" } }),
      "GET /api/v1/ai/ask": () => ({ status: 200, body: [] }),
    };
    window.history.pushState({}, "", "/ai");
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Glass look" }));   // command is the default
    expect(document.documentElement.dataset.theme).toBe("glass");
    expect(localStorage.getItem("cs-theme")).toBe("glass");
    await userEvent.click(screen.getByRole("button", { name: "Classic look" }));
    expect(document.documentElement.dataset.theme).toBe("classic");
    await userEvent.click(screen.getByRole("button", { name: "Command look" }));
    expect(document.documentElement.dataset.theme).toBe("command");
    expect(localStorage.getItem("cs-theme")).toBe("command");
    localStorage.removeItem("cs-theme");
  });

  it("shows the AI administration page with external providers off", async () => {
    const approved: number[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "ai.providers.manage"] } }),
      "GET /api/v1/ai/admin": () => ({ status: 200, body: {
        status: { enabled: true, available: true, models: ["qwen3:30b"], embed_model: "qwen3-embedding:0.6b", detail: null },
        settings: { chat_model: "qwen3:30b", embed_model: "qwen3-embedding:0.6b", auto_summary: true, timeout_seconds: 300, external_providers: "off" },
        knowledge: { incident: { label: "Past incident", documents: 4, chunks: 4, updated: null }, kev: { label: "Known exploited vulnerability", documents: 900, chunks: 900, updated: null }, runbook: { label: "Runbook", documents: 0, chunks: 0, updated: null } },
        usage_24h: [{ purpose: "incident_summary", trigger: "auto", status: "ok", count: 7, avg_seconds: 41.2 }],
        coverage: { open: 33, judged: 33, scored_current: 30, scored_ever: 33, summarised: 33, proposals_pending: 4, raised_by_ai: 2 },
        proposals_30d: { made: 10, accepted: 6, rejected: 2 },
        errors: [{ id: 5, created_at: new Date(now).toISOString(), purpose: "incident_risk", object_id: "12",
          error: "The model did not return a usable summary: the answer was cut off at the 400-token limit; try again", completion_tokens: 400, seconds: 70 }] } }),
      "GET /api/v1/ai/knowledge/docs": () => ({ status: 200, body: { drafting: 0, docs: [{ id: 4, title: "Rootkit on web servers (AI draft)", body: "When to use\nRootkit alerts.",
        created_by: "system", updated_at: new Date(now).toISOString(), status: "draft", origin: "ai", source_incidents: [3, 5, 9], approved_by: null, approved_at: null }] } }),
      "POST /api/v1/ai/knowledge/docs/4/approve": () => { approved.push(4); return { status: 200, body: {} }; },
    };
    window.history.pushState({}, "", "/admin/ai");
    render(<App />);
    expect(await screen.findByRole("region", { name: "External providers" })).toHaveTextContent("No data leaves this deployment");
    expect(await screen.findByRole("table", { name: "Knowledge sources" })).toHaveTextContent("Known exploited vulnerability");
    expect(screen.getByRole("table", { name: "AI usage" })).toHaveTextContent("41.2 s");
    expect(screen.getByRole("table", { name: "AI coverage of open incidents" })).toHaveTextContent("30 of 33 judged (91%)");
    expect(screen.getByRole("region", { name: "AI coverage" })).toHaveTextContent("people accepted 6 and rejected 2 (75% accepted)");
    expect(screen.getByText(/cut off at the 400-token limit/)).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "Runbook list" });
    expect(list).toHaveTextContent("AI-generated, unverified");
    expect(list).toHaveTextContent("From incidents #3, #5, #9");
    await userEvent.click(screen.getByRole("button", { name: "Approve" }));
    expect(approved).toEqual([4]);
    await userEvent.click(screen.getByRole("button", { name: "Add runbook" }));
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("manages integrations: switch, credentials never shown back, test connection", async () => {
    const puts: { url: string; body: unknown }[] = [];
    const F = { required: true, help: "", min: null, max: null, default: null, options: [] };
    const wazuh = {
      name: "wazuh", template: "wazuh", label: "Wazuh", category: "Endpoint and logs", about: "Alerts from Wazuh.", available: true,
      removable: false, planned: null, notes: [], egress: [], lookups: [], feed: false,
      fields: [
        { ...F, key: "indexer_user", label: "Indexer user", secret: false, kind: "text", vault: true },
        { ...F, key: "indexer_password", label: "Indexer password", secret: true, kind: "password", vault: true },
        { ...F, key: "min_level", label: "Minimum rule level", secret: false, kind: "int", vault: false, required: false, min: 3, max: 15 },
      ],
      enabled: true, settings: { min_level: 5 }, secrets_set: ["indexer_password", "indexer_user"],
      secret_updated_at: null, secret_updated_by: "deployment", test_requested_at: null,
      test_result: { ok: true, message: "Indexer and API reachable", at: new Date(now).toISOString(), requested_at: new Date(now).toISOString() },
      status: { last_success: new Date(now).toISOString(), last_attempt: null, last_error: null },
    };
    const vt = {
      ...wazuh, name: "virustotal", template: "virustotal", label: "VirusTotal", category: "Threat intelligence", removable: true,
      fields: [{ ...F, key: "api_key", label: "API key", secret: true, kind: "password", vault: true }], settings: {},
      secrets_set: ["api_key"], secret_updated_by: "admin", test_result: null, lookups: ["ip"],
      egress: [{ host: "www.virustotal.com", status: "pending" }], status: { last_success: null, last_attempt: null, last_error: null, lookups_24h: 0 },
    };
    const templates = [
      { name: "abuseipdb", label: "AbuseIPDB", category: "Threat intelligence", about: "Abuse reports.", available: true, planned: null,
        hosts: ["api.abuseipdb.com"], notes: [], lookups: ["ip"], feed: true, added: false,
        fields: [{ ...F, key: "api_key", label: "AbuseIPDB API key", secret: true, kind: "password", vault: true },
          { ...F, key: "per_day", label: "Lookups per day", secret: false, kind: "int", vault: false, required: false, default: 1000 }] },
      { name: "fortigate", label: "FortiGate", category: "Network", about: "Firewall events.", available: false, planned: "later",
        hosts: [], notes: [], fields: [], lookups: [], feed: false, added: false },
    ];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: ["dashboard.read", "connectors.manage"] } }),
      "GET /api/v1/integrations": () => ({ status: 200, body: { integrations: [wazuh, vt], templates } }),
      "PUT /api/v1/integrations/wazuh/enabled": (init) => { puts.push({ url: "enabled", body: JSON.parse(String(init?.body)) }); return { status: 200, body: {} }; },
      "PUT /api/v1/integrations/wazuh/credentials": (init) => { puts.push({ url: "credentials", body: JSON.parse(String(init?.body)) }); return { status: 200, body: {} }; },
      "POST /api/v1/integrations/wazuh/test": () => { puts.push({ url: "test", body: null }); return { status: 202, body: {} }; },
      "POST /api/v1/integrations": (init) => { puts.push({ url: "add", body: JSON.parse(String(init?.body)) }); return { status: 201, body: {} }; },
      "DELETE /api/v1/integrations/virustotal": () => { puts.push({ url: "remove", body: null }); return { status: 200, body: {} }; },
      "GET /api/v1/integrations/egress": () => ({ status: 200, body: { max: 25, hosts: [{ host: "www.virustotal.com", status: "pending",
        requested_by: "admin", requested_at: new Date(now).toISOString(), decided_by: null, decided_at: null, used_by: ["VirusTotal"],
        can_approve: true, why_not: null }] } }),
      "POST /api/v1/integrations/egress/www.virustotal.com/approve": (init) => { puts.push({ url: "approve", body: JSON.parse(String(init?.body)) }); return { status: 200, body: {} }; },
    };
    vi.spyOn(window, "confirm").mockReturnValue(true);
    window.history.pushState({}, "", "/integrations");
    render(<App />);
    const card = await screen.findByRole("region", { name: "Wazuh" });
    expect(card).toHaveTextContent("Connected");
    expect(card).not.toHaveTextContent("Test passed");                 // one line until Edit is pressed
    const user = userEvent.setup();
    await user.click(within(card).getByRole("button", { name: "Edit" }));
    expect(card).toHaveTextContent("Test passed");
    expect(card).not.toHaveTextContent("Remove");
    const pw = within(card).getByLabelText("Indexer password");
    expect(pw).toHaveValue("");
    expect(pw).toHaveAttribute("placeholder", "Set at deployment. Leave blank to keep it");
    const vtCard = screen.getByRole("region", { name: "VirusTotal" });
    expect(vtCard).toHaveTextContent("Waiting for approval");
    await user.click(within(vtCard).getByRole("button", { name: "Edit" }));
    expect(vtCard).toHaveTextContent("www.virustotal.com · waiting for approval");
    // internet access is approved on the page, with a fresh authentication code
    const access = await screen.findByRole("region", { name: "Internet access" });
    expect(access).toHaveTextContent("For VirusTotal");
    await user.click(within(access).getByRole("button", { name: "Approve" }));
    await user.type(within(access).getByLabelText("Authentication code for www.virustotal.com"), "123456");
    await user.click(within(access).getByRole("button", { name: "Confirm" }));
    await user.type(pw, "n3w-pass");
    await user.click(within(card).getByRole("button", { name: "Save credentials" }));
    await user.click(screen.getByRole("switch", { name: "Collect from Wazuh" }));
    await user.click(within(card).getByRole("button", { name: "Test connection" }));
    await user.click(within(vtCard).getByRole("button", { name: "Remove" }));
    await user.click(screen.getByRole("button", { name: "Add integration" }));
    const add = screen.getByRole("region", { name: "Add integration" });
    expect(within(add).getByRole("button", { name: "Add FortiGate" })).toBeDisabled();
    await user.click(within(add).getByRole("button", { name: "Add AbuseIPDB" }));
    expect(add).toHaveTextContent("internet access to api.abuseipdb.com");
    expect(within(add).getByRole("button", { name: "Add" })).toBeDisabled();
    await user.type(within(add).getByLabelText("AbuseIPDB API key"), "k-123");
    await user.click(within(add).getByRole("button", { name: "Add" }));
    expect(puts).toEqual([
      { url: "approve", body: { code: "123456" } },
      { url: "credentials", body: { values: { indexer_password: "n3w-pass" } } },
      { url: "enabled", body: { enabled: false } },
      { url: "test", body: null },
      { url: "remove", body: null },
      { url: "add", body: { template: "abuseipdb", values: { per_day: 1000 }, credentials: { api_key: "k-123" } } },
    ]);
  });

  it("says whose integrations the page shows when there are several clients", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: ["dashboard.read", "connectors.manage"] } }),
      "GET /api/v1/integrations": () => ({ status: 200, body: { integrations: [], templates: [],
        scope: { view: "client", client: "Northwind", collecting: true } } }),
      "GET /api/v1/integrations/egress": () => ({ status: 200, body: { max: 25, hosts: [] } }),
    };
    window.history.pushState({}, "", "/integrations");
    render(<App />);
    const note = await screen.findByRole("note");
    expect(note).toHaveTextContent("These are the sources of Northwind.");
    expect(note).toHaveTextContent("check this client's own domains and accounts only");
  });

  it("changes the AD domain controllers with an authentication code and shows the firewall state", async () => {
    const puts: unknown[] = [];
    const F = { required: false, help: "", min: null, max: null, default: null, options: [], secret: false, vault: false };
    const adCard = {
      name: "active_directory", template: "active_directory", label: "Active Directory", category: "Identity and cloud", about: "AD.",
      available: true, removable: false, planned: null, notes: [], egress: [], lookups: [], feed: false,
      fields: [{ ...F, key: "dcs", label: "Domain controller addresses", kind: "text", required: true },
        { ...F, key: "protocol", label: "Connection", kind: "select", options: ["ldaps", "starttls", "ldap"], default: "ldaps" }],
      enabled: true, settings: { dcs: "172.16.30.20", protocol: "ldap" }, secrets_set: [], secret_updated_at: null, secret_updated_by: null,
      test_requested_at: null, test_result: null, status: { last_success: null, last_attempt: null, last_error: null },
      firewall: { applied: ["172.16.30.20"], applied_at: null, ports: [389, 636], in_sync: true },
    };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: ["dashboard.read", "connectors.manage"] } }),
      "GET /api/v1/integrations": () => ({ status: 200, body: { integrations: [adCard], templates: [] } }),
      "GET /api/v1/integrations/egress": () => ({ status: 200, body: { max: 25, hosts: [] } }),
      "PUT /api/v1/integrations/active_directory/settings": (init) => { puts.push(JSON.parse(String(init?.body))); return { status: 200, body: {} }; },
    };
    vi.spyOn(window, "prompt").mockReturnValue("654321");
    window.history.pushState({}, "", "/integrations");
    render(<App />);
    const card = await screen.findByRole("region", { name: "Active Directory" });
    expect(card).toHaveTextContent("Not encrypted (POC)");
    const user = userEvent.setup();
    await user.click(within(card).getByRole("button", { name: "Edit" }));
    expect(card).toHaveTextContent("the collector may reach 172.16.30.20 on TCP 389 and 636 only");
    const dcs = within(card).getByLabelText("Domain controller addresses");
    await user.clear(dcs);
    await user.type(dcs, "172.16.30.20, 172.16.30.40");
    await user.click(within(card).getByRole("button", { name: "Save settings" }));
    expect(puts).toEqual([{ values: { dcs: "172.16.30.20, 172.16.30.40" }, code: "654321" }]);
  });

  it("looks up an incident's indicators, sending only the indicator", async () => {
    const posted: unknown[] = [];
    const inc = { id: 7, title: "Brute force", severity: "high", status: "new", rule: "high_level", summary: "", agent_name: "web01",
      src_ip: "203.0.113.50", mitre_ids: [], alert_count: 1, first_seen: new Date(now).toISOString(), last_seen: new Date(now).toISOString(),
      assignee: null, resolution: null, created_by: "system", created_at: new Date(now).toISOString(), updated_at: new Date(now).toISOString(), closed_at: null };
    let results: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/7": () => ({ status: 200, body: { incident: inc, alerts: [], notes: [] } }),
      "GET /api/v1/incidents/7/ai-summary": () => ({ status: 200, body: null }),
      "GET /api/v1/ai/status": () => ({ status: 200, body: { enabled: false, available: false, models: [] } }),
      "GET /api/v1/intel/lookups/incident/7": () => ({ status: 200, body: {
        services: [{ name: "virustotal", label: "VirusTotal", kinds: ["ip"] }],
        indicators: [{ kind: "ip", value: "203.0.113.50", results,
          reputation: results.length ? { verdict: "malicious", malicious: ["VirusTotal"], suspicious: [], sources: 1, pending: 0 } : undefined }] } }),
      "POST /api/v1/intel/lookups": (init) => {
        posted.push(JSON.parse(String(init?.body)));
        results = [{ id: 1, provider: "virustotal", provider_label: "VirusTotal", kind: "ip", value: "203.0.113.50", status: "ok",
          verdict: "malicious", summary: "5 of 90 vendors flag it as malicious", link: "https://www.virustotal.com/gui/ip-address/203.0.113.50",
          requested_at: new Date(now).toISOString(), done_at: new Date(now).toISOString(), trigger: "user" }];
        return { status: 202, body: {} };
      },
    };
    window.history.pushState({}, "", "/incidents?id=7");
    render(<App />);
    const panel = await screen.findByRole("region", { name: "Indicators" });
    expect(panel).toHaveTextContent("sends only the indicator itself to VirusTotal");
    await userEvent.click(within(panel).getByRole("button", { name: "Look up 203.0.113.50" }));
    expect(posted).toEqual([{ value: "203.0.113.50", incident_id: 7 }]);
    expect(await within(panel).findByText("VirusTotal: Malicious")).toBeInTheDocument();
    expect(within(panel).getByLabelText("Reputation")).toHaveTextContent("Malicious per VirusTotal (1 of 1 sources)");
  });

  it("shows threat intelligence matches and looks up an indicator", async () => {
    const t = new Date(now).toISOString();
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/intel/summary": () => ({ status: 200, body: {
        days: 7, indicators: { "Spamhaus DROP": 900 },
        feeds: [{ source: "spamhaus_drop", last_success: t, last_error: null, items: 900 }],
        matches: [{ ip: "192.0.2.9", alerts: 4, hosts: 2, last: t, max_level: 8, indicator: "192.0.2.0/24", source: "Spamhaus DROP", description: "Spamhaus DROP SBL1", severity: "high" }],
        kev: [{ id: "CVE-2026-1", title: "CVE-2026-1 · Example RCE", summary: null, severity: "critical", published_at: t, url: null }],
        nvd_critical: [] } }),
      "GET /api/v1/intel/indicators": () => ({ status: 200, body: [{ value: "192.0.2.0/24", kind: "cidr", source: "Spamhaus DROP", description: "x", severity: "high", last_seen: t }] }),
    };
    window.history.pushState({}, "", "/intel");
    render(<App />);
    expect(await screen.findByText("192.0.2.9")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Indicator matches" })).toHaveTextContent("Spamhaus DROP SBL1");
    expect(screen.getByRole("list", { name: "CISA KEV" })).toHaveTextContent("Example RCE");
    expect(screen.getByRole("link", { name: "Open MISP" })).toHaveAttribute("href", expect.stringContaining(":8443/"));
    await userEvent.type(screen.getByLabelText("IP address, domain or hash"), "192.0.2.200");
    await userEvent.click(screen.getByRole("button", { name: "Look up" }));
    expect(await screen.findByRole("table", { name: "Lookup results" })).toHaveTextContent("192.0.2.0/24");
  });
  it("shows the Active Directory assessment and starts a run", async () => {
    const t = new Date(now).toISOString();
    const done = { id: 2, status: "done", trigger: "schedule", requested_by: "system", requested_at: t, started_at: t, finished_at: t,
      domain: "corp.example", dc: "172.16.30.20", score: 62, counts: { users: 120, enabled_users: 100, computers: 40, privileged: 6, critical: 1, high: 2, medium: 1, low: 0 }, error: null };
    const findings = [
      { check_id: "privileged_kerberoastable", category: "kerberos", severity: "critical", title: "Privileged accounts with a service principal name (Kerberoastable)", count: 1,
        summary: "Any domain user can request a ticket.", recommendation: "Remove the SPN.", objects: [{ name: "svc-backup", dn: "CN=svc-backup,DC=corp,DC=example", info: "backup/srv" }], previous_count: 0 },
      { check_id: "password_policy", category: "password", severity: "high", title: "Weak default domain password policy", count: 1,
        summary: "Default Domain Policy.", recommendation: "Set 14+.", objects: [{ name: "Minimum password length", info: "7" }], previous_count: 1 },
      { check_id: "stale_users", category: "hygiene", severity: "medium", title: "Enabled users inactive for 90+ days", count: 1203,
        summary: "Forgotten accounts.", recommendation: "Disable them.", objects: [{ name: "old1" }, { name: "old2" }], previous_count: null },
    ];
    let active: unknown = null;
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read", "assessments.run"] } }),
      "GET /api/v1/ad/summary": () => ({ status: 200, body: {
        config: { enabled: true, dcs: "172.16.30.20, 172.16.30.40", domain: "corp.example", protocol: "ldap", encrypted: false, account_set: true, interval_hours: 24, stale_days: 90, status: null },
        latest: done, findings, active, last_run: done, history: [done] } }),
      "POST /api/v1/ad/assessments": () => { active = { ...done, id: 3, status: "requested", trigger: "user", requested_by: "jdoe" }; return { status: 202, body: active }; },
    };
    window.history.pushState({}, "", "/ad");
    render(<App />);
    expect(await screen.findByText("Security score")).toBeInTheDocument();
    expect(document.body.textContent).toContain("62/100");
    expect(screen.getByText(/Kerberoastable/)).toBeInTheDocument();
    expect(screen.getByText("+1 since last run")).toBeInTheDocument();
    expect(screen.getByText("Not encrypted")).toBeInTheDocument();
    expect(screen.getByText("1,203")).toBeInTheDocument();
    expect(screen.getByText("1,203 affected in total; the first 2 are listed.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Run assessment now" }));
    expect(await screen.findByText("Assessment queued…")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run assessment now" })).toBeDisabled();
    expect(calls.some((c) => c.url === "/api/v1/ad/assessments" && c.init?.method === "POST")).toBe(true);

    cleanup();
    window.history.pushState({}, "", "/passwords");
    render(<App />);
    expect(await screen.findByText("Weak default domain password policy")).toBeInTheDocument();
    expect(screen.getByText(/Kerberoastable/)).toBeInTheDocument();
    expect(screen.getByText(/never reads/)).toBeInTheDocument();
  });

  it("runs the deep assessment on demand after showing the scope and asking for a code", async () => {
    const t = new Date(now).toISOString();
    const done = { id: 2, status: "done", kind: "standard", trigger: "schedule", requested_by: "system", requested_at: t, started_at: t, finished_at: t,
      domain: "corp.example", dc: "172.16.30.20", score: 62, counts: { users: 10, critical: 0, high: 0 }, error: null };
    let active: unknown = null;
    let deep: unknown = null;
    const deepFindings = [
      { check_id: "dcsync_rights", category: "permissions", severity: "critical", title: "Accounts that can copy every password hash (DCSync rights)", count: 1,
        summary: "Replication rights.", recommendation: "Remove them.", objects: [{ name: "svc-sync", info: "Replicating Directory Changes + All" }], previous_count: null },
      { check_id: "adcs_esc1", category: "certificates", severity: "critical", title: "Certificate templates that let any user request a certificate for someone else (ESC1)", count: 1,
        summary: "Any user.", recommendation: "Turn it off.", objects: [{ name: "WebUser" }], previous_count: null },
    ];
    let posted: unknown = null;
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read", "assessments.run", "connectors.manage"] } }),
      "GET /api/v1/ad/summary": () => ({ status: 200, body: {
        config: { enabled: true, dcs: "172.16.30.20", domain: "corp.example", protocol: "ldaps", encrypted: true, account_set: true, interval_hours: 24, stale_days: 90, status: null },
        latest: done, findings: [], active, last_run: done, history: [done], deep, deep_findings: deep ? deepFindings : [] } }),
      "GET /api/v1/ad/deep/scope": () => ({ status: 200, body: { domain: "corp.example", dcs: "172.16.30.20", protocol: "ldaps", account_set: true,
        covers: ["Who can take over the domain"], safety: ["Read-only: nothing in the directory is changed"] } }),
      "POST /api/v1/ad/deep": (init?: RequestInit) => {
        posted = JSON.parse(String(init?.body));
        active = { ...done, id: 3, kind: "deep", status: "requested", trigger: "user", requested_by: "jdoe" };
        return { status: 202, body: active };
      },
    };
    window.history.pushState({}, "", "/ad");
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Run deep assessment" }));
    expect(await screen.findByText("Read-only: nothing in the directory is changed")).toBeInTheDocument();
    const start = screen.getByRole("button", { name: "Start deep assessment" });
    expect(start).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Authentication code"), "123456");
    await userEvent.click(start);
    expect(await screen.findByText("Deep assessment queued…")).toBeInTheDocument();
    expect(posted).toEqual({ code: "123456" });

    cleanup();
    active = null;
    deep = { ...done, id: 3, kind: "deep", trigger: "user", requested_by: "jdoe", counts: { ...done.counts, deep: { critical: 2, high: 0, medium: 0, low: 0 } } };
    render(<App />);
    expect(await screen.findByText(/DCSync rights/)).toBeInTheDocument();
    expect(screen.getByText(/ESC1/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Certificate Services" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Print or save as PDF" })).toBeInTheDocument();
    expect(document.body.textContent).toContain("2 critical");
  });

  it("asks to connect Active Directory before the first assessment", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/ad/summary": () => ({ status: 200, body: {
        config: { enabled: true, dcs: "", domain: "", protocol: "ldaps", encrypted: true, account_set: false, interval_hours: 24, stale_days: 90, status: null },
        latest: null, findings: [], active: null, last_run: null, history: [] } }),
    };
    window.history.pushState({}, "", "/ad");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Connect Active Directory" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run assessment now" })).not.toBeInTheDocument();
  });
});

describe("platform health alerts", () => {
  const SEALED = { reachable: true, sealed: true, progress: 0, threshold: 3, detail: null };
  const PROBLEMS = [
    { key: "vault", severity: "critical", title: "OpenBao is sealed: connectors cannot read their credentials", detail: "Unseal progress 0 of 3.", since: null },
    { key: "source:fortigate", severity: "high", title: "No data from FortiGate for 90 min", detail: "OpenBao is sealed", since: new Date(now - 5400e3).toISOString() },
  ];

  it("warns on the Overview when the platform has gone blind", async () => {
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/dashboard/overview": () => ({ status: 200, body: OVERVIEW }),
      "GET /api/v1/dashboard/platform": () => ({ status: 200, body: { vault: SEALED, problems: PROBLEMS, can_unseal: false, checked_at: new Date().toISOString() } }),
    };
    render(<App />);
    const list = await screen.findByLabelText("Platform problems");
    expect(list).toHaveTextContent("OpenBao is sealed");
    expect(list).toHaveTextContent("No data from FortiGate for 90 min");
    // Without the admin permission there is no unseal link, only the health page
    const banner = list.closest("[role=alert]") as HTMLElement;
    expect(within(banner).queryByRole("link", { name: "Unseal OpenBao" })).not.toBeInTheDocument();
    expect(within(banner).getByRole("link", { name: "Platform health" })).toBeInTheDocument();
  });

  it("lets an administrator enter a key share, which never stays on the page", async () => {
    let progress = 0;
    const admin = { ...ME, roles: ["platform_admin"], permissions: ["dashboard.read", "settings.manage", "connectors.manage"] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: admin }),
      "GET /api/v1/dashboard/health": () => ({ status: 200, body: HEALTH }),
      "GET /api/v1/dashboard/platform": () => ({ status: 200, body: { vault: { ...SEALED, progress }, problems: PROBLEMS, can_unseal: true, checked_at: new Date().toISOString() } }),
      "POST /api/v1/dashboard/platform/unseal": () => { progress += 1; return { status: 200, body: { vault: { ...SEALED, progress } } }; },
    };
    window.history.pushState({}, "", "/admin/health");
    const user = userEvent.setup();
    render(<App />);
    const form = await screen.findByRole("form", { name: "Unseal OpenBao" });
    expect(form).toHaveTextContent("Progress: 0 of 3 shares");
    const input = within(form).getByLabelText("Your unseal key share");
    expect(input).toHaveAttribute("type", "password");
    await user.type(input, "share-one-abcdef");
    await user.click(within(form).getByRole("button", { name: "Submit share" }));
    expect(await within(form).findByText("Progress: 1 of 3 shares")).toBeInTheDocument();
    expect(input).toHaveValue("");
    const sent = calls.find((c) => c.url === "/api/v1/dashboard/platform/unseal");
    expect(JSON.parse(String(sent?.init?.body))).toEqual({ key: "share-one-abcdef" });
    expect(within(form).getByRole("button", { name: "Start again" })).toBeInTheDocument();
  });
});

describe("incident investigation", () => {
  it("shows the checklist, attack chains and timeline from every source", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 31, title: "Suspicious sign-in", severity: "high", status: "new", rule: "m365_account",
      summary: "x", agent_name: null, src_ip: "45.83.12.7", mitre_ids: [], alert_count: 1, first_seen: t, last_seen: t,
      assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null };
    const group = (rule: string, source_label: string, extra = {}) => ({ source: "m365", source_label, rule_id: "r", rule, host: "45.83.12.7",
      account: "sara@example.com", count: 3, first: t, last: t, level: 5, severity: "medium", in_incident: false, tactics: [], kinds: [], ...extra });
    const inv = {
      incident_id: 31, generated_at: t,
      entities: { computers: [], internal_addresses: [], outside_addresses: ["45.83.12.7"], accounts: ["sara@example.com"] },
      timeline: { start: t, end: t, total_alerts: 5, truncated: false, by_source: { "Microsoft 365": 4, Wazuh: 1 },
        groups: [group("Microsoft 365 sign-in failed", "Microsoft 365"), group("Sign-in succeeded", "Microsoft 365", { in_incident: true, count: 1 })] },
      chains: [{ id: "guess_then_success", severity: "high", name: "Failed sign-ins, then a successful one", meaning: "Confirm with the user.",
        steps: [{ ts: t, source: "Microsoft 365", text: "Microsoft 365 sign-in failed (3x)" }] }],
      checks: [
        { id: "leaked", question: "Is the account's password known to be leaked?", status: "found", answer: "in public breach data: sara@example.com." },
        { id: "related", question: "Other open incidents?", status: "clear", answer: "None." },
      ],
      summary: { found: 1, clear: 1, unknown: 0 },
    };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 1, handled: 0, proposals: 0 } }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/31": () => ({ status: 200, body: { incident: inc, notes: [], alerts: [], playbooks: [] } }),
      "GET /api/v1/incidents/31/investigation": () => ({ status: 200, body: inv }),
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "#31 Suspicious sign-in" }));
    const checklist = await screen.findByRole("list", { name: "Investigation checklist" });
    expect(checklist).toHaveTextContent("Found Is the account's password known to be leaked?");
    expect(checklist).toHaveTextContent("Clear Other open incidents?");
    expect(screen.getByRole("list", { name: "Attack chains" })).toHaveTextContent("Failed sign-ins, then a successful one");
    const timeline = screen.getByRole("table", { name: "Investigation timeline" });
    expect(within(timeline).getAllByRole("row")).toHaveLength(3);
    expect(timeline).toHaveTextContent("in this incident");
    expect(screen.getByRole("region", { name: "Investigation" })).toHaveTextContent("Microsoft 365 4, Wazuh 1");
  });

  it("shows the evidence pack with its collectors, the process tree and the timeline, and asks Wazuh again", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 32, title: "Suspicious program", severity: "high", status: "new", rule: "single",
      summary: "x", agent_name: "PC-84", src_ip: null, mitre_ids: [], alert_count: 1, first_seen: t, last_seen: t,
      assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null };
    const fact = (text: string, extra = {}) => ({ ts: t, collector: "wazuh_events", source: "Wazuh", kind: "process", host: "PC-84", text,
      weight: "neutral", ref: `wazuh:idx/${text}`, in_incident: false, level: 3, rule_id: "61603", event: null, message: null, fields: [], checks: [], ...extra });
    const node = (name: string, extra = {}) => ({ name, image: `C:\\${name}`, command: null, user: null, host: "PC-84", ts: t, weight: "neutral",
      in_incident: false, stub: false, children: [], ...extra });
    const collector = (status: string, extra = {}) => ({ key: "wazuh_events", name: "Wazuh events around the alert", status, note: null, facts: 1,
      total: 1, at: t, requested_by: "system", window_start: t, window_end: t, ...extra });
    const pack = (wazuh: object) => ({
      incident_id: 32, generated_at: t,
      collectors: [{ key: "alerts", name: "Alerts of this incident", status: "collected", note: null, facts: 1, total: null, at: null,
        requested_by: null, window_start: null, window_end: null }, wazuh],
      facts: [
        fact("powershell.exe was started by winword.exe: Suspicious process", { collector: "alerts", in_incident: true, weight: "for",
          checks: [{ weight: "for", text: "A document or script program (winword.exe) started powershell.exe." }],
          fields: [{ label: "Command line", value: "powershell.exe -enc QUJD" }] }),
        fact("cmd.exe was started by powershell.exe: Process creation"),
      ],
      kinds: { process: 2 }, weights: { for: 1, against: 0, neutral: 1 },
      process_tree: [node("winword.exe", { stub: true, ts: null, children: [
        node("powershell.exe", { in_incident: true, weight: "for", command: "powershell.exe -enc QUJD", children: [node("cmd.exe")] })] })],
      enrichment: [
        { key: "reputation", name: "Reputation of addresses, domains and files", status: "collected", note: null, items: [
          { subject: "203.0.113.7", text: "on the known-bad list abuse.ch Feodo Tracker (Emotet C2)", weight: "for", ref: "ip:203.0.113.7" }] },
        { key: "device", name: "The computers involved", status: "collected", note: null, items: [
          { subject: "PC-84", text: "Wazuh agent active, last seen 2026-12-28 07:00 UTC", weight: "neutral", ref: "wazuh:012" }] },
        { key: "backup", name: "Backups of the computers involved", status: "not_connected", note: "No Veeam events are received for this client.", items: [] },
      ],
    });
    let asked = 0;
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 1, handled: 0, proposals: 0 } }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/32": () => ({ status: 200, body: { incident: inc, notes: [], alerts: [], playbooks: [] } }),
      "GET /api/v1/incidents/32/evidence": () => ({ status: 200, body: pack(collector("collected")) }),
      "POST /api/v1/incidents/32/evidence/collect": () => { asked += 1; return { status: 202, body: pack(collector("pending", { note: "Asked for." })) }; },
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "#32 Suspicious program" }));
    const region = await screen.findByRole("region", { name: "Evidence pack" });
    const collectors = within(region).getByRole("list", { name: "Evidence collectors" });
    expect(collectors).toHaveTextContent("Collected Alerts of this incident");
    expect(collectors).toHaveTextContent("Collected Wazuh events around the alert");
    expect(region).toHaveTextContent("2 facts · 1 point to an attack · 0 point away · 1 neutral");
    const known = within(region).getByRole("group", { name: "Enrichment" });
    expect(known).toHaveTextContent("Collected Reputation of addresses, domains and files");
    expect(known).toHaveTextContent("203.0.113.7: on the known-bad list abuse.ch Feodo Tracker (Emotet C2) Points to an attack");
    expect(known).toHaveTextContent("PC-84: Wazuh agent active");
    expect(known).toHaveTextContent("Not connected Backups of the computers involved");
    expect(known).toHaveTextContent("No Veeam events are received for this client.");
    const tree = within(region).getByRole("group", { name: "Process tree" });
    expect(tree).toHaveTextContent("winword.exe");
    expect(tree).toHaveTextContent("no start event of its own in the pack");
    expect(within(tree).getAllByRole("listitem")).toHaveLength(3);
    const timeline = within(region).getByRole("table", { name: "Evidence timeline" });
    expect(within(timeline).getAllByRole("row")).toHaveLength(3);
    expect(timeline).toHaveTextContent("in this incident");
    expect(timeline).toHaveTextContent("Points to an attack: A document or script program (winword.exe) started powershell.exe.");
    await userEvent.click(within(region).getByRole("button", { name: "Collect again" }));
    expect(await within(region).findByRole("button", { name: "Queued…" })).toBeDisabled();
    expect(asked).toBe(1);
    expect(collectors).toHaveTextContent("Queued Wazuh events around the alert");
    expect(collectors).toHaveTextContent("Asked for.");
  });

  it("shows the lane and the score factors, and records a person's check of the Drop lane", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 33, title: "Blocked connection to a listed address", severity: "medium", status: "new", rule: "known_bad_ip",
      summary: "x", agent_name: "PC-84", src_ip: null, mitre_ids: [], alert_count: 3, first_seen: t, last_seen: t,
      assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null,
      verdict: "expected", verdict_reason: "Every connection was blocked.", handled_auto: true, score: 0, lane: "drop",
      lane_reason: "Score 0, and the rule verdict already explains it (expected or already stopped). Kept for audit.", score_at: t,
      score_factors: [{ key: "severity", label: "Severity medium", points: 20, detail: null },
        { key: "verdict", label: "Rule verdict: expected or already stopped", points: -30, detail: "Every connection was blocked." }] };
    const summary = (sample: object[]) => ({ lanes: { fast: 0, alert: 1, queue: 4, drop: 6 }, unscored: 2, labels: {},
      drop_audit: { days: 7, dropped: 6, agreed: 2, disagreed: 1, sample } });
    const sent: object[] = [];
    let checked = false;
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [] }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 0, handled: 1, proposals: 0 } }),
      "GET /api/v1/incidents/lanes": () => ({ status: 200, body: summary(checked ? [] : [inc]) }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/33": () => ({ status: 200, body: {
        incident: checked ? { ...inc, drop_audit: "agreed", drop_audit_by: "jdoe", drop_audit_at: t } : inc, notes: [], alerts: [], playbooks: [] } }),
      "POST /api/v1/incidents/33/drop-audit": (init) => { sent.push(JSON.parse(String(init?.body))); checked = true; return { status: 200, body: inc }; },
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(await screen.findByLabelText("Lanes of open incidents")).toHaveTextContent("Fast path 0 · Alert 1 · Queue 4 · Drop 6 · not scored yet 2");
    await userEvent.click(screen.getByRole("tab", { name: "Drop check (1)" }));
    expect(await screen.findByText(/6 dropped, 2 checked and agreed, 1 disagreed/)).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Incidents" })).toHaveTextContent("Drop 0");
    await userEvent.click(screen.getByRole("button", { name: "#33 Blocked connection to a listed address" }));
    const panel = await screen.findByRole("region", { name: "Score and lane" });
    expect(panel).toHaveTextContent("Score: 0 / 100 · lane Drop");
    const factors = within(panel).getByRole("table", { name: "Score factors" });
    expect(factors).toHaveTextContent("+20Severity medium");
    expect(factors).toHaveTextContent("-30Rule verdict: expected or already stopped");
    expect(within(panel).getByRole("button", { name: "Disagree: back to Needs action" })).toBeInTheDocument();
    await userEvent.click(within(panel).getByRole("button", { name: "Agree: rightly dropped" }));
    expect(await screen.findByText(/Drop check: agreed/)).toBeInTheDocument();
    expect(sent).toEqual([{ agree: true, note: null }]);
    expect(screen.queryByRole("button", { name: "Agree: rightly dropped" })).not.toBeInTheDocument();
  });

  it("shows the Claude review next to the score, where it disagrees, and asks for a new one", async () => {
    const t = new Date(now).toISOString();
    const inc = { id: 34, title: "Encoded PowerShell started by Word", severity: "high", status: "new", rule: "single",
      summary: "x", agent_name: "PC-84", src_ip: null, mitre_ids: [], alert_count: 2, first_seen: t, last_seen: t,
      assignee: null, resolution: null, created_by: "system", created_at: t, updated_at: t, closed_at: null,
      verdict: "check", handled_auto: false, score: 61, lane: "alert", lane_reason: "Score 61: enough points to an attack to tell somebody now.",
      score_at: t, score_factors: [{ key: "severity", label: "Severity high", points: 35, detail: null }],
      review_lane: "fast", review_agrees: false, review_at: t, review_note: null,
      review: { verdict: "suspicious", lane: "fast", confidence: "medium", summary: "Word started an encoded PowerShell command on PC-84.",
        reasons: ["powershell.exe was started by WINWORD.EXE with an encoded command."], disagreement: "An Office program starting encoded PowerShell is a hard fact.",
        next_steps: ["Decode the command line of the PowerShell start."], missing: ["Whether the document came by email."],
        model: "claude-opus-5-5", provider: "claude", masked: true, fallback: false, engine_lane: "alert", engine_score: 61 } };
    let asked = 0;
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "incidents.write"] } }),
      "GET /api/v1/incidents": () => ({ status: 200, body: [inc] }),
      "GET /api/v1/incidents/queue": () => ({ status: 200, body: { needs_action: 1, handled: 0, proposals: 0 } }),
      "GET /api/v1/incidents/lanes": () => ({ status: 200, body: { lanes: { fast: 0, alert: 1, queue: 0, drop: 0 }, unscored: 0, labels: {},
        drop_audit: { days: 7, dropped: 0, agreed: 0, disagreed: 0, sample: [] },
        review: { on: true, why: null, mask: true, cap: 20, used: 3, days: 30, reviewed: 12, agreed: 9, disagreed: 3 } } }),
      "GET /api/v1/incidents/rules": () => ({ status: 200, body: { min_level: 12, correlation: {} } }),
      "GET /api/v1/incidents/34": () => ({ status: 200, body: { incident: inc, notes: [], alerts: [], playbooks: [],
        review_state: { on: true, why: null, mask: true, cap: 20, used: 3 + asked, eligible: true, running: asked > 0 } } }),
      "POST /api/v1/incidents/34/review": () => { asked += 1; return { status: 202, body: inc }; },
    };
    window.history.pushState({}, "", "/incidents");
    render(<App />);
    expect(await screen.findByLabelText("Lanes of open incidents")).toHaveTextContent(
      "Claude review, last 30 days: 12 reviewed, 9 agreed with the score engine, 3 disagreed");
    await userEvent.click(await screen.findByRole("button", { name: "#34 Encoded PowerShell started by Word" }));
    const panel = await screen.findByRole("region", { name: "Claude review" });
    expect(panel).toHaveTextContent("Claude review: suspicious · would choose Fast path");
    expect(panel).toHaveTextContent("Disagrees with the score engine, which chose Alert. An Office program starting encoded PowerShell is a hard fact.");
    expect(panel).toHaveTextContent("powershell.exe was started by WINWORD.EXE with an encoded command.");
    expect(panel).toHaveTextContent("Decode the command line of the PowerShell start.");
    expect(panel).toHaveTextContent("Written by claude-opus-5-5 (medium confidence); user names, computer names, email addresses and internal addresses were masked before sending");
    expect(panel).toHaveTextContent("3 of 20 reviews used in the last 24 hours.");
    await userEvent.click(within(panel).getByRole("button", { name: "Review again" }));
    expect(await within(panel).findByRole("status")).toHaveTextContent("Review running…");
    expect(asked).toBe(1);
    expect(within(panel).queryByRole("button", { name: "Review again" })).not.toBeInTheDocument();
  });

  it("shows the email security grade and what to fix for each domain", async () => {
    const chk = (state: string, summary: string, fix = "") => ({ state, summary, fix });
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/email/summary": () => ({ status: 200, body: { configured: true, integrations: [{
        name: "email_dns", enabled: true, last_success: new Date(now).toISOString(), last_error: null, checked_at: new Date(now).toISOString(),
        domains: [
          { domain: "corp.example", grade: "A", checks: { spf: chk("good", "SPF lists your senders"), dmarc: chk("good", "DMARC policy reject"), dkim: chk("good", "DKIM keys published"), mx: chk("good", "Mail is received") } },
          { domain: "weak.example", grade: "D", checks: { spf: chk("warn", "SPF ends with ~all", "Change ~all to -all"), dmarc: chk("warn", "DMARC policy none", "Move to p=quarantine"), dkim: chk("warn", "No DKIM key found"), mx: chk("good", "Mail is received") } },
        ] }] } }),
    };
    window.history.pushState({}, "", "/email");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Email Security" })).toBeInTheDocument();
    expect(screen.queryByText("Coming soon")).not.toBeInTheDocument();
    expect(await screen.findByRole("region", { name: "Mail security of corp.example" })).toHaveTextContent("Grade A");
    const weak = screen.getByRole("table", { name: "Checks for weak.example" });
    expect(weak).toHaveTextContent("Change ~all to -all");
    expect(weak).toHaveTextContent("Improve");
    expect(screen.getByText("DMARC not enforcing").parentElement).toHaveTextContent("1");
  });

  it("runs a hunt from the library and shows what matched", async () => {
    const hunts = { max_days: 90, max_rows: 500, hunts: [
      { key: "encoded_powershell", title: "Encoded or hidden PowerShell", hypothesis: "Attackers hide commands.", mitre: ["T1059.001"], next_steps: "Decode the command." },
      { key: "rare_rules", title: "Rare detections", hypothesis: "One-off rules.", mitre: [], next_steps: "Read each one." },
    ] };
    let ran = "";
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "hunts.run"] } }),
      "GET /api/v1/hunting/hunts": () => ({ status: 200, body: hunts }),
      "POST /api/v1/hunting/hunts/encoded_powershell/run": () => { ran = "encoded_powershell"; return { status: 200, body: { days: 7, capped: false, rows: [
        { id: 1, ts: new Date(now).toISOString(), source: "wazuh", severity: "high", level: 12, rule_id: "92057", rule: "Encoded PowerShell command", agent: "PC-07", src_ip: null, mitre: ["T1059.001"], note: "" },
      ] } }; },
    };
    window.history.pushState({}, "", "/hunting");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Threat Hunting" })).toBeInTheDocument();
    expect(screen.queryByText("Coming soon")).not.toBeInTheDocument();
    const card = (await screen.findByText("Encoded or hidden PowerShell")).closest("article")!;
    await userEvent.click(within(card as HTMLElement).getByRole("button", { name: "Run hunt" }));
    const table = await screen.findByRole("table", { name: "Results: Encoded or hidden PowerShell" });
    expect(table).toHaveTextContent("PC-07");
    expect(ran).toBe("encoded_powershell");
    expect(screen.getByText(/Decode the command/)).toBeInTheDocument();
    const run = calls.find((c) => c.url.startsWith("/api/v1/hunting/hunts/encoded_powershell/run"));
    expect(run?.url).toContain("days=7");
  });

  it("saves the organisation's working hours and shows the server settings", async () => {
    const page = { site_env: "/etc/cybersentinel/site.env",
      organisation: { name: "", work_start: 8, work_end: 18, work_days: [1, 2, 3, 4, 5], updated_at: null },
      platform: [{ group: "Display", label: "Time zone", value: "Asia/Dubai", env: "CS_DISPLAY_TIMEZONE" },
                 { group: "Sign-in", label: "Longest session", value: "8 hours", env: "" }] };
    const puts: unknown[] = [];
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "settings.manage"] } }),
      "GET /api/v1/settings": () => ({ status: 200, body: page }),
      "PUT /api/v1/settings/organisation": (init) => { const b = JSON.parse(String(init?.body)); puts.push(b); return { status: 200, body: { ...page, organisation: { ...b, updated_at: new Date(now).toISOString() } } }; },
    };
    window.history.pushState({}, "", "/admin/settings");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Server settings" })).toHaveTextContent("Asia/Dubai");
    const form = screen.getByRole("form", { name: "Organisation settings" });
    const save = within(form).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    await userEvent.type(within(form).getByLabelText("Organisation name"), "Example Co");
    await userEvent.click(within(form).getByLabelText("Sat"));
    await userEvent.click(save);
    expect(await within(form).findByRole("status")).toHaveTextContent("Saved");
    expect(puts).toEqual([{ name: "Example Co", work_start: 8, work_end: 18, work_days: [1, 2, 3, 4, 5, 6] }]);
  });

  it("lists clients, adds one and renames one, and switches the console to one client", async () => {
    const A = { id: 1, slug: "first", name: "First customer", active: true, users: 2, created_at: new Date(now).toISOString() };
    const B = { id: 2, slug: "northwind", name: "Northwind Clinics", active: true, users: 0, created_at: new Date(now).toISOString() };
    let rows = [A];
    let scope: number | null = null;
    const sent: { url: string; body: unknown }[] = [];
    const note = (url: string) => (init?: RequestInit) => sent.push({ url, body: JSON.parse(String(init?.body)) });
    const me = () => ({ ...ME, permissions: [...ME.permissions, "settings.manage"],
      customers: rows.map((r) => ({ id: r.id, name: r.name })),
      customer: scope === null ? null : { id: scope, name: rows.find((r) => r.id === scope)?.name ?? "" } });
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: me() }),
      "GET /api/v1/admin/customers": () => ({ status: 200, body: rows }),
      "POST /api/v1/admin/customers": (init) => { note("create")(init); rows = [A, B]; return { status: 201, body: B }; },
      "PATCH /api/v1/admin/customers/1": (init) => { note("rename")(init); rows = [{ ...A, name: "Contoso Hospital" }, B]; return { status: 200, body: rows[0] }; },
      "POST /api/v1/auth/scope": (init) => { note("scope")(init); scope = (JSON.parse(String(init?.body)) as { customer_id: number | null }).customer_id; return { status: 200, body: me() }; },
    };
    window.history.pushState({}, "", "/admin/clients");
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Clients" })).toBeInTheDocument();
    expect(await screen.findByText("First customer")).toBeInTheDocument();
    // one client: nothing to switch between
    expect(screen.queryByLabelText("Client")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Add client" }));
    await user.type(screen.getByLabelText("Name"), "Northwind Clinics");
    await user.type(screen.getByLabelText("Short name"), "Northwind");
    await user.click(screen.getByRole("button", { name: "Create client" }));
    expect(await screen.findByRole("cell", { name: "Northwind Clinics" })).toBeInTheDocument();
    expect(sent[0]).toEqual({ url: "create", body: { name: "Northwind Clinics", slug: "northwind" } });

    await user.click(screen.getAllByRole("button", { name: "Rename" })[0]);
    const name = screen.getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "Contoso Hospital");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("cell", { name: "Contoso Hospital" })).toBeInTheDocument();
    expect(sent[1]).toEqual({ url: "rename", body: { name: "Contoso Hospital" } });

    // two clients: the top bar offers all of them or one, and the page loads its data again after a switch
    const picker = await screen.findByLabelText("Client");
    expect(within(picker).getAllByRole("option").map((o) => o.textContent)).toEqual(["All clients", "Contoso Hospital", "Northwind Clinics"]);
    const loads = calls.filter((c) => c.url === "/api/v1/admin/customers" && (c.init?.method ?? "GET") === "GET").length;
    await user.selectOptions(picker, "Northwind Clinics");
    expect(sent[2]).toEqual({ url: "scope", body: { customer_id: 2 } });
    await vi.waitFor(() => expect(screen.getByLabelText("Client")).toHaveValue("2"));
    await vi.waitFor(() => expect(calls.filter((c) => c.url === "/api/v1/admin/customers" && (c.init?.method ?? "GET") === "GET").length).toBeGreaterThan(loads));
    await user.selectOptions(screen.getByLabelText("Client"), "All clients");
    expect(sent[3]).toEqual({ url: "scope", body: { customer_id: null } });
  });

  it("asks which client a new customer user belongs to, and shows a client's own user their organisation", async () => {
    const roles = [
      { code: "soc_analyst", name: "SOC Analyst", org: "provider", description: "Investigates", permissions: ["incidents.read"] },
      { code: "customer_viewer", name: "Customer Viewer / Auditor", org: "customer", description: "Reads", permissions: ["incidents.read"] },
    ];
    const clients = [{ id: 1, name: "Contoso Hospital" }, { id: 2, name: "Northwind Clinics" }];
    const users = [{ id: "9", username: "nina", display_name: "Nina", email: null, org: "customer", roles: ["customer_viewer"], disabled: false,
      mfa_enrolled: true, must_change_password: false, locked: false, last_login_at: null, created_at: new Date(now).toISOString(), customer_id: 2 }];
    let body: Record<string, unknown> = {};
    let who: Record<string, unknown> = { ...ME, permissions: [...ME.permissions, "users.manage"], customers: clients, customer: null };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: who }),
      "GET /api/v1/admin/users": () => ({ status: 200, body: users }),
      "GET /api/v1/admin/roles": () => ({ status: 200, body: roles }),
      "POST /api/v1/admin/users": (init) => { body = JSON.parse(String(init?.body)); return { status: 201, body: { user: users[0], temporary_password: "one-time-pass-0000001" } }; },
    };
    window.history.pushState({}, "", "/admin/users");
    const user = userEvent.setup();
    const first = render(<App />);
    expect(await screen.findByRole("heading", { name: "Users and roles" })).toBeInTheDocument();
    expect((await screen.findByText("nina")).closest("tr")).toHaveTextContent("Northwind Clinics");
    await user.click(screen.getByRole("button", { name: "Add user" }));
    const form = screen.getByRole("heading", { name: "Add user" }).closest("form") as HTMLFormElement;
    expect(within(form).queryByLabelText("Client")).toBeNull();   // provider staff belong to no client
    await user.selectOptions(within(form).getByLabelText("Organisation"), "customer");
    await user.type(within(form).getByLabelText("Username"), "omar");
    await user.type(within(form).getByLabelText("Display name"), "Omar");
    await user.selectOptions(within(form).getByLabelText("Client"), "Northwind Clinics");
    await user.click(within(form).getByLabelText("Customer Viewer / Auditor"));
    await user.click(within(form).getByRole("button", { name: "Create user" }));
    expect(await screen.findByText("one-time-pass-0000001")).toBeInTheDocument();
    expect(body).toEqual({ username: "omar", display_name: "Omar", email: null, org: "customer", roles: ["customer_viewer"], customer_id: 2 });
    first.unmount();

    // a client's own user: the organisation's name, and nothing to switch
    who = { ...ME, org: "customer", roles: ["customer_viewer"], customers: [clients[1]], customer: clients[1] };
    routes["GET /api/v1/dashboard/overview"] = () => ({ status: 200, body: OVERVIEW });
    window.history.pushState({}, "", "/");
    render(<App />);
    expect(await screen.findByLabelText("Organisation")).toHaveTextContent("Northwind Clinics");
    expect(screen.queryByRole("combobox", { name: "Client" })).not.toBeInTheDocument();
  });

  it("shows ISO 27001 controls with their evidence and the findings behind a gap", async () => {
    const res = { standard: "ISO/IEC 27001:2022", annex_a_total: 93, score: 50, checked_at: new Date(now).toISOString(),
      counts: { met: 1, partial: 0, gap: 1, unknown: 1 },
      controls: [
        { id: "A.8.2", title: "Privileged access rights", theme: "Technological", covers: "Administrators use MFA.", state: "gap", evidence: "1 open finding(s), at least one high or critical.", more: 0, link: "/identity",
          findings: [{ code: "PS-05", severity: "high", title: "2 administrator(s) not registered for MFA", link: "/identity" }] },
        { id: "A.5.28", title: "Collection of evidence", theme: "Organisational", covers: "Tamper-evident log.", state: "met", evidence: "Hash-chained audit log.", findings: [], more: 0, link: "/admin/audit" },
        { id: "A.8.13", title: "Information backup", theme: "Technological", covers: "Backups.", state: "unknown", evidence: "Backup Security (Veeam) is not connected yet.", findings: [], more: 0, link: null },
      ] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/compliance/iso27001": () => ({ status: 200, body: res }),
    };
    window.history.pushState({}, "", "/compliance");
    render(<App />);
    const table = await screen.findByRole("table", { name: "ISO 27001 controls" });
    expect(table).toHaveTextContent("A.8.2");
    expect(table).toHaveTextContent("Gap");
    await userEvent.click(within(table).getByRole("button", { name: "Show 1 finding(s)" }));
    expect(within(table).getByRole("link", { name: "2 administrator(s) not registered for MFA" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "No data (1)" }));
    expect(table).not.toHaveTextContent("A.8.2");
    expect(table).toHaveTextContent("A.8.13");
  });

  it("lists internet-facing names with takeover and certificate issues first", async () => {
    const soon = new Date(now + 5 * 86400000).toISOString();
    const later = new Date(now + 80 * 86400000).toISOString();
    const body = { configured: true, integrations: [{ name: "attack_surface", enabled: true, last_success: new Date(now).toISOString(), last_error: null, checked_at: new Date(now).toISOString(),
      domains: [{ domain: "corp.example", names: 3, skipped: 0, hosts: [
        { name: "www.corp.example", ips: ["203.0.113.10"], cname: null, resolves: true, expires: later, issuer: "Let's Encrypt", exposure: null, issues: [] },
        { name: "old-app.corp.example", ips: [], cname: "old-app.azurewebsites.net", resolves: false, expires: later, issuer: "DigiCert", exposure: null,
          issues: [{ code: "AS-01", severity: "high", title: "old-app.corp.example points to old-app.azurewebsites.net, which no longer exists", steps: "Delete the DNS record." }] },
        { name: "vpn.corp.example", ips: ["203.0.113.20"], cname: null, resolves: true, expires: soon, issuer: "Let's Encrypt", exposure: "remote access",
          issues: [{ code: "AS-02", severity: "high", title: "Certificate for vpn.corp.example expires in 5 day(s)", steps: "Renew it." }] },
      ] }] }] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/attack-surface/summary": () => ({ status: 200, body }),
    };
    window.history.pushState({}, "", "/attack-surface");
    render(<App />);
    const table = await screen.findByRole("table", { name: "Names under corp.example" });
    expect(table).toHaveTextContent("old-app.azurewebsites.net");
    expect(table).not.toHaveTextContent("www.corp.example");
    expect(screen.getByLabelText("Attack surface summary")).toHaveTextContent("Takeover risk1");
    await userEvent.click(screen.getByRole("button", { name: "All" }));
    expect(table).toHaveTextContent("www.corp.example");
  });

  it("shows the ATT&CK coverage map and explains a technique", async () => {
    const body = { tactics: ["Execution", "Lateral Movement"], counts: { detected: 1, covered: 0, blind: 1 }, visibility: 50, connected: ["Wazuh", "Sysmon"],
      best_next: { source: "Clear NDR", closes: 1 }, window_days: 90, checked_at: new Date(now).toISOString(),
      techniques: [
        { id: "T1059.001", name: "PowerShell", tactic: "Execution", state: "detected", alerts: 3, last_seen: new Date(now).toISOString(), seen_by: ["wazuh"], sources: ["Sysmon", "SentinelOne"], connected: ["Sysmon"], missing: ["SentinelOne"], hunts: ["Encoded or hidden PowerShell"], url: "https://attack.mitre.org/techniques/T1059/001/" },
        { id: "T1570", name: "Lateral tool transfer", tactic: "Lateral Movement", state: "blind", alerts: 0, last_seen: null, seen_by: [], sources: ["Clear NDR"], connected: [], missing: ["Clear NDR"], hunts: [], url: "https://attack.mitre.org/techniques/T1570/" },
      ] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/validation/coverage": () => ({ status: 200, body }),
    };
    window.history.pushState({}, "", "/validation");
    render(<App />);
    const map = await screen.findByRole("list", { name: "ATT&CK coverage map" });
    expect(screen.getByText(/would close 1 blind spot/)).toBeInTheDocument();
    await userEvent.click(within(map).getByRole("button", { name: /T1570/ }));
    const card = screen.getByRole("region", { name: "Technique T1570" });
    expect(card).toHaveTextContent("Blind spot");
    expect(card).toHaveTextContent("It needs Clear NDR.");
  });

  it("shows the Palo Alto firewall page", async () => {
    const at = new Date(now).toISOString();
    const body = {
      hours: 24,
      device: { configured: true, enabled: true, last_success: at, last_error: null, address: "172.16.30.2:443", unavailable: [],
        device: { hostname: "PA-HQ", model: "PA-3220", version: "11.1.4", serial: "0123" },
        snapshot: { at, sessions: { active: 1200, max: 2000000, per_second: 40 }, ha: { enabled: true, local: "active", peer: "passive", peer_connection: "up" },
          globalprotect: [{ user: "alice", from: "198.51.100.7", tunnel_ip: "10.8.0.2", since: "", computer: "LT-01" }], ipsec: [], management: { cpu: 12.5, memory: 40 },
          denied: { sessions: 3, sources: [{ value: "203.0.113.9", count: 3 }], source_countries: [], destinations: [], applications: [], rules: [] } } },
      kpis: { alerts: 5, blocked: 2, critical: 1, high: 1, gp_failed: 1, auth_failed: 3, gp_ok_after_fail: 1, config_changes: 1 },
      categories: [{ key: "ips", label: "IPS (exploits)", count: 1, allowed: 1 }],
      rules: [{ rule_id: "pan-ips-30001", description: "IPS: Exploit (alert)", level: 12, count: 1, blocked: 0, last: at }],
      sources: [{ ip: "203.0.113.9", count: 1, blocked: 0, last: at, listed_by: "Spamhaus DROP" }],
      globalprotect: { failed: 4, sources: [{ value: "198.51.100.7", count: 4 }], users: [{ value: "alice", count: 4 }] },
      admin: [{ id: 9, ts: at, severity: "medium", rule: "Firewall configuration changed: edit rulebase security rules Allow-RDP", admin: "netadmin", client: "Web", from: "172.16.30.99", command: "edit", path: "x" }],
      recent: [], trend: [{ ts: at, value: 5 }],
    };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/paloalto/summary": () => ({ status: 200, body }),
    };
    window.history.pushState({}, "", "/paloalto");
    render(<App />);
    expect(await screen.findByText(/PA-HQ \(PA-3220, PAN-OS 11\.1\.4\)/)).toBeInTheDocument();
    expect(screen.getByLabelText("Palo Alto summary")).toHaveTextContent("Failed logins4");
    expect(screen.getByRole("region", { name: "Administrator activity" })).toHaveTextContent("netadmin");
    expect(screen.getByRole("region", { name: "Sources" })).toHaveTextContent("Spamhaus DROP");
  });

  it("shows switch events per switch and the set-up note before any arrive", async () => {
    const at = new Date(now).toISOString();
    const ev = (id: number, kind: string, label: string, cls: string, device: string, extra: object = {}) =>
      ({ id, ts: at, severity: "high", kind, label, class: cls, device, user: null, from: null, port: null, command: null, line: "raw line", ...extra });
    let body: object = { hours: 24, receiving: false, truncated: false, kpis: { switches: 0, problems: 0, failed_logins: 0, changes: 0, port_down: 0 },
      devices: [], kinds: [], problems: [], access: [], flapping: [] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: ME }),
      "GET /api/v1/switches/summary": () => ({ status: 200, body }),
    };
    window.history.pushState({}, "", "/switches");
    const first = render(<App />);
    expect(await screen.findByText("No switch events received yet")).toBeInTheDocument();
    first.unmount();
    body = { hours: 24, receiving: true, truncated: false, kpis: { switches: 2, problems: 1, failed_logins: 2, changes: 1, port_down: 3 },
      devices: [
        { name: "ATH-SW-01", address: "172.16.40.9", vendor: "Huawei", last: at, events: 8, problems: 1, logins: 1, failed_logins: 1, changes: 1, port_down: 3 },
        { name: "172.16.40.5", address: "172.16.40.5", vendor: "HP / Aruba", last: at, events: 1, problems: 0, logins: 0, failed_logins: 1, changes: 0, port_down: 0 }],
      kinds: [{ key: "loop", label: "Loop or broadcast storm", class: "problem", count: 1 }],
      problems: [ev(1, "loop", "Loop or broadcast storm", "problem", "ATH-SW-01", { port: "GigabitEthernet0/0/5" })],
      access: [ev(2, "command", "Command entered", "access", "ATH-SW-01", { user: "netadmin", command: "undo shutdown" }),
        ev(3, "login_fail", "Login failed", "access", "172.16.40.5", { user: "guest", from: "203.0.113.9" })],
      flapping: [{ device: "ATH-SW-01", port: "GigabitEthernet0/0/12", count: 3 }] };
    render(<App />);
    expect(await screen.findByLabelText("Switches summary")).toHaveTextContent("Switches reporting2");
    expect(screen.getByRole("region", { name: "Problems" })).toHaveTextContent("GigabitEthernet0/0/12 (3 times)");
    const activity = screen.getByRole("region", { name: "Administrator activity" });
    expect(activity).toHaveTextContent("guest");
    await userEvent.click(within(screen.getByRole("region", { name: "Switch list" })).getByRole("button", { name: "ATH-SW-01" }));
    expect(activity).toHaveTextContent("undo shutdown");
    expect(activity).not.toHaveTextContent("guest");
  });

  it("shows Veeam job results, tampering and machines, and the set-up note before any event arrives", async () => {
    const at = new Date(now).toISOString();
    const empty = { runs: 0, failed: 0, last_run: null, last_result: null };
    let body: object = { days: 7, receiving: false, truncated: false, servers: [],
      kpis: { jobs: 0, jobs_failed: 0, jobs_warning: 0, jobs_overdue: 0, machines: 0, machines_failed: 0, tamper: 0, malware: 0, restores: 0 },
      last_job: null, silent: false, silent_hours: 48, jobs: [], machines: [], config_backup: null, restore_tests: empty,
      tamper: [], changes: [], failures: [],
      repositories: { set_up: false, enabled: false, last_success: null, error: null, fresh: false, server: null, skipped: [], rows: [] } };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/backup/summary": () => ({ status: 200, body }),
    };
    window.history.pushState({}, "", "/backup");
    const first = render(<App />);
    expect(await screen.findByText("No Veeam events received yet")).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Repositories" })).toHaveTextContent("Free space and immutability are not read yet");
    first.unmount();
    const run = (name: string, last_result: string, extra: object = {}) =>
      ({ name, last_run: at, last_result, last_success: last_result === "failed" ? null : at, runs: 7, failed: last_result === "failed" ? 2 : 0, warnings: 0, ...extra });
    body = { days: 7, receiving: true, truncated: false, servers: [{ name: "VEEAM01", last: at }],
      kpis: { jobs: 2, jobs_failed: 1, jobs_warning: 0, jobs_overdue: 1, machines: 2, machines_failed: 1, tamper: 1, malware: 0, restores: 1 },
      last_job: at, silent: false, silent_hours: 48,
      jobs: [run("File servers", "failed", { type: "Backup", overdue: false }), run("Daily VMs", "success", { type: "Backup", overdue: true })],
      machines: [run("FS01", "failed"), run("DC01", "success")],
      config_backup: { last_run: at, last_result: "success", last_success: at },
      restore_tests: { runs: 1, failed: 0, last_run: at, last_result: "success" },
      tamper: [{ id: 1, ts: at, severity: "high", kind: "job_deleted", label: "Backup job deleted", class: "tamper", server: "VEEAM01", user: "CORP\\tempadmin", subject: "Archive", line: "Backup job Archive has been deleted" }],
      changes: [{ id: 2, ts: at, severity: "medium", kind: "login_fail", label: "Sign-in refused", class: "access", server: "VEEAM01", user: "CORP\\tempadmin", subject: null, line: "Invalid MFA code has been entered" }],
      failures: [{ id: 3, ts: at, severity: "medium", kind: "job", label: "Backup job failed", class: "job", server: "VEEAM01", user: null, subject: "File servers", line: "Backup job File servers finished with Failed." }],
      repositories: { set_up: true, enabled: true, last_success: at, error: null, fresh: true, server: { name: "VEEAM01", version: "12.3.2.4165" }, skipped: [],
        rows: [{ name: "Main", type: "Windows", host: "VEEAM01", path: "E:\\Backups", capacity_gb: 2048, free_gb: 82, free_percent: 4, immutable: false, immutable_days: null, online: true, member_of: null },
          { name: "Vault", type: "Hardened Linux", host: null, path: null, capacity_gb: 4096, free_gb: 2048, free_percent: 50, immutable: true, immutable_days: 14, online: true, member_of: null }] } };
    render(<App />);
    expect(await screen.findByLabelText("Backup summary")).toHaveTextContent("Jobs failed1of 2 job(s)");
    expect(screen.getByRole("region", { name: "Deletions and tampering" })).toHaveTextContent("CORP\\tempadmin");
    const jobs = screen.getByRole("region", { name: "Jobs" });
    expect(jobs).toHaveTextContent("stopped running");
    expect(jobs).toHaveTextContent("Restore tests (SureBackup): 1 run(s), 0 failed");
    const machines = screen.getByRole("region", { name: "Machines" });
    expect(machines).toHaveTextContent("FS01");
    expect(machines).not.toHaveTextContent("DC01");
    await userEvent.click(within(machines).getByRole("button", { name: "Show all 2 machines" }));
    expect(machines).toHaveTextContent("DC01");
    const repos = screen.getByRole("region", { name: "Repositories" });
    expect(repos).toHaveTextContent("4% 82 GB");
    expect(repos).toHaveTextContent("2.0 TB");
    expect(repos).toHaveTextContent("on, 14 days");
    expect(repos).toHaveTextContent("Backup server VEEAM01, Veeam 12.3.2.4165");
  });

  it("shows a cloud account's score, alerts, cost and savings, and the set-up note before it is added", async () => {
    const at = new Date(now).toISOString();
    let body: object = { provider: "azure", label: "Microsoft Azure", configured: false };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/cloud/azure/summary": () => ({ status: 200, body }),
      "GET /api/v1/cloud/oracle/summary": () => ({ status: 200, body: { provider: "oci", label: "Oracle Cloud", configured: false } }),
    };
    window.history.pushState({}, "", "/cloud/azure");
    const first = render(<App />);
    expect(await screen.findByText(/Not set up yet/)).toBeInTheDocument();
    first.unmount();
    body = { provider: "azure", label: "Microsoft Azure", configured: true, enabled: true, last_success: at, last_error: null,
      history: [{ d: "2026-12-01", p: 60 }, { d: "2026-12-21", p: 62.5 }],
      snapshot: { provider: "azure", checked_at: at, stale: ["cost"], missing: ["cost this month (Production): Azure rate limit (429): the next check tries again"],
        accounts: [{ id: "0a1b2c3d-1111-2222-3333-444455556666", name: "Production", state: "Enabled" }],
        score: { percent: 62.5, label: null, current: 25, max: 40 },
        controls: [{ name: "Enable MFA", current: 0, max: 10, unhealthy: 4 }],
        recommendations: [{ name: "MFA should be enabled on accounts with owner permissions", severity: "high", resources: 4, accounts: ["Production"] },
          { name: "Storage accounts should restrict network access", severity: "medium", resources: 2, accounts: ["Production"] }],
        rec_counts: { high: 1, medium: 1 },
        plans: [{ account: "Production", name: "Servers", on: false, tier: "Free" }, { account: "Production", name: "Storage", on: true, tier: "Standard" }],
        alerts: [{ id: "a1", title: "Suspicious authentication activity", severity: "high", status: "active", time: at, resource: "vm-web-01", account: "Production", url: null, description: "Many failed sign-ins followed by a success." }],
        cost: { currency: "USD", month_to_date: 640, last_month: 900, by_service: [{ name: "Virtual Machines", amount: 400 }, { name: "Storage", amount: 240 }],
          daily: [{ d: "2026-11-30", amount: 30 }, { d: "2026-12-01", amount: 40 }] },
        savings: [{ title: "Right-size or shut down underutilized virtual machines", impact: "high", resource: "vm-test-02", detail: null, account: "Production", saving: 480, currency: "USD", period: "year" },
          { title: "Consider virtual machine reserved instance", impact: "high", resource: null, detail: "Standard_D2s_v3, uaenorth, 3-year term", account: "Production", saving: 120, currency: "USD", period: "year" }] } };
    render(<App />);
    const hero = await screen.findByLabelText("Microsoft Azure summary");
    expect(hero).toHaveTextContent(/Secure score\s*62\.5%/);
    expect(hero).toHaveTextContent("25 of 40 points");
    expect(hero).toHaveTextContent("+2.5 since 2026-12-01");
    expect(hero).toHaveTextContent(/1\s*Active alerts/);
    expect(hero).toHaveTextContent(/1\s*High-severity fixes\s*2 open in total/);
    expect(hero).toHaveTextContent(/1\s*Protection off/);
    expect(hero).toHaveTextContent("$640.00");
    expect(hero).toHaveTextContent("Save up to $600.00 a year");
    expect(screen.getByRole("table", { name: "Microsoft Azure alerts" })).toHaveTextContent("Suspicious authentication activity");
    expect(screen.getByRole("region", { name: "Biggest score gains" })).toHaveTextContent(/Enable MFA\s*\+10 pts/);
    expect(screen.getByRole("region", { name: "Defender plans" })).toHaveTextContent("Servers: off");
    const recs = screen.getByRole("table", { name: "Microsoft Azure recommendations" });
    expect(recs).toHaveTextContent("Storage accounts should restrict network access");
    await userEvent.click(screen.getByRole("button", { name: "high 1" }));
    expect(recs).toHaveTextContent("MFA should be enabled");
    expect(recs).not.toHaveTextContent("Storage accounts should restrict network access");
    expect(screen.getByRole("img", { name: "Cost per day, this month and last month" })).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Cost by service list" })).toHaveTextContent(/Virtual Machines\s*63%\s*\$400\.00/);
    const savings = screen.getByRole("list", { name: "Savings" });
    expect(savings).toHaveTextContent("vm-test-02, high impact");
    expect(savings).toHaveTextContent("Standard_D2s_v3, uaenorth, 3-year term");
    expect(screen.getByRole("region", { name: "Parts not read" })).toHaveTextContent("Showing the previous values for: cost");
    // a snapshot taken before the checks below existed shows none of their panels
    expect(screen.queryByRole("region", { name: "Open to the internet" })).not.toBeInTheDocument();
    cleanup();

    // checks that need no paid plan: internet exposure, sign-in attacks, risky changes, policy
    const snapshot = (body as { snapshot: Record<string, unknown> }).snapshot;
    body = { ...body, snapshot: { ...snapshot, stale: [], missing: [],
      network: { nsgs: 3, public: 2, exposed: [{ vm: "vm-web-01", ip: "20.1.2.3", ports: ["RDP (3389)", "SSH (22)"], account: "Production" }],
        rules: [{ nsg: "nsg-web", rule: "allow-rdp", ports: ["RDP (3389)"], account: "Production", attached: 1 }] },
      signins: { available: true, why: null, failed: 28, users: 7, attacks: [
        { kind: "spray", severity: "high", subject: "198.51.100.50", time: at, count: 10, title: "Password spray from 198.51.100.50 (NL): 5 accounts tried", detail: "10 failed sign-ins" }] },
      activity: [{ time: at, what: "Command run on a virtual machine", severity: "high", caller: "ops@example.com", ip: "198.51.100.7", resource: "vm-web-01", account: "Production" },
        { time: at, what: "Public address created or changed", severity: "low", caller: "ops@example.com", ip: null, resource: "pip-web", account: "Production" }],
      policy: { resources: 7, policies: 3, assignments: [{ name: "SecurityCenterBuiltIn", resources: 7, policies: 3, account: "Production" }],
        standards: [{ name: "Microsoft cloud security benchmark", state: "Failed", passed: 20, failed: 12, account: "Production" }] } } };
    render(<App />);
    const top = await screen.findByLabelText("Microsoft Azure summary");
    expect(top).toHaveTextContent(/1\s*Open to the internet\s*of 2 public machine\(s\)/);
    expect(top).toHaveTextContent(/1\s*Sign-in attacks/);
    expect(top).toHaveTextContent(/1\s*Changes to review/);
    const open = screen.getByRole("table", { name: "Machines open to the internet" });
    expect(open).toHaveTextContent("vm-web-01");
    expect(open).toHaveTextContent("RDP (3389)");
    expect(screen.getByRole("region", { name: "Open to the internet" })).toHaveTextContent("nsg-web, rule allow-rdp: RDP (3389)");
    expect(screen.getByRole("list", { name: "Sign-in attack list" })).toHaveTextContent("Password spray from 198.51.100.50 (NL): 5 accounts tried");
    const changes = screen.getByRole("table", { name: "Microsoft Azure activity" });
    expect(changes).toHaveTextContent("Command run on a virtual machine");
    expect(changes).toHaveTextContent("ops@example.com");
    const policy = screen.getByRole("region", { name: "Policy and compliance" });
    expect(policy).toHaveTextContent("7 resource(s) do not comply, with 3 policy rule(s)");
    expect(policy).toHaveTextContent(/SecurityCenterBuiltIn\s*7 resource\(s\)/);
    expect(policy).toHaveTextContent(/Microsoft cloud security benchmark\s*20 of 32 pass/);
    expect(screen.queryByRole("region", { name: "Parts not read" })).not.toBeInTheDocument();
    cleanup();

    // sign-in logs need a licence and a permission: without them the panel says so and nothing is reported as failed
    body = { ...body, snapshot: { ...(body as { snapshot: Record<string, unknown> }).snapshot,
      network: { nsgs: 3, public: 2, exposed: [], rules: [] }, activity: [],
      signins: { available: false, why: "this tenant has no Entra ID P1 or P2 licence", failed: 0, users: 0, attacks: [] } } };
    render(<App />);
    expect(await screen.findByRole("region", { name: "Sign-in attacks" })).toHaveTextContent("Not switched on: this tenant has no Entra ID P1 or P2 licence.");
    expect(screen.getByRole("region", { name: "Open to the internet" })).toHaveTextContent("No machine can be reached on a management or database port");
    expect(screen.getByRole("region", { name: "Changes and activity" })).toHaveTextContent("No security-relevant change");
  });

  it("shows Amazon Web Services and Google Cloud with the same page, and says why a part is not offered", async () => {
    const at = new Date(now).toISOString();
    const empty = { controls: [], rec_counts: {}, advisor_counts: {}, stale: [], missing: [], savings: [], activity: [] };
    routes = {
      "GET /api/v1/auth/me": () => ({ status: 200, body: { ...ME, permissions: [...ME.permissions, "assessments.read"] } }),
      "GET /api/v1/cloud/google/summary": () => ({ status: 200, body: { provider: "gcp", label: "Google Cloud", configured: true, enabled: true, last_success: at, last_error: null, history: [],
        snapshot: { ...empty, provider: "gcp", checked_at: at, accounts: [{ id: "acme-prod-123456", name: "Acme Production", state: "Enabled" }],
          score: null, alerts: [], cost: null,
          recommendations: [{ name: "Open firewall", severity: "high", resources: 2, accounts: ["Acme Production"] }],
          plans: [{ account: "Acme Production", name: "Security Command Center", on: true, tier: "projects/acme-prod-123456" }],
          network: { nsgs: 5, public: 1, exposed: [{ vm: "web-01", ip: "34.1.2.3", ports: ["SSH (22)"], account: "acme-prod-123456" }], rules: [] },
          policy: { resources: 3, policies: 2, assignments: null, standards: [{ name: "cis 1.2", state: "Failed", passed: null, failed: 2, account: "" }] },
          unavailable: { score: "Google Cloud gives no overall security score through its API", cost: "name the billing export table on the card to show cost" } } } }),
      "GET /api/v1/cloud/aws/summary": () => ({ status: 200, body: { provider: "aws", label: "Amazon Web Services", configured: true, enabled: true, last_success: at, last_error: null, history: [],
        snapshot: { ...empty, provider: "aws", checked_at: at, accounts: [{ id: "123456789012", name: "acme-prod", state: "Enabled" }],
          score: null, alerts: [], recommendations: [], cost: null,
          plans: [{ account: "me-central-1", name: "Security Hub", on: false, tier: "me-central-1" }, { account: "account", name: "Root user MFA", on: true, tier: "IAM" }],
          network: { nsgs: 2, public: 1, exposed: [], rules: [] },
          signins: { available: true, why: null, failed: 12, users: 1, attacks: [
            { kind: "guessing", severity: "medium", subject: "admin", time: at, count: 12, title: "Password guessing against admin: 12 failed sign-ins", detail: "from 1 address(es): 203.0.113.9" }] },
          policy: { resources: 0, policies: 0, assignments: null, standards: [] },
          unavailable: { score: "Security Hub is not switched on in me-central-1", recommendations: "Security Hub is not switched on in me-central-1",
            standards: "Security Hub is not switched on in me-central-1", savings: "Cost Optimization Hub is not switched on" } } } }),
    };
    window.history.pushState({}, "", "/cloud/google");
    render(<App />);
    const hero = await screen.findByLabelText("Google Cloud summary");
    expect(hero).toHaveTextContent("Not available");
    expect(hero).toHaveTextContent("Google Cloud gives no overall security score through its API.");
    expect(hero).toHaveTextContent("Not shown: name the billing export table on the card to show cost.");
    expect(hero).toHaveTextContent(/1\s*Open to the internet/);
    expect(hero).not.toHaveTextContent("Sign-in attacks");
    expect(screen.queryByRole("region", { name: "Sign-in attacks" })).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Parts not read" })).not.toBeInTheDocument();
    const policy = screen.getByRole("region", { name: "Policy and compliance" });
    expect(policy).toHaveTextContent("3 resource(s) do not comply, with 2 check(s)");
    expect(policy).toHaveTextContent(/cis 1\.2\s*2 control\(s\) failing/);
    expect(policy).not.toHaveTextContent("Azure Policy");
    expect(screen.getByRole("region", { name: "Threat findings" })).toHaveTextContent("No active alerts");
    expect(screen.getByRole("table", { name: "Google Cloud recommendations" })).toHaveTextContent("Open firewall");
    expect(within(screen.getByRole("navigation")).getByRole("link", { name: /Amazon Web Services/ })).toBeInTheDocument();
    cleanup();

    window.history.pushState({}, "", "/cloud/aws");
    render(<App />);
    const top = await screen.findByLabelText("Amazon Web Services summary");
    expect(top).toHaveTextContent("Security Hub is not switched on in me-central-1.");
    expect(top).toHaveTextContent(/1\s*Sign-in attacks\s*last 48 hours/);
    expect(top).toHaveTextContent(/1\s*Protection off\s*of 2 plan\(s\)/);
    expect(screen.getByRole("list", { name: "Sign-in attack list" })).toHaveTextContent("Password guessing against admin: 12 failed sign-ins");
    expect(screen.getByRole("region", { name: "Policy and compliance" })).toHaveTextContent("Not available: Security Hub is not switched on in me-central-1.");
    expect(screen.getByRole("region", { name: "Security Hub failed controls" })).toHaveTextContent("Not available: Security Hub is not switched on in me-central-1.");
    expect(screen.getByRole("region", { name: "Cost Optimization Hub savings" })).toHaveTextContent("Not available: Cost Optimization Hub is not switched on.");
    expect(screen.getByRole("region", { name: "Basic protection" })).toHaveTextContent("Security Hub: off");
  });
});
