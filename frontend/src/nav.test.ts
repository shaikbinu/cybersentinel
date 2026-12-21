import { describe, expect, it } from "vitest";
import { ALL_ITEMS, NAV, visibleNav } from "./nav";

const labels = (perms: string[]) => visibleNav(perms).flatMap((g) => g.items.map((i) => i.label));

describe("navigation", () => {
  it("covers every area from the design, grouped by SOC function", () => {
    expect(NAV.map((g) => g.title)).toEqual(["Operations", "Threat", "Identity", "Exposure", "Cloud", "Governance", "Administration"]);
    const all = ALL_ITEMS.map((i) => i.label);
    for (const area of ["Overview", "Alerts", "Incidents", "AI Analyst", "Threat Hunting", "Active Directory",
      "Password Audit", "M365 Security", "Network Security", "Endpoint Security", "Vulnerabilities", "Attack Surface",
      "Email Security", "Backup Security", "Threat Intelligence", "Compliance", "Security Validation", "Response",
      "Reports", "Integrations", "Users and roles", "Audit log"]) {
      expect(all).toContain(area);
    }
    expect(new Set(ALL_ITEMS.map((i) => i.path)).size).toBe(ALL_ITEMS.length);
  });

  it("has no numbering or build labels in what users see", () => {
    for (const i of ALL_ITEMS) {
      expect(i.label).not.toMatch(/^\d|module|\bM\d{1,2}\b/i);
      expect(i.about).not.toMatch(/module|\bM\d/i);
    }
  });

  it("hides incident areas from a platform administrator (no incident data by default)", () => {
    const l = labels(["dashboard.read", "users.manage", "audit.read", "connectors.manage", "settings.manage", "ai.providers.manage"]);
    expect(l).toContain("Integrations");
    expect(l).toContain("Users and roles");
    expect(l).not.toContain("Incidents");
  });

  it("shows a viewer only read areas and the audit log", () => {
    const groups = visibleNav(["dashboard.read", "incidents.read", "assessments.read", "reports.read", "audit.read"]);
    const admin = groups.find((g) => g.title === "Administration");
    expect(admin?.items.map((c) => c.label)).toEqual(["Audit log", "Platform health"]);
    expect(groups.flatMap((g) => g.items.map((i) => i.label))).not.toContain("Response");
  });

  it("never shows a hosting or development company name", () => {
    expect(JSON.stringify(NAV).toLowerCase()).not.toContain(["asp", "gulf"].join(""));
  });
});
