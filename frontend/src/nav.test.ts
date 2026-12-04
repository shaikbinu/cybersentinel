import { describe, expect, it } from "vitest";
import { NAV, visibleNav } from "./nav";

describe("navigation", () => {
  it("has the 21 items from the design, numbered in order", () => {
    expect(NAV.map((i) => i.n)).toEqual(Array.from({ length: 21 }, (_, k) => k + 1));
    expect(NAV[0].label).toBe("Overview");
    expect(NAV[20].label).toBe("Administration");
  });

  it("hides incident areas from a platform administrator (no incident data by default)", () => {
    const perms = ["dashboard.read", "users.manage", "audit.read", "connectors.manage", "settings.manage", "ai.providers.manage"];
    const labels = visibleNav(perms).map((i) => i.label);
    expect(labels).toContain("Administration");
    expect(labels).toContain("Integrations");
    expect(labels).not.toContain("Incidents");
  });

  it("shows a viewer only read areas and the audit log", () => {
    const perms = ["dashboard.read", "incidents.read", "assessments.read", "reports.read", "audit.read"];
    const nav = visibleNav(perms);
    const admin = nav.find((i) => i.label === "Administration");
    expect(admin?.children?.map((c) => c.label)).toEqual(["Audit log", "Platform health"]);
    expect(nav.map((i) => i.label)).not.toContain("Response");
  });

  it("never shows a hosting or development company name", () => {
    const text = JSON.stringify(NAV).toLowerCase();
    expect(text).not.toContain(["asp", "gulf"].join(""));
  });
});
