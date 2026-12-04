import { describe, expect, it } from "vitest";
import { applyMotion, getMotion, setMotion } from "./motion";

describe("animation preference", () => {
  it("defaults to on, even when the OS asks for reduced motion", () => {
    applyMotion("u1");
    expect(getMotion()).toBe("on");
    expect(document.documentElement.dataset.motion).toBe("on");
  });
  it("stores the choice per user", () => {
    applyMotion("u2");
    setMotion("auto");
    expect(document.documentElement.dataset.motion).toBe("auto");
    applyMotion("u3");
    expect(getMotion()).toBe("on");
    applyMotion("u2");
    expect(getMotion()).toBe("auto");
  });
});
