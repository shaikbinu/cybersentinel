// Animation preference. Remote desktop sessions (RDP, Citrix) often turn Windows "animation effects" off, which makes
// browsers report prefers-reduced-motion: reduce. The live SOC visuals (ticker, radar) therefore animate by default;
// "auto" follows the operating system setting and "off" stops all motion. Stored per user in this browser.

export type Motion = "on" | "auto" | "off";
const KEY = "cs-motion:";
let user = "";

function read(u: string): Motion {
  try {
    const v = window.localStorage.getItem(KEY + u);
    return v === "auto" || v === "off" ? v : "on";
  } catch {
    return "on";
  }
}

export function applyMotion(username: string) {
  user = username;
  document.documentElement.dataset.motion = read(user);
}

export function getMotion(): Motion {
  return read(user);
}

export function setMotion(m: Motion) {
  try {
    window.localStorage.setItem(KEY + user, m);
  } catch {
    /* storage unavailable: the choice applies to this page only */
  }
  document.documentElement.dataset.motion = m;
}
