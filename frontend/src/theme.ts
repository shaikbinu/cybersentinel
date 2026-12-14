// Console look: "command" (neon command center, the default), "glass" (frosted panels) or "classic" (flat panels).
// A per-browser preference only; it changes styling, never what a page shows. glass.css applies only under
// html[data-theme="glass"], the console-wide part of command.css only under html[data-theme="command"].

export type Theme = "command" | "glass" | "classic";

export const THEMES: Theme[] = ["command", "glass", "classic"];
export const THEME_NAMES: Record<Theme, string> = { command: "Command look", glass: "Glass look", classic: "Classic look" };

const KEY = "cs-theme";

export function getTheme(): Theme {
  try {
    const t = localStorage.getItem(KEY);
    return t === "glass" || t === "classic" ? t : "command";
  } catch {
    return "command";
  }
}

export function nextTheme(t: Theme): Theme {
  return THEMES[(THEMES.indexOf(t) + 1) % THEMES.length];
}

export function applyTheme(t: Theme): void {
  document.documentElement.dataset.theme = t;
}

export function setTheme(t: Theme): void {
  try {
    localStorage.setItem(KEY, t);
  } catch {
    // storage switched off: the choice lasts until the page is reloaded
  }
  applyTheme(t);
}
