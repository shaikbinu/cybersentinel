// Console look: "glass" (frosted panels, the default) or "classic" (flat panels). A per-browser preference only;
// it changes styling, never what a page shows. glass.css applies only under html[data-theme="glass"].

export type Theme = "glass" | "classic";

const KEY = "cs-theme";

export function getTheme(): Theme {
  try {
    return localStorage.getItem(KEY) === "classic" ? "classic" : "glass";
  } catch {
    return "glass";
  }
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
