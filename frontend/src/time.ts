// Times are shown in the deployment's time zone (from the API), not the viewing PC's, so a wall display
// and every analyst see the same clock. The server clock offset is applied once at sign-in.

let zone = "UTC";
let offsetMs = 0;

export function setClock(displayTimezone: string, serverTime: string) {
  try {
    new Intl.DateTimeFormat([], { timeZone: displayTimezone });
    zone = displayTimezone;
  } catch {
    zone = "UTC";
  }
  const server = Date.parse(serverTime);
  if (!Number.isNaN(server)) offsetMs = server - Date.now();
}

export function now(): Date {
  return new Date(Date.now() + offsetMs);
}

export function displayZone(): string {
  return zone;
}

export function fmtTime(value: string | Date, seconds = false): string {
  return new Date(value).toLocaleTimeString([], { timeZone: zone, hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}) });
}

export function fmtDate(value: string | Date): string {
  return new Date(value).toLocaleDateString([], { timeZone: zone, weekday: "short", day: "numeric", month: "short" });
}

export function fmtDay(value: string | Date): string {
  return new Date(value).toLocaleDateString([], { timeZone: zone, day: "numeric", month: "short", year: "numeric" });
}

export function fmtDateTime(value: string | Date): string {
  return new Date(value).toLocaleString([], { timeZone: zone, day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function ago(value: string | Date): string {
  const s = Math.max(0, (now().getTime() - new Date(value).getTime()) / 1000);
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return d === 1 ? "yesterday" : `${d} days ago`;
}
