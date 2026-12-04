// Cyber Sentinel mark: a hexagonal guard frame around a radar scope with a sweep and a contact.
export function Logo({ size = 34, animate = false }: { size?: number; animate?: boolean }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" className={animate ? "logo logo-live" : "logo"}>
      <defs>
        <linearGradient id="cs-frame" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#5eead4" />
          <stop offset="1" stopColor="#0ea5e9" />
        </linearGradient>
        <radialGradient id="cs-core" cx="0.5" cy="0.5" r="0.5">
          <stop offset="0" stopColor="#0d2a3a" />
          <stop offset="1" stopColor="#06121f" />
        </radialGradient>
        <linearGradient id="cs-sweep" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#22d3c5" stopOpacity="0" />
          <stop offset="1" stopColor="#22d3c5" stopOpacity="0.75" />
        </linearGradient>
      </defs>
      <path d="M32 3 57 17.5v29L32 61 7 46.5v-29z" fill="url(#cs-core)" stroke="url(#cs-frame)" strokeWidth="3" strokeLinejoin="round" />
      <path d="M32 9.5 51.5 20.8v22.4L32 54.5 12.5 43.2V20.8z" fill="none" stroke="#1e3a52" strokeWidth="1" />
      <circle cx="32" cy="32" r="15" fill="none" stroke="#22d3c5" strokeOpacity="0.35" strokeWidth="1.2" />
      <circle cx="32" cy="32" r="8.5" fill="none" stroke="#22d3c5" strokeOpacity="0.35" strokeWidth="1.2" />
      <g className="logo-sweep">
        <path d="M32 32 L32 17 A15 15 0 0 1 45 24.5 Z" fill="url(#cs-sweep)" />
        <line x1="32" y1="32" x2="45" y2="24.5" stroke="#5eead4" strokeWidth="1.6" strokeLinecap="round" />
      </g>
      <circle cx="40.5" cy="21.5" r="2.2" fill="#f43f5e" />
      <circle cx="32" cy="32" r="2.6" fill="#5eead4" />
    </svg>
  );
}

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className="brand">
      <Logo animate />
      {!compact && (
        <span className="wordmark">
          <span className="sr-only">Cyber Sentinel</span>
          <span className="wm-top" aria-hidden="true">CYBER</span>
          <span className="wm-main" aria-hidden="true">SENTINEL</span>
        </span>
      )}
    </div>
  );
}
