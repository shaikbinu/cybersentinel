import type { NavItem } from "../nav";

export function ComingSoon({ item }: { item: NavItem }) {
  return (
    <>
      <h1>{item.label}</h1>
      <div className="card empty">
        <p>This area is part of the plan and arrives with <strong>module {item.module}</strong> of Phase 2.</p>
        <p className="muted small">Your access to it is already set by your role.</p>
      </div>
    </>
  );
}

export function NotFound() {
  return (
    <>
      <h1>Not found</h1>
      <p className="muted">This page does not exist, or your role does not include it.</p>
    </>
  );
}
