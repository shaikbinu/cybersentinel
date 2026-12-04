import { Icon } from "../components/Icon";
import type { NavItem } from "../nav";

export function ComingSoon({ item }: { item: NavItem }) {
  return (
    <div className="coming">
      <div className="coming-icon"><Icon name={item.icon} size={40} /></div>
      <h1>{item.label}</h1>
      <p className="muted">{item.about}</p>
      <span className="chip idle">Coming soon</span>
      <p className="small muted">This area activates when its data source is connected. Access is already set by your role.</p>
    </div>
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
