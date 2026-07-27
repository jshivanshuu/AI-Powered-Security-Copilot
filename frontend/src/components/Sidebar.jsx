/**
 * Intentionally empty for now — structural shell only. Content (nav
 * sections, links, widgets) gets added later on request.
 */
export default function Sidebar({ collapsed }) {
  return <aside className={`sidebar ${collapsed ? "sidebar-collapsed" : ""}`} aria-label="Sidebar" />;
}
