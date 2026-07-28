import { useEffect, useState } from "react";
import { NavLink } from "react-router-dom";
import { listProjects } from "../api/client.js";

const NAV_ITEMS = [
  { to: "/", label: "New scan", icon: "＋", end: true },
  { to: "/projects", label: "Projects", icon: "📁", end: true },
];

export default function Sidebar({ collapsed }) {
  const [recent, setRecent] = useState(null);

  useEffect(() => {
    listProjects()
      .then((projects) => setRecent(projects.slice(0, 6)))
      .catch(() => setRecent([]));
  }, []);

  return (
    <aside className={`sidebar ${collapsed ? "sidebar-collapsed" : ""}`} aria-label="Sidebar">
      <div className="sidebar-inner">
        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) => `sidebar-link ${isActive ? "active" : ""}`}
            >
              <span className="sidebar-link-icon">{item.icon}</span>
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-section">
          <div className="sidebar-section-title">Recent projects</div>

          {recent === null && <div className="sidebar-empty">Loading…</div>}
          {recent && recent.length === 0 && (
            <div className="sidebar-empty">No projects yet — start a scan to create one.</div>
          )}

          {recent && recent.length > 0 && (
            <div className="sidebar-recent-list">
              {recent.map((p) => (
                <NavLink key={p.id} to={`/projects/${p.id}`} className="sidebar-recent-item">
                  <span className="sidebar-recent-dot" />
                  <span className="sidebar-recent-name">{p.name}</span>
                </NavLink>
              ))}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
