import { useEffect, useState } from "react";
import { Link, Outlet } from "react-router-dom";
import Sidebar from "./Sidebar.jsx";

function getInitialTheme() {
  return localStorage.getItem("theme") || "system";
}

function getInitialSidebarCollapsed() {
  return localStorage.getItem("sidebarCollapsed") === "true";
}

export default function Layout() {
  const [theme, setTheme] = useState(getInitialTheme);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(getInitialSidebarCollapsed);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") {
      root.removeAttribute("data-theme");
    } else {
      root.setAttribute("data-theme", theme);
    }
    localStorage.setItem("theme", theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem("sidebarCollapsed", String(sidebarCollapsed));
  }, [sidebarCollapsed]);

  const cycleTheme = () => {
    setTheme((t) => (t === "system" ? "dark" : t === "dark" ? "light" : "system"));
  };

  const themeLabel = theme === "system" ? "Auto" : theme === "dark" ? "Dark" : "Light";

  return (
    <div className="app-shell">
      <header className="app-header">
        <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <button
            className="sidebar-toggle"
            onClick={() => setSidebarCollapsed((c) => !c)}
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-expanded={!sidebarCollapsed}
          >
            ☰
          </button>
          <Link to="/" className="brand">
            <span className="brand-mark">🛡</span>
            AI-Powered Security Copilot
          </Link>
        </div>
        <div className="header-actions">
          <button className="theme-toggle" onClick={cycleTheme} title="Toggle theme">
            {themeLabel} theme
          </button>
        </div>
      </header>
      <div className="app-body">
        <Sidebar collapsed={sidebarCollapsed} />
        <main className="app-main">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
