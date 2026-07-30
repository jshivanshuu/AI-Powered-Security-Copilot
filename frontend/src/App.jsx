import { Route, Routes } from "react-router-dom";
import Layout from "./components/Layout.jsx";
import LandingPage from "./pages/LandingPage.jsx";
import ProjectsPage from "./pages/ProjectsPage.jsx";
import ScanHistoryPage from "./pages/ScanHistoryPage.jsx";
import ScanProgressPage from "./pages/ScanProgressPage.jsx";
import ScanDashboardPage from "./pages/ScanDashboardPage.jsx";
import VulnerabilityDetailPage from "./pages/VulnerabilityDetailPage.jsx";
import NotFoundPage from "./pages/NotFoundPage.jsx";
import SpecializedFindingsPage from "./pages/SpecializedFindingsPage.jsx";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<LandingPage />} />
        <Route path="/projects" element={<ProjectsPage />} />
        <Route path="/projects/:projectId" element={<ScanHistoryPage />} />
        <Route path="/projects/:projectId/scans/:scanId/progress" element={<ScanProgressPage />} />
        <Route path="/projects/:projectId/scans/:scanId" element={<ScanDashboardPage />} />
        <Route path="/projects/:projectId/scans/:scanId/:kind" element={<SpecializedFindingsPage />} />
        <Route
          path="/projects/:projectId/scans/:scanId/vulnerabilities/:vulnId"
          element={<VulnerabilityDetailPage />}
        />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
