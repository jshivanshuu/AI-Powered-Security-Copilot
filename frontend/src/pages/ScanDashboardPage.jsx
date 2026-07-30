import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  explainAllVulnerabilities,
  getProject,
  getScan,
  getScanSummary,
  getRepositoryOverview,
  listVulnerabilities,
  scanReportUrl,
} from "../api/client.js";
import Spinner from "../components/Spinner.jsx";
import EmptyState from "../components/EmptyState.jsx";
import StatTile from "../components/StatTile.jsx";
import Meter from "../components/Meter.jsx";
import SeverityBarChart from "../components/SeverityBarChart.jsx";
import CategoryBarChart from "../components/CategoryBarChart.jsx";
import { SeverityBadge } from "../components/Badge.jsx";
import { SEVERITY_ORDER, formatDate, severityMeta, truncatePath } from "../utils/format.js";

const ACTIVE_STATUSES = new Set(["pending", "running"]);

export default function ScanDashboardPage() {
  const { projectId, scanId } = useParams();
  const navigate = useNavigate();

  const [project, setProject] = useState(null);
  const [scan, setScan] = useState(null);
  const [summary, setSummary] = useState(null);
  const [vulns, setVulns] = useState(null);
  const [overview, setOverview] = useState(null);
  const [error, setError] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [categoryFilter, setCategoryFilter] = useState("");
  const [sort, setSort] = useState({ key: "severity", dir: "desc" });
  const [explainAllLoading, setExplainAllLoading] = useState(false);
  const pollRef = useRef(null);

  const loadProject = useCallback(() => {
    getProject(projectId).then(setProject).catch(() => {});
  }, [projectId]);

  const loadScan = useCallback(() => {
    getScan(scanId).then(setScan).catch((e) => setError(e.message));
  }, [scanId]);

  const loadSummary = useCallback(() => {
    getScanSummary(scanId).then(setSummary).catch(() => {});
  }, [scanId]);

  const loadVulns = useCallback(() => {
    listVulnerabilities(scanId)
      .then(setVulns)
      .catch((e) => setError(e.message));
  }, [scanId]);
  const loadOverview = useCallback(() => getRepositoryOverview(scanId).then(setOverview).catch(() => {}), [scanId]);

  useEffect(() => {
    loadProject();
    loadScan();
    loadSummary();
    loadVulns();
    loadOverview();
  }, [loadProject, loadScan, loadSummary, loadVulns, loadOverview]);

  // Poll while the scan itself is still running.
  useEffect(() => {
    const active = scan && ACTIVE_STATUSES.has(scan.status);
    if (active && !pollRef.current) {
      pollRef.current = setInterval(() => {
        loadScan();
        loadSummary();
        loadVulns();
        loadOverview();
      }, 2500);
    }
    if (!active && pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
    return () => {
      if (pollRef.current) {
        clearInterval(pollRef.current);
        pollRef.current = null;
      }
    };
  }, [scan, loadScan, loadSummary, loadVulns, loadOverview]);

  const handleExplainAll = async () => {
    setExplainAllLoading(true);
    setError(null);
    try {
      await explainAllVulnerabilities(scanId);
      let attempts = 0;
      const poll = setInterval(() => {
        attempts += 1;
        loadVulns();
        if (attempts >= 8) clearInterval(poll);
      }, 3000);
    } catch (e) {
      setError(e.message);
    } finally {
      setExplainAllLoading(false);
    }
  };

  const categories = useMemo(() => {
    if (!vulns) return [];
    return [...new Set(vulns.map((v) => v.owasp_category).filter(Boolean))].sort();
  }, [vulns]);

  const visibleVulns = useMemo(() => {
    if (!vulns) return null;
    let rows = vulns;
    if (severityFilter) rows = rows.filter((v) => v.severity === severityFilter);
    if (categoryFilter) rows = rows.filter((v) => v.owasp_category === categoryFilter);

    const dir = sort.dir === "asc" ? 1 : -1;
    rows = [...rows].sort((a, b) => {
      if (sort.key === "severity") {
        return (SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)) * dir;
      }
      if (sort.key === "file") {
        return a.file_path.localeCompare(b.file_path) * dir;
      }
      if (sort.key === "status") {
        return ((a.ai_explained_at ? 1 : 0) - (b.ai_explained_at ? 1 : 0)) * dir;
      }
      return 0;
    });
    return rows;
  }, [vulns, severityFilter, categoryFilter, sort]);

  const toggleSort = (key) => {
    setSort((prev) =>
      prev.key === key ? { key, dir: prev.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }
    );
  };

  if (!scan) {
    return error ? <div className="error-banner">{error}</div> : <Spinner label="Loading scan…" />;
  }

  return (
    <div>
      <div className="breadcrumbs">
        <Link to="/projects">Projects</Link> /{" "}
        <Link to={`/projects/${projectId}`}>{project?.name || "Project"}</Link> / Dashboard
      </div>

      <div className="page-header">
        <div>
          <h1 className="page-title">{project?.name || "Scan report"}</h1>
          <p className="page-subtitle">
            Started {formatDate(scan.started_at)} · {scan.files_scanned} files scanned
          </p>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={handleExplainAll} disabled={explainAllLoading || scan.status !== "completed"}>
            {explainAllLoading ? "Starting…" : "✨ AI-explain all findings"}
          </button>
          <a className="btn btn-primary" href={scanReportUrl(scanId)} download>
            ⬇ Download report
          </a>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {scan.status !== "completed" && scan.status !== "failed" && (
        <div className="card">
          <Spinner label={`Scan is ${scan.status}… this page updates automatically.`} />
        </div>
      )}

      {scan.status === "failed" && <div className="error-banner">Scan failed: {scan.error_message}</div>}

      {scan.status === "completed" && (
        <>
          <div className="card">
            <div className="card-title">Security score</div>
            <Meter score={scan.security_score} riskLevel={scan.risk_level} />
          </div>

          {overview && (
            <>
              <div className="stat-row" style={{ marginTop: 16 }}>
                <StatTile label="Repository files" value={overview.total_files} />
                <StatTile label="Lines of code" value={overview.lines_of_code} />
                <StatTile label="Secrets exposed" value={overview.secret_count} color="var(--status-critical)" />
                <StatTile label="Dependency risks" value={overview.dependency_count} color="var(--status-warning)" />
                <StatTile label="Configuration issues" value={overview.configuration_count} />
              </div>
              <div className="grid grid-cols-2" style={{ marginBottom: 16 }}>
                <div className="card" style={{ margin: 0 }}>
                  <div className="card-title">Repository overview</div>
                  <p className="overview-line"><b>Languages:</b> {overview.languages.join(", ") || "Not detected"}</p>
                  <p className="overview-line"><b>Frameworks:</b> {overview.frameworks.join(", ") || "Not detected"}</p>
                  <p className="overview-line"><b>Entry points:</b> {overview.entry_points.join(", ") || "Not detected"}</p>
                </div>
                <div className="card" style={{ margin: 0 }}>
                  <div className="card-title">Assessment coverage</div>
                  <p className="overview-line">Static analysis, secret detection, dependency hygiene, and configuration security run in parallel.</p>
                  <p className="overview-line"><b>Manifests:</b> {overview.dependency_files.join(", ") || "None found"}</p>
                </div>
              </div>
              <div className="assessment-links">
                <Link className="btn btn-sm" to={`/projects/${projectId}/scans/${scanId}/dependencies`}>Dependency analysis</Link>
                <Link className="btn btn-sm" to={`/projects/${projectId}/scans/${scanId}/secrets`}>Secret management</Link>
                <Link className="btn btn-sm" to={`/projects/${projectId}/scans/${scanId}/configuration`}>Configuration security</Link>
              </div>
            </>
          )}

          {summary && (
            <div className="stat-row" style={{ marginTop: 16 }}>
              <StatTile label="Total findings" value={summary.total} />
              <StatTile label="Critical" value={summary.critical} color="var(--status-critical)" />
              <StatTile label="High" value={summary.high} color="var(--status-serious)" />
              <StatTile label="Medium" value={summary.medium} color="var(--status-warning)" />
              <StatTile label="Low" value={summary.low} />
            </div>
          )}

          <div className="grid grid-cols-2" style={{ marginBottom: 16 }}>
            <div className="card" style={{ margin: 0 }}>
              <div className="card-title">Findings by severity</div>
              {summary && <SeverityBarChart counts={summary} />}
            </div>
            <div className="card" style={{ margin: 0 }}>
              <div className="card-title">Most common categories</div>
              {vulns && <CategoryBarChart vulnerabilities={vulns} />}
            </div>
          </div>

          <div className="card">
            <div className="card-title">Findings</div>

            <div className="filter-row">
              <button className={`filter-chip ${!severityFilter ? "active" : ""}`} onClick={() => setSeverityFilter(null)}>
                All
              </button>
              {SEVERITY_ORDER.map((sev) => (
                <button
                  key={sev}
                  className={`filter-chip ${severityFilter === sev ? "active" : ""}`}
                  onClick={() => setSeverityFilter(sev)}
                >
                  {severityMeta(sev).label}
                </button>
              ))}

              {categories.length > 0 && (
                <select
                  className="category-filter-select"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                >
                  <option value="">All categories</option>
                  {categories.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              )}
            </div>

            {visibleVulns === null && <Spinner label="Loading findings…" />}

            {visibleVulns && visibleVulns.length === 0 && (
              <EmptyState icon="✅" title="No findings" message="Nothing matched this filter." />
            )}

            {visibleVulns && visibleVulns.length > 0 && (
              <table className="vuln-table">
                <thead>
                  <tr>
                    <th className="sortable" onClick={() => toggleSort("severity")}>
                      Severity <SortIndicator active={sort.key === "severity"} dir={sort.dir} />
                    </th>
                    <th>Finding</th>
                    <th className="sortable" onClick={() => toggleSort("file")}>
                      Location <SortIndicator active={sort.key === "file"} dir={sort.dir} />
                    </th>
                    <th>OWASP</th>
                    <th className="sortable" onClick={() => toggleSort("status")}>
                      Status <SortIndicator active={sort.key === "status"} dir={sort.dir} />
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {visibleVulns.map((v) => (
                    <tr
                      key={v.id}
                      className="vuln-row"
                      onClick={() => navigate(`/projects/${projectId}/scans/${scanId}/vulnerabilities/${v.id}`)}
                    >
                      <td>
                        <SeverityBadge severity={v.severity} meta={severityMeta(v.severity)} />
                      </td>
                      <td>
                        <div style={{ fontWeight: 550 }}>{v.title}</div>
                        <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{v.rule_id}</div>
                      </td>
                      <td className="vuln-file">
                        {truncatePath(v.file_path)}:{v.line_number}
                      </td>
                      <td style={{ fontSize: 12, color: "var(--text-muted)" }}>{v.owasp_category || "—"}</td>
                      <td>
                        {v.ai_explained_at ? (
                          <span style={{ color: "var(--status-good)" }}>✓ Explained</span>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>Not analyzed</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function SortIndicator({ active, dir }) {
  if (!active) return null;
  return <span style={{ marginLeft: 4 }}>{dir === "asc" ? "↑" : "↓"}</span>;
}
