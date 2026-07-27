import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  explainAllVulnerabilities,
  explainVulnerability,
  getScan,
  getScanSummary,
  listVulnerabilities,
  scanReportUrl,
} from "../api/client.js";
import Spinner from "../components/Spinner.jsx";
import EmptyState from "../components/EmptyState.jsx";
import StatTile from "../components/StatTile.jsx";
import Meter from "../components/Meter.jsx";
import SeverityBarChart from "../components/SeverityBarChart.jsx";
import { SeverityBadge } from "../components/Badge.jsx";
import { SEVERITY_ORDER, formatDate, severityMeta, truncatePath } from "../utils/format.js";

const ACTIVE_STATUSES = new Set(["pending", "running"]);

export default function ScanDetailPage() {
  const { projectId, scanId } = useParams();

  const [scan, setScan] = useState(null);
  const [summary, setSummary] = useState(null);
  const [vulns, setVulns] = useState(null);
  const [error, setError] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [expandedId, setExpandedId] = useState(null);
  const [explainingIds, setExplainingIds] = useState(() => new Set());
  const [explainAllLoading, setExplainAllLoading] = useState(false);
  const pollRef = useRef(null);

  const loadScan = useCallback(() => {
    getScan(scanId).then(setScan).catch((e) => setError(e.message));
  }, [scanId]);

  const loadSummary = useCallback(() => {
    getScanSummary(scanId).then(setSummary).catch(() => {});
  }, [scanId]);

  const loadVulns = useCallback(() => {
    listVulnerabilities(scanId, severityFilter || undefined)
      .then(setVulns)
      .catch((e) => setError(e.message));
  }, [scanId, severityFilter]);

  useEffect(() => {
    loadScan();
    loadSummary();
  }, [loadScan, loadSummary]);

  useEffect(() => {
    loadVulns();
  }, [loadVulns]);

  // Poll while the scan itself is still running.
  useEffect(() => {
    const active = scan && ACTIVE_STATUSES.has(scan.status);
    if (active && !pollRef.current) {
      pollRef.current = setInterval(() => {
        loadScan();
        loadSummary();
        loadVulns();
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
  }, [scan, loadScan, loadSummary, loadVulns]);

  const handleExplain = async (vulnId) => {
    setExplainingIds((prev) => new Set(prev).add(vulnId));
    setError(null);
    try {
      const updated = await explainVulnerability(vulnId);
      setVulns((prev) => prev.map((v) => (v.id === vulnId ? updated : v)));
    } catch (e) {
      setError(e.message);
    } finally {
      setExplainingIds((prev) => {
        const next = new Set(prev);
        next.delete(vulnId);
        return next;
      });
    }
  };

  const handleExplainAll = async () => {
    setExplainAllLoading(true);
    setError(null);
    try {
      await explainAllVulnerabilities(scanId);
      // Background job — poll a few times to pick up results as they land.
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

  if (!scan) {
    return error ? <div className="error-banner">{error}</div> : <Spinner label="Loading scan…" />;
  }

  return (
    <div>
      <div className="breadcrumbs">
        <Link to="/">Projects</Link> / <Link to={`/projects/${projectId}`}>Project</Link> / Scan
      </div>

      <div className="page-header">
        <div>
          <h1 className="page-title">Scan report</h1>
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

          {summary && (
            <div className="stat-row" style={{ marginTop: 16 }}>
              <StatTile label="Total findings" value={summary.total} />
              <StatTile label="Critical" value={summary.critical} color="var(--status-critical)" />
              <StatTile label="High" value={summary.high} color="var(--status-serious)" />
              <StatTile label="Medium" value={summary.medium} color="var(--status-warning)" />
              <StatTile label="Low" value={summary.low} />
            </div>
          )}

          <div className="card">
            <div className="card-title">Findings by severity</div>
            {summary && <SeverityBarChart counts={summary} />}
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
            </div>

            {vulns === null && <Spinner label="Loading findings…" />}

            {vulns && vulns.length === 0 && (
              <EmptyState icon="✅" title="No findings" message="Nothing matched this filter." />
            )}

            {vulns && vulns.length > 0 && (
              <table className="vuln-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Location</th>
                    <th>OWASP</th>
                    <th>AI</th>
                  </tr>
                </thead>
                <tbody>
                  {vulns.map((v) => (
                    <VulnRow
                      key={v.id}
                      vuln={v}
                      expanded={expandedId === v.id}
                      onToggle={() => setExpandedId(expandedId === v.id ? null : v.id)}
                      onExplain={() => handleExplain(v.id)}
                      explaining={explainingIds.has(v.id)}
                    />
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

function VulnRow({ vuln, expanded, onToggle, onExplain, explaining }) {
  const meta = severityMeta(vuln.severity);
  return (
    <>
      <tr className="vuln-row" onClick={onToggle}>
        <td>
          <SeverityBadge severity={vuln.severity} meta={meta} />
        </td>
        <td>
          <div style={{ fontWeight: 550 }}>{vuln.title}</div>
          <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{vuln.rule_id}</div>
        </td>
        <td className="vuln-file">
          {truncatePath(vuln.file_path)}:{vuln.line_number}
        </td>
        <td style={{ fontSize: 12, color: "var(--text-muted)" }}>{vuln.owasp_category || "—"}</td>
        <td>{vuln.ai_explained_at ? <span style={{ color: "var(--status-good)" }}>✓ Explained</span> : "—"}</td>
      </tr>
      {expanded && (
        <tr className="vuln-detail">
          <td colSpan={5}>
            {vuln.code_snippet && (
              <div style={{ marginBottom: 14 }}>
                <h4>Code</h4>
                <pre className="code-block">{vuln.code_snippet}</pre>
              </div>
            )}

            {vuln.description && (
              <div style={{ marginBottom: 14 }}>
                <h4>Scanner description</h4>
                <p>{vuln.description}</p>
              </div>
            )}

            {vuln.ai_explanation ? (
              <div className="vuln-detail-grid">
                <div className="vuln-detail-section">
                  <h4>What this means</h4>
                  <p>{vuln.ai_explanation}</p>
                </div>
                <div className="vuln-detail-section">
                  <h4>Impact</h4>
                  <p>{vuln.ai_impact}</p>
                </div>
                <div className="vuln-detail-section">
                  <h4>Attack scenario</h4>
                  <p>{vuln.ai_attack_scenario}</p>
                </div>
                <div className="vuln-detail-section">
                  <h4>Remediation</h4>
                  <p>{vuln.ai_remediation_summary}</p>
                </div>
                {vuln.ai_remediation_code && (
                  <div className="vuln-detail-section" style={{ gridColumn: "1 / -1" }}>
                    <h4>Suggested fix</h4>
                    <pre className="code-block">{vuln.ai_remediation_code}</pre>
                  </div>
                )}
              </div>
            ) : (
              <button
                className="btn btn-primary btn-sm"
                onClick={(e) => {
                  e.stopPropagation();
                  onExplain();
                }}
                disabled={explaining}
              >
                {explaining ? "Analyzing with Claude…" : "✨ Explain with AI"}
              </button>
            )}
          </td>
        </tr>
      )}
    </>
  );
}
