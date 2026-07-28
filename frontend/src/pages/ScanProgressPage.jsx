import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { getScan, getScanSummary } from "../api/client.js";
import StageChecklist from "../components/StageChecklist.jsx";
import EmptyState from "../components/EmptyState.jsx";
import { SEVERITY_ORDER, severityMeta } from "../utils/format.js";

export default function ScanProgressPage() {
  const { projectId, scanId } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState(null);
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState(null);
  const pollRef = useRef(null);
  const redirectRef = useRef(null);

  const loadScan = useCallback(() => {
    getScan(scanId)
      .then(setScan)
      .catch((e) => setError(e.message));
    getScanSummary(scanId)
      .then(setSummary)
      .catch(() => {});
  }, [scanId]);

  useEffect(() => {
    loadScan();
    pollRef.current = setInterval(loadScan, 1500);
    return () => clearInterval(pollRef.current);
  }, [loadScan]);

  useEffect(() => {
    if (!scan) return;
    if (scan.status === "completed" && !redirectRef.current) {
      clearInterval(pollRef.current);
      redirectRef.current = setTimeout(() => {
        navigate(`/projects/${projectId}/scans/${scanId}`);
      }, 700);
    }
    if (scan.status === "failed" && pollRef.current) {
      clearInterval(pollRef.current);
    }
    return () => clearTimeout(redirectRef.current);
  }, [scan, navigate, projectId, scanId]);

  if (error) {
    return <div className="error-banner">{error}</div>;
  }

  if (!scan) {
    return (
      <div className="card">
        <div className="loading-row">
          <span className="spinner" />
          Loading scan…
        </div>
      </div>
    );
  }

  if (scan.status === "failed") {
    return (
      <EmptyState
        icon="⚠"
        title="Scan failed"
        message={scan.error_message || "Something went wrong while scanning this project."}
        action={
          <Link className="btn btn-primary" to={`/projects/${projectId}`}>
            Back to project
          </Link>
        }
      />
    );
  }

  return (
    <div className="progress-page">
      <div className="progress-header">
        <div className="spinner" style={{ width: 22, height: 22 }} />
        <div>
          <h1 className="page-title">Scanning your project…</h1>
          <p className="page-subtitle">This page updates automatically — no need to refresh.</p>
        </div>
      </div>

      <div className="card">
        <StageChecklist status={scan.status} currentStage={scan.current_stage} autoExplain={scan.auto_explain} />
      </div>

      {summary && summary.total > 0 && (
        <div className="live-findings-row">
          <span className="live-findings-count">{summary.total} finding{summary.total === 1 ? "" : "s"} so far</span>
          {SEVERITY_ORDER.filter((sev) => summary[sev] > 0).map((sev) => {
            const meta = severityMeta(sev);
            return (
              <span className="badge" key={sev} style={{ background: "var(--surface-2)", color: "var(--text-primary)" }}>
                <span className="badge-dot" style={{ background: meta.color }} />
                {summary[sev]} {meta.label}
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
}
