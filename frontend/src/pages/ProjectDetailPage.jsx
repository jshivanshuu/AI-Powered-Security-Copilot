import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  deleteProject,
  getProject,
  listScans,
  triggerScan,
  uploadProjectSource,
} from "../api/client.js";
import Spinner from "../components/Spinner.jsx";
import EmptyState from "../components/EmptyState.jsx";
import { Tag } from "../components/Badge.jsx";
import Sparkline from "../components/Sparkline.jsx";
import { formatDate, riskLevelMeta, scoreColor, timeAgo } from "../utils/format.js";

const ACTIVE_STATUSES = new Set(["pending", "running"]);

export default function ProjectDetailPage() {
  const { projectId } = useParams();
  const navigate = useNavigate();

  const [project, setProject] = useState(null);
  const [scans, setScans] = useState(null);
  const [error, setError] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [autoExplain, setAutoExplain] = useState(false);
  const pollRef = useRef(null);

  const loadProject = useCallback(() => {
    getProject(projectId).then(setProject).catch((e) => setError(e.message));
  }, [projectId]);

  const loadScans = useCallback(() => {
    listScans(projectId).then(setScans).catch((e) => setError(e.message));
  }, [projectId]);

  useEffect(() => {
    loadProject();
    loadScans();
  }, [loadProject, loadScans]);

  // Poll while any scan is pending/running so status/score update live.
  useEffect(() => {
    const hasActive = scans?.some((s) => ACTIVE_STATUSES.has(s.status));
    if (hasActive && !pollRef.current) {
      pollRef.current = setInterval(loadScans, 2500);
    }
    if (!hasActive && pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
    return () => {
      if (pollRef.current) {
        clearInterval(pollRef.current);
        pollRef.current = null;
      }
    };
  }, [scans, loadScans]);

  const handleUpload = async (file) => {
    setUploading(true);
    setError(null);
    try {
      const updated = await uploadProjectSource(projectId, file);
      setProject(updated);
    } catch (e) {
      setError(e.message);
    } finally {
      setUploading(false);
    }
  };

  const handleScan = async () => {
    setScanning(true);
    setError(null);
    try {
      await triggerScan(projectId, autoExplain);
      loadScans();
    } catch (e) {
      setError(e.message);
    } finally {
      setScanning(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm(`Delete project "${project.name}"? This cannot be undone.`)) return;
    try {
      await deleteProject(projectId);
      navigate("/");
    } catch (e) {
      setError(e.message);
    }
  };

  if (!project) {
    return error ? <div className="error-banner">{error}</div> : <Spinner label="Loading project…" />;
  }

  const scoreHistory = (scans || [])
    .filter((s) => s.status === "completed")
    .slice()
    .reverse()
    .map((s) => s.security_score);

  return (
    <div>
      <div className="breadcrumbs">
        <Link to="/">Projects</Link> / {project.name}
      </div>

      <div className="page-header">
        <div>
          <h1 className="page-title">{project.name}</h1>
          <p className="page-subtitle">{project.description || "No description"}</p>
        </div>
        <div className="page-actions">
          <label className="radio-option" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            <input type="checkbox" checked={autoExplain} onChange={(e) => setAutoExplain(e.target.checked)} />
            AI-explain findings automatically
          </label>
          <button className="btn btn-primary" onClick={handleScan} disabled={!project.source_path || scanning}>
            {scanning ? "Starting…" : "▶ Run new scan"}
          </button>
          <button className="btn btn-danger" onClick={handleDelete}>
            Delete
          </button>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <div className="card-title">Source</div>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: project.source_path ? 0 : 14 }}>
          <Tag>{project.source_type === "github" ? "GitHub" : "Upload"}</Tag>
          {project.repo_url && (
            <a href={project.repo_url} target="_blank" rel="noreferrer" style={{ fontSize: 13 }}>
              {project.repo_url}
            </a>
          )}
          {!project.repo_url && (
            <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>
              {project.source_path ? "Archive uploaded" : "No source uploaded yet"}
            </span>
          )}
        </div>

        {project.source_type === "upload" && (
          <UploadWidget uploading={uploading} onUpload={handleUpload} hasSource={!!project.source_path} />
        )}
        {project.source_type === "github" && !project.source_path && (
          <div className="error-banner" style={{ marginTop: 14 }}>
            Cloning this repository failed or is still in progress. Check the repo URL is public and reachable.
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-title">Scan history</div>

        {scans === null && <Spinner label="Loading scans…" />}

        {scans && scans.length === 0 && (
          <EmptyState icon="🔎" title="No scans yet" message="Run your first scan once source code is available." />
        )}

        {scans && scans.length > 0 && (
          <>
            {scoreHistory.length >= 2 && (
              <div style={{ marginBottom: 18 }}>
                <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 6 }}>Security score trend</div>
                <Sparkline values={scoreHistory} width={220} height={40} />
              </div>
            )}

            <table className="vuln-table">
              <thead>
                <tr>
                  <th>Started</th>
                  <th>Status</th>
                  <th>Score</th>
                  <th>Risk</th>
                  <th>Files</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="vuln-row" onClick={() => navigate(`/projects/${projectId}/scans/${s.id}`)}>
                    <td>
                      {formatDate(s.started_at)}
                      <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{timeAgo(s.started_at)}</div>
                    </td>
                    <td>
                      <StatusPill status={s.status} />
                    </td>
                    <td style={{ fontWeight: 600, color: scoreColor(s.security_score) }}>
                      {s.security_score ?? "—"}
                    </td>
                    <td>{s.risk_level ? riskLevelMeta(s.risk_level).label : "—"}</td>
                    <td>{s.files_scanned}</td>
                    <td style={{ color: "var(--text-muted)" }}>View →</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>
    </div>
  );
}

function StatusPill({ status }) {
  const colors = {
    pending: "var(--text-muted)",
    running: "var(--series-1)",
    completed: "var(--status-good)",
    failed: "var(--status-critical)",
  };
  return (
    <span className="badge" style={{ background: "var(--surface-2)", color: colors[status] }}>
      <span className="badge-dot" style={{ background: colors[status] }} />
      {status}
      {status === "running" && <span className="spinner" style={{ width: 10, height: 10 }} />}
    </span>
  );
}

function UploadWidget({ uploading, onUpload, hasSource }) {
  const inputRef = useRef(null);

  return (
    <div style={{ marginTop: 14 }}>
      <input
        ref={inputRef}
        type="file"
        accept=".zip"
        style={{ display: "none" }}
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) onUpload(file);
          e.target.value = "";
        }}
      />
      <button className="btn" onClick={() => inputRef.current?.click()} disabled={uploading}>
        {uploading ? "Uploading…" : hasSource ? "↻ Replace source archive" : "⬆ Upload source (.zip)"}
      </button>
    </div>
  );
}
