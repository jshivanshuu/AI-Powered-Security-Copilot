import { Link, useParams } from "react-router-dom";
import { useEffect, useState } from "react";
import { getSpecializedFindings } from "../api/client.js";
import Spinner from "../components/Spinner.jsx";
import EmptyState from "../components/EmptyState.jsx";
import { SeverityBadge } from "../components/Badge.jsx";
import { severityMeta } from "../utils/format.js";

const labels = { secrets: "Secret management", dependencies: "Dependency analysis", configuration: "Configuration security" };
export default function SpecializedFindingsPage() {
  const { projectId, scanId, kind } = useParams();
  const [rows, setRows] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { getSpecializedFindings(scanId, kind).then(setRows).catch((e) => setError(e.message)); }, [scanId, kind]);
  const title = labels[kind] || "Assessment findings";
  return <div>
    <div className="breadcrumbs"><Link to={`/projects/${projectId}/scans/${scanId}`}>Dashboard</Link> / {title}</div>
    <div className="page-header"><div><h1 className="page-title">{title}</h1><p className="page-subtitle">Validated findings from the specialized assessment engine.</p></div></div>
    {error && <div className="error-banner">{error}</div>}
    <div className="card">
      {rows === null && <Spinner label="Loading findings…" />}
      {rows?.length === 0 && <EmptyState icon="✓" title="No findings" message="No issues were reported by this engine." />}
      {rows?.length > 0 && <table className="vuln-table"><thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Recommendation</th></tr></thead><tbody>{rows.map((row) => <tr className="vuln-row" key={row.id}><td><SeverityBadge severity={row.severity} meta={severityMeta(row.severity)} /></td><td><b>{row.title}</b><div className="overview-line">{row.package_name || row.secret_type || row.configuration_type || ""}</div></td><td className="vuln-file">{row.file_path}{row.line_number ? `:${row.line_number}` : ""}</td><td>{row.recommendation || row.details}</td></tr>)}</tbody></table>}
    </div>
  </div>;
}
