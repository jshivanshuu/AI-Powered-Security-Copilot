import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { createProject, listProjects } from "../api/client.js";
import Spinner from "../components/Spinner.jsx";
import EmptyState from "../components/EmptyState.jsx";
import Modal from "../components/Modal.jsx";
import { Tag } from "../components/Badge.jsx";
import { formatDate } from "../utils/format.js";

export default function ProjectsPage() {
  const [projects, setProjects] = useState(null);
  const [error, setError] = useState(null);
  const [showCreate, setShowCreate] = useState(false);
  const navigate = useNavigate();

  const refresh = () => {
    listProjects()
      .then(setProjects)
      .catch((e) => setError(e.message));
  };

  useEffect(refresh, []);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Projects</h1>
          <p className="page-subtitle">
            Upload a codebase or connect a GitHub repository to scan for security vulnerabilities.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
            + New project
          </button>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {projects === null && <Spinner label="Loading projects…" />}

      {projects && projects.length === 0 && (
        <EmptyState
          icon="📁"
          title="No projects yet"
          message="Create a project from an upload or a public GitHub repo to run your first scan."
          action={
            <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
              + New project
            </button>
          }
        />
      )}

      {projects && projects.length > 0 && (
        <div className="grid grid-cols-3">
          {projects.map((p) => (
            <div className="card project-card" key={p.id} onClick={() => navigate(`/projects/${p.id}`)} style={{ cursor: "pointer" }}>
              <div className="project-card-name">{p.name}</div>
              <div style={{ fontSize: 13, color: "var(--text-secondary)", minHeight: 18 }}>
                {p.description || "No description"}
              </div>
              <div className="project-card-meta">
                <Tag>{p.source_type === "github" ? "GitHub" : "Upload"}</Tag>
                <Tag>{p.source_path ? "Source ready" : "Awaiting source"}</Tag>
              </div>
              <div className="project-card-meta">Created {formatDate(p.created_at)}</div>
            </div>
          ))}
        </div>
      )}

      {showCreate && (
        <CreateProjectModal
          onClose={() => setShowCreate(false)}
          onCreated={(project) => {
            setShowCreate(false);
            navigate(`/projects/${project.id}`);
          }}
        />
      )}
    </div>
  );
}

function CreateProjectModal({ onClose, onCreated }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [sourceType, setSourceType] = useState("upload");
  const [repoUrl, setRepoUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name.trim()) {
      setError("Project name is required");
      return;
    }
    if (sourceType === "github" && !repoUrl.trim()) {
      setError("Repository URL is required for GitHub projects");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const project = await createProject({
        name: name.trim(),
        description: description.trim() || null,
        source_type: sourceType,
        repo_url: sourceType === "github" ? repoUrl.trim() : null,
      });
      onCreated(project);
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  };

  return (
    <Modal title="New project" onClose={onClose}>
      <form onSubmit={handleSubmit}>
        {error && <div className="error-banner">{error}</div>}

        <div className="field">
          <label htmlFor="name">Project name</label>
          <input id="name" type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. payments-service" autoFocus />
        </div>

        <div className="field">
          <label htmlFor="description">Description (optional)</label>
          <textarea id="description" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What does this project do?" />
        </div>

        <div className="field">
          <label>Source</label>
          <div className="radio-group">
            <label className="radio-option">
              <input type="radio" checked={sourceType === "upload"} onChange={() => setSourceType("upload")} />
              Upload a zip
            </label>
            <label className="radio-option">
              <input type="radio" checked={sourceType === "github"} onChange={() => setSourceType("github")} />
              GitHub repository
            </label>
          </div>
        </div>

        {sourceType === "github" ? (
          <div className="field">
            <label htmlFor="repoUrl">Repository URL</label>
            <input
              id="repoUrl"
              type="url"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/owner/repo"
            />
          </div>
        ) : (
          <div className="file-drop">You'll upload the source archive on the next screen.</div>
        )}

        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Creating…" : "Create project"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
