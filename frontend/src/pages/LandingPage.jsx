import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { createProject, triggerScan, uploadProjectSource } from "../api/client.js";

const FEATURES = [
  {
    icon: "✨",
    title: "AI-powered explanations",
    body: "Gemini explains every finding in plain English — what it means, why it matters, and how to fix it.",
  },
  {
    icon: "🛡",
    title: "OWASP Top 10 mapping",
    body: "Findings are mapped to OWASP categories so you can prioritize by real-world risk, not just tool noise.",
  },
  {
    icon: "📊",
    title: "Security scoring",
    body: "A single 0–100 score per scan makes it easy to track whether your codebase is getting safer over time.",
  },
  {
    icon: "⬇",
    title: "Downloadable reports",
    body: "Export a full JSON report of any scan to share with your team or attach to a compliance record.",
  },
];

function deriveNameFromFile(file) {
  return file.name.replace(/\.zip$/i, "") || "Uploaded project";
}

function deriveNameFromRepoUrl(url) {
  try {
    const clean = url.trim().replace(/\.git$/i, "").replace(/\/+$/, "");
    const parts = clean.split("/");
    return parts[parts.length - 1] || clean;
  } catch {
    return "GitHub project";
  }
}

export default function LandingPage() {
  const [mode, setMode] = useState(null); // null | "upload" | "github"
  const [file, setFile] = useState(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [step, setStep] = useState(null); // status label while submitting
  const [error, setError] = useState(null);
  const inputRef = useRef(null);
  const navigate = useNavigate();

  const startScan = async ({ sourceType, file: zipFile, repoUrl: url }) => {
    setSubmitting(true);
    setError(null);
    try {
      setStep(sourceType === "github" ? "Cloning repository…" : "Creating project…");
      const project = await createProject({
        name: sourceType === "github" ? deriveNameFromRepoUrl(url) : deriveNameFromFile(zipFile),
        description: null,
        source_type: sourceType,
        repo_url: sourceType === "github" ? url.trim() : null,
      });

      let ready = project;
      if (sourceType === "upload") {
        setStep("Uploading archive…");
        ready = await uploadProjectSource(project.id, zipFile);
      } else if (!project.source_path) {
        throw new Error("Could not clone that repository — check the URL is public and reachable.");
      }

      setStep("Starting scan…");
      const scan = await triggerScan(ready.id, false);
      navigate(`/projects/${ready.id}/scans/${scan.id}/progress`);
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
      setStep(null);
    }
  };

  const handleFileChosen = (chosen) => {
    if (!chosen) return;
    setFile(chosen);
    startScan({ sourceType: "upload", file: chosen });
  };

  const handleGithubSubmit = (e) => {
    e.preventDefault();
    if (!repoUrl.trim()) {
      setError("Enter a repository URL");
      return;
    }
    startScan({ sourceType: "github", repoUrl });
  };

  return (
    <div className="landing">
      <section className="landing-hero">
        <div className="landing-hero-badge">🛡 AI-Powered Security Copilot</div>
        <h1 className="landing-hero-title">Find and fix vulnerabilities before they ship</h1>
        <p className="landing-hero-subtitle">
          Upload a project or point us at a GitHub repository. We run static analysis, score
          your security posture, and use Gemini to explain exactly what's wrong and how to fix it.
        </p>
      </section>

      {error && <div className="error-banner" style={{ maxWidth: 640, margin: "0 auto 20px" }}>{error}</div>}

      <div className="landing-entry-grid">
        <div
          className={`landing-entry-card ${dragActive ? "drag-active" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) handleFileChosen(dropped);
          }}
        >
          <div className="landing-entry-icon">⬆</div>
          <div className="landing-entry-title">Upload a ZIP file</div>
          <div className="landing-entry-body">Drag and drop your project archive, or browse to select one.</div>
          <input
            ref={inputRef}
            type="file"
            accept=".zip"
            style={{ display: "none" }}
            onChange={(e) => handleFileChosen(e.target.files?.[0])}
          />
          <button
            className="btn btn-primary"
            onClick={() => inputRef.current?.click()}
            disabled={submitting}
          >
            {submitting && file ? step || "Working…" : "Choose ZIP file"}
          </button>
        </div>

        <div className={`landing-entry-card ${mode === "github" ? "expanded" : ""}`}>
          <div className="landing-entry-icon">🔗</div>
          <div className="landing-entry-title">Scan a GitHub repository</div>
          <div className="landing-entry-body">Public repositories only — we do a shallow clone to analyze the code.</div>

          {mode === "github" ? (
            <form onSubmit={handleGithubSubmit} className="landing-entry-form">
              <input
                type="url"
                className="landing-entry-input"
                placeholder="https://github.com/owner/repo"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                autoFocus
                disabled={submitting}
              />
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting && !file ? step || "Working…" : "Scan repository"}
              </button>
            </form>
          ) : (
            <button className="btn" onClick={() => setMode("github")} disabled={submitting}>
              Enter repository URL
            </button>
          )}
        </div>
      </div>

      <section className="landing-features">
        <div className="grid grid-cols-4">
          {FEATURES.map((f) => (
            <div className="card landing-feature-card" key={f.title}>
              <div className="landing-feature-icon">{f.icon}</div>
              <div className="landing-feature-title">{f.title}</div>
              <div className="landing-feature-body">{f.body}</div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
