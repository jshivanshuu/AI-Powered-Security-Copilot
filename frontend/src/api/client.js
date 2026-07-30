import axios from "axios";

export const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

const client = axios.create({ baseURL: API_URL });

function unwrap(promise) {
  return promise.then((res) => res.data).catch((err) => {
    const detail = err.response?.data?.detail;
    throw new Error(detail || err.message || "Request failed");
  });
}

// Projects
export const listProjects = () => unwrap(client.get("/api/projects"));
export const getProject = (id) => unwrap(client.get(`/api/projects/${id}`));
export const createProject = (payload) => unwrap(client.post("/api/projects", payload));
export const deleteProject = (id) => unwrap(client.delete(`/api/projects/${id}`));
export const uploadProjectSource = (id, file) => {
  const form = new FormData();
  form.append("file", file);
  return unwrap(
    client.post(`/api/projects/${id}/upload`, form, {
      headers: { "Content-Type": "multipart/form-data" },
    })
  );
};

// Scans
export const listScans = (projectId) => unwrap(client.get(`/api/projects/${projectId}/scans`));
export const getScan = (scanId) => unwrap(client.get(`/api/scans/${scanId}`));
export const getScanSummary = (scanId) => unwrap(client.get(`/api/scans/${scanId}/summary`));
export const getRepositoryOverview = (scanId) => unwrap(client.get(`/api/scans/${scanId}/overview`));
export const getSpecializedFindings = (scanId, kind) => unwrap(client.get(`/api/scans/${scanId}/specialized-findings/${kind}`));
export const triggerScan = (projectId, autoExplain = false) =>
  unwrap(client.post(`/api/projects/${projectId}/scan`, { auto_explain: autoExplain }));
export const scanReportUrl = (scanId) => `${API_URL}/api/scans/${scanId}/report`;
export const deleteScan = (scanId) => unwrap(client.delete(`/api/scans/${scanId}`));

// Vulnerabilities
export const listVulnerabilities = (scanId, severity) =>
  unwrap(
    client.get(`/api/scans/${scanId}/vulnerabilities`, {
      params: severity ? { severity } : undefined,
    })
  );
export const getVulnerability = (vulnId) => unwrap(client.get(`/api/vulnerabilities/${vulnId}`));
export const explainVulnerability = (vulnId) =>
  unwrap(client.post(`/api/vulnerabilities/${vulnId}/explain`));
export const explainAllVulnerabilities = (scanId) =>
  unwrap(client.post(`/api/scans/${scanId}/explain-all`));
