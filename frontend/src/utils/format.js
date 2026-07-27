// Severity metadata: ordered worst -> best, mapped to the dataviz skill's
// fixed status palette. Only critical/high/medium carry true "status"
// severity; low/info are informational, so they use neutral tokens instead
// of stretching the good/warning/serious/critical scale to fit five levels.
export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_META = {
  critical: { label: "Critical", color: "var(--status-critical)", icon: "▲" },
  high: { label: "High", color: "var(--status-serious)", icon: "▲" },
  medium: { label: "Medium", color: "var(--status-warning)", icon: "●" },
  low: { label: "Low", color: "var(--series-1)", icon: "●" },
  info: { label: "Info", color: "var(--text-muted)", icon: "●" },
};

export function severityMeta(severity) {
  return SEVERITY_META[severity] ?? SEVERITY_META.info;
}

// Risk level (aggregate score band) -> status color, produced by the
// backend's scoring_service.risk_level_for_score().
export const RISK_LEVEL_META = {
  low: { label: "Low risk", color: "var(--status-good)" },
  moderate: { label: "Moderate risk", color: "var(--status-warning)" },
  high: { label: "High risk", color: "var(--status-serious)" },
  critical: { label: "Critical risk", color: "var(--status-critical)" },
};

export function riskLevelMeta(level) {
  return RISK_LEVEL_META[level] ?? RISK_LEVEL_META.moderate;
}

export function scoreColor(score) {
  if (score === null || score === undefined) return "var(--text-muted)";
  if (score >= 90) return "var(--status-good)";
  if (score >= 70) return "var(--status-warning)";
  if (score >= 40) return "var(--status-serious)";
  return "var(--status-critical)";
}

export function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function timeAgo(iso) {
  if (!iso) return "—";
  const seconds = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

export function truncatePath(path, max = 48) {
  if (!path || path.length <= max) return path;
  return `…${path.slice(-(max - 1))}`;
}
