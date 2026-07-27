export function SeverityBadge({ severity, meta }) {
  return (
    <span className="badge" style={{ background: "var(--surface-2)", color: "var(--text-primary)" }}>
      <span className="badge-dot" style={{ background: meta.color }} />
      {meta.label}
    </span>
  );
}

export function RiskBadge({ meta }) {
  return (
    <span className="badge" style={{ background: "var(--surface-2)", color: meta.color }}>
      <span className="badge-dot" style={{ background: meta.color }} />
      {meta.label}
    </span>
  );
}

export function Tag({ children }) {
  return <span className="tag">{children}</span>;
}
