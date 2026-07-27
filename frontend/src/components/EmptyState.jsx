export default function EmptyState({ icon = "🗂", title, message, action }) {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">{icon}</div>
      <div style={{ fontWeight: 600, color: "var(--text-secondary)", marginBottom: 4 }}>{title}</div>
      {message && <div style={{ fontSize: 13 }}>{message}</div>}
      {action && <div style={{ marginTop: 16 }}>{action}</div>}
    </div>
  );
}
