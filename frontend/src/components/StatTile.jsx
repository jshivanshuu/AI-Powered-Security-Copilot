export default function StatTile({ label, value, color }) {
  return (
    <div className="stat-tile">
      <div className="stat-tile-label">{label}</div>
      <div className="stat-tile-value" style={color ? { color } : undefined}>
        {value}
      </div>
    </div>
  );
}
