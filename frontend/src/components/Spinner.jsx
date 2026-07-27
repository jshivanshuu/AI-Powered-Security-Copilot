export default function Spinner({ label }) {
  return (
    <div className="loading-row">
      <span className="spinner" />
      {label || "Loading…"}
    </div>
  );
}
