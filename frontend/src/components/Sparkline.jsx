/**
 * Single-series trend sparkline (security score across a project's scan
 * history, oldest -> newest). One series needs no legend; the endpoint
 * carries the only direct label (current value), per marks-and-anatomy.
 */
export default function Sparkline({ values, width = 120, height = 32 }) {
  const points = values.filter((v) => v !== null && v !== undefined);
  if (points.length < 2) {
    return <span style={{ fontSize: 12, color: "var(--text-muted)" }}>Not enough history yet</span>;
  }

  const min = Math.min(...points);
  const max = Math.max(...points);
  const range = max - min || 1;
  const stepX = width / (points.length - 1);

  const coords = points.map((v, i) => {
    const x = i * stepX;
    const y = height - ((v - min) / range) * (height - 6) - 3;
    return [x, y];
  });

  const path = coords.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const [lastX, lastY] = coords[coords.length - 1];

  return (
    <div className="sparkline-wrap">
      <svg width={width} height={height} role="img" aria-label="Security score trend">
        <path d={path} fill="none" stroke="var(--series-1)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        <circle cx={lastX} cy={lastY} r="4" fill="var(--series-1)" stroke="var(--surface-1)" strokeWidth="2" />
      </svg>
      <span style={{ fontSize: 13, fontWeight: 600, color: "var(--text-secondary)" }}>
        {Math.round(points[points.length - 1])}
      </span>
    </div>
  );
}
