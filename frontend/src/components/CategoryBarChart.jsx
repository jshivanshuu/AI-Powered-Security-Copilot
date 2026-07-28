import { truncatePath } from "../utils/format";

const SERIES_COLORS = [
  "var(--series-1)",
  "var(--series-2)",
  "var(--series-3)",
  "var(--series-4)",
  "var(--series-5)",
  "var(--series-6)",
];

const MAX_ROWS = 6;

/**
 * Horizontal bar chart of the most common OWASP categories in a scan.
 * Category is an identity dimension (not a status/severity), so bars use
 * fixed categorical hues assigned in a stable order, each with the category
 * name as a direct label (never color alone) plus the count at the bar's tip.
 */
export default function CategoryBarChart({ vulnerabilities }) {
  const counts = new Map();
  for (const v of vulnerabilities) {
    const key = v.owasp_category || "Uncategorized";
    counts.set(key, (counts.get(key) || 0) + 1);
  }

  const rows = [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, MAX_ROWS);

  if (rows.length === 0) {
    return <span style={{ fontSize: 13, color: "var(--text-muted)" }}>No findings to categorize.</span>;
  }

  const max = Math.max(...rows.map(([, count]) => count));

  return (
    <div role="img" aria-label="Most common vulnerability categories">
      {rows.map(([category, count], i) => {
        const widthPct = Math.max(3, (count / max) * 100);
        const color = SERIES_COLORS[i % SERIES_COLORS.length];
        return (
          <div className="sev-chart-row" key={category} style={{ gridTemplateColumns: "160px 1fr 34px" }}>
            <div className="sev-chart-label" title={category}>
              <span style={{ color }}>●</span>
              {truncatePath(category, 24)}
            </div>
            <div className="sev-chart-track">
              <div className="sev-chart-fill" style={{ width: `${widthPct}%`, background: color }} title={`${category}: ${count}`} />
            </div>
            <div className="sev-chart-count">{count}</div>
          </div>
        );
      })}
    </div>
  );
}
