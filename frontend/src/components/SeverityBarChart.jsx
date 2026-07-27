import { SEVERITY_ORDER, severityMeta } from "../utils/format";

/**
 * Horizontal bar chart comparing finding counts across severity levels.
 * Severity is a status concept (not identity), so bars use the fixed
 * status/neutral tokens from severityMeta rather than categorical hues,
 * and each bar always ships with its severity name as a direct label
 * (never color alone) plus the count at the bar's tip.
 */
export default function SeverityBarChart({ counts }) {
  const max = Math.max(1, ...SEVERITY_ORDER.map((s) => counts[s] || 0));

  return (
    <div role="img" aria-label="Vulnerability count by severity">
      {SEVERITY_ORDER.map((sev) => {
        const meta = severityMeta(sev);
        const count = counts[sev] || 0;
        const widthPct = count === 0 ? 0 : Math.max(3, (count / max) * 100);
        return (
          <div className="sev-chart-row" key={sev}>
            <div className="sev-chart-label">
              <span style={{ color: meta.color }}>{meta.icon}</span>
              {meta.label}
            </div>
            <div className="sev-chart-track">
              <div
                className="sev-chart-fill"
                style={{ width: `${widthPct}%`, background: meta.color }}
                title={`${meta.label}: ${count}`}
              />
            </div>
            <div className="sev-chart-count">{count}</div>
          </div>
        );
      })}
    </div>
  );
}
