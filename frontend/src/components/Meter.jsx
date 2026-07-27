import { riskLevelMeta, scoreColor } from "../utils/format";
import { RiskBadge } from "./Badge";

/**
 * Security-score meter: a single ratio against a 0-100 limit.
 * Fill carries the severity color; the unfilled track is a lighter step of
 * the same hue via color-mix(), so state reads across the whole bar.
 */
export default function Meter({ score, riskLevel }) {
  const color = scoreColor(score);
  const pct = score === null || score === undefined ? 0 : Math.max(0, Math.min(100, score));

  return (
    <div className="meter-wrap">
      <div className="meter-hero" style={{ color }}>
        {score === null || score === undefined ? "—" : Math.round(score)}
      </div>
      <div style={{ flex: 1, minWidth: 200 }}>
        <div className="meter-track">
          <div
            className="meter-fill"
            style={{
              width: `${pct}%`,
              background: color,
            }}
          />
        </div>
        <div style={{ marginTop: 8 }}>
          <RiskBadge meta={riskLevelMeta(riskLevel)} />
        </div>
      </div>
    </div>
  );
}
