const BASE_STEPS = [
  { key: "repository_analysis", label: "Repository analysis", detail: "Detecting languages, frameworks, entry points, and manifests" },
  { key: "parallel_analysis", label: "Parallel security analysis", detail: "Running static, secret, dependency, and configuration engines" },
  { key: "aggregation", label: "Finding aggregation", detail: "Normalizing, de-duplicating, and prioritizing findings" },
  { key: "ai_analysis", label: "AI vulnerability analysis", detail: "Asking Gemini to explain and prioritize findings", optional: true },
  { key: "scoring", label: "Security score calculation", detail: "Weighing findings by severity into a 0–100 score" },
  { key: "report_ready", label: "Report generation", detail: "Preparing the dashboard and downloadable report" },
];

// Backend stage order differs from the display order above (scoring happens
// before the optional AI pass) — rank by backend progression so "done" state
// is derived correctly regardless of display order.
const STAGE_RANK = { repository_analysis: 0, static_analysis: 1, parallel_analysis: 2, aggregation: 3, scoring: 4, ai_analysis: 5, report_ready: 6 };

export default function StageChecklist({ status, currentStage, autoExplain }) {
  const steps = autoExplain ? BASE_STEPS : BASE_STEPS.filter((s) => !s.optional);
  const completed = status === "completed";
  const failed = status === "failed";
  const currentRank = currentStage ? STAGE_RANK[currentStage] ?? -1 : -1;

  return (
    <ul className="stage-checklist">
      {steps.map((step) => {
        const rank = STAGE_RANK[step.key];
        let state = "pending";
        if (completed) state = "done";
        else if (failed && rank <= currentRank) state = "done";
        else if (failed) state = "pending";
        else if (rank < currentRank) state = "done";
        else if (rank === currentRank) state = "active";

        return (
          <li className={`stage-item stage-${state}`} key={step.key}>
            <span className="stage-marker">
              {state === "done" && "✓"}
              {state === "active" && <span className="spinner" style={{ width: 14, height: 14 }} />}
              {state === "pending" && ""}
            </span>
            <span className="stage-text">
              <span className="stage-label">{step.label}</span>
              <span className="stage-detail">{step.detail}</span>
            </span>
          </li>
        );
      })}
    </ul>
  );
}
