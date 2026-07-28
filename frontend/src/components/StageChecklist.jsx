const BASE_STEPS = [
  { key: "static_analysis", label: "Static code analysis", detail: "Running built-in rules, Bandit, and Semgrep against the source" },
  { key: "ai_analysis", label: "AI vulnerability analysis", detail: "Asking Gemini to explain and prioritize findings", optional: true },
  { key: "scoring", label: "Security score calculation", detail: "Weighing findings by severity into a 0–100 score" },
  { key: "report_ready", label: "Report generation", detail: "Preparing the dashboard and downloadable report" },
];

// Backend stage order differs from the display order above (scoring happens
// before the optional AI pass) — rank by backend progression so "done" state
// is derived correctly regardless of display order.
const STAGE_RANK = { static_analysis: 0, scoring: 1, ai_analysis: 2, report_ready: 3 };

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
