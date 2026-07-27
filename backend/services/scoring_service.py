from database.models import Severity, Vulnerability

SEVERITY_PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

RISK_LEVEL_THRESHOLDS = (
    (90, "low"),
    (70, "moderate"),
    (40, "high"),
    (0, "critical"),
)


def compute_security_score(vulnerabilities: list[Vulnerability]) -> float:
    score = 100.0
    for vuln in vulnerabilities:
        score -= SEVERITY_PENALTY.get(vuln.severity, 1)
    return max(0.0, round(score, 1))


def risk_level_for_score(score: float) -> str:
    for threshold, label in RISK_LEVEL_THRESHOLDS:
        if score >= threshold:
            return label
    return "critical"


def summarize_counts(vulnerabilities: list[Vulnerability]) -> dict[str, int]:
    counts = {sev.value: 0 for sev in Severity}
    for vuln in vulnerabilities:
        counts[vuln.severity.value] += 1
    counts["total"] = len(vulnerabilities)
    return counts
