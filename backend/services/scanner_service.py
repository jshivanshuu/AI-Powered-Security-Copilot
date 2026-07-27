import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from database.models import Severity
from utils.file_handler import list_source_files
from utils.logger import get_logger

logger = get_logger(__name__)

SEMGREP_RULES_PATH = Path(__file__).resolve().parent.parent / "semgrep_rules" / "security_rules.yml"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    owasp_category: str
    file_path: str
    line_number: int
    code_snippet: str
    description: str
    source: str = "builtin"


@dataclass
class _Rule:
    rule_id: str
    title: str
    severity: Severity
    owasp_category: str
    description: str
    pattern: re.Pattern
    extensions: set[str] | None = None  # None = applies to all text files


RULES: list[_Rule] = [
    _Rule(
        rule_id="SEC-CRYPTO-001",
        title="Use of weak/broken hash algorithm (MD5/SHA1)",
        severity=Severity.MEDIUM,
        owasp_category="A02:2021-Cryptographic Failures",
        description=(
            "MD5 and SHA-1 are cryptographically broken and unsuitable for "
            "password hashing or integrity guarantees. Use SHA-256/bcrypt/argon2 instead."
        ),
        pattern=re.compile(r"(?i)\b(hashlib\.md5|hashlib\.sha1|md5\(|sha1\()"),
    ),
    _Rule(
        rule_id="SEC-CRYPTO-002",
        title="Weak or ECB-mode symmetric cipher",
        severity=Severity.HIGH,
        owasp_category="A02:2021-Cryptographic Failures",
        description=(
            "DES and ECB-mode ciphers are considered insecure. ECB mode leaks "
            "plaintext patterns; DES has a trivially small key space."
        ),
        pattern=re.compile(r"(?i)\b(DES\.new|MODE_ECB|AES\.MODE_ECB)\b"),
    ),
    _Rule(
        rule_id="SEC-AUTH-001",
        title="TLS/SSL certificate verification disabled",
        severity=Severity.HIGH,
        owasp_category="A02:2021-Cryptographic Failures",
        description=(
            "Disabling certificate verification exposes the application to "
            "man-in-the-middle attacks."
        ),
        pattern=re.compile(r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"),
    ),
    _Rule(
        rule_id="SEC-CONFIG-001",
        title="Debug mode enabled in framework configuration",
        severity=Severity.MEDIUM,
        owasp_category="A05:2021-Security Misconfiguration",
        description=(
            "Running with debug mode enabled in production can leak stack "
            "traces, source code, and environment variables to attackers."
        ),
        pattern=re.compile(r"(?i)\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True"),
    ),
    _Rule(
        rule_id="SEC-CONFIG-002",
        title="Overly permissive CORS configuration",
        severity=Severity.MEDIUM,
        owasp_category="A05:2021-Security Misconfiguration",
        description=(
            "Allowing all origins ('*') with CORS can expose authenticated "
            "endpoints to cross-origin requests from any website."
        ),
        pattern=re.compile(
            r"""(?i)allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin['"]?\s*[:=]\s*["']\*"""
        ),
    ),
    _Rule(
        rule_id="SEC-RANDOM-001",
        title="Use of non-cryptographic random number generator for security purposes",
        severity=Severity.LOW,
        owasp_category="A02:2021-Cryptographic Failures",
        description=(
            "random.random()/Math.random() are not cryptographically secure "
            "and should not be used to generate tokens, passwords, or keys."
        ),
        pattern=re.compile(r"(?i)\b(random\.random\(\)|Math\.random\(\))"),
    ),
]


def _matching_rules(extension: str) -> list[_Rule]:
    return [r for r in RULES if r.extensions is None or extension in r.extensions]


def _run_builtin_scan(files: list[Path], root_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for file_path in files:
        rules = _matching_rules(file_path.suffix.lower())
        if not rules:
            continue
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        lines = text.splitlines()
        for rule in rules:
            for match in rule.pattern.finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                snippet = lines[line_number - 1].strip() if line_number <= len(lines) else ""
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        owasp_category=rule.owasp_category,
                        file_path=str(file_path.relative_to(root_dir)),
                        line_number=line_number,
                        code_snippet=snippet[:500],
                        description=rule.description,
                        source="builtin",
                    )
                )
    return findings


_BANDIT_SEVERITY_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def _run_bandit_scan(root_dir: Path) -> list[Finding]:
    """Run Bandit against Python sources. Returns [] if bandit is unavailable or fails."""
    has_python_files = any(root_dir.rglob("*.py"))
    if not has_python_files:
        return []

    try:
        result = subprocess.run(
            [sys.executable, "-m", "bandit", "-r", str(root_dir), "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        logger.warning("Bandit unavailable or timed out (%s) — skipping Python-specific scan", exc)
        return []

    # Bandit exits non-zero when it finds issues, so don't gate on returncode.
    if not result.stdout:
        logger.warning("Bandit produced no output: %s", result.stderr.strip())
        return []

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.warning("Could not parse Bandit JSON output")
        return []

    findings: list[Finding] = []
    for issue in payload.get("results", []):
        severity = _BANDIT_SEVERITY_MAP.get(issue.get("issue_severity", "LOW"), Severity.LOW)
        file_path = Path(issue.get("filename", ""))
        try:
            rel_path = str(file_path.relative_to(root_dir))
        except ValueError:
            rel_path = str(file_path)

        findings.append(
            Finding(
                rule_id=f"BANDIT-{issue.get('test_id', 'UNKNOWN')}",
                title=issue.get("test_name", "Bandit finding"),
                severity=severity,
                owasp_category="A03:2021-Injection",
                file_path=rel_path,
                line_number=issue.get("line_number", 0),
                code_snippet=(issue.get("code", "") or "").strip()[:500],
                description=issue.get("issue_text", ""),
                source="bandit",
            )
        )
    return findings


_SEMGREP_SEVERITY_FALLBACK = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}

_SEMGREP_METADATA_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _semgrep_command() -> list[str] | None:
    """Locate the semgrep executable: PATH first, then next to this venv's interpreter
    (so it works even when the venv isn't activated, same approach as Bandit)."""
    exe = shutil.which("semgrep")
    if exe:
        return [exe]
    candidate = Path(sys.executable).parent / ("semgrep.exe" if os.name == "nt" else "semgrep")
    if candidate.exists():
        return [str(candidate)]
    return None


def _run_semgrep_scan(root_dir: Path) -> list[Finding]:
    """Run our custom Semgrep rule pack (SQLi, XSS, command injection, path
    traversal, SSRF, XXE, hardcoded secrets, weak auth, unsafe file ops,
    insecure deserialization, dangerous function calls). Returns [] if
    Semgrep or the rule pack isn't available, rather than failing the scan."""
    if not SEMGREP_RULES_PATH.exists():
        logger.warning("Semgrep rules file not found at %s — skipping semgrep scan", SEMGREP_RULES_PATH)
        return []

    command = _semgrep_command()
    if command is None:
        logger.warning("Semgrep is not installed — skipping semgrep scan")
        return []

    try:
        result = subprocess.run(
            [
                *command,
                "--config",
                str(SEMGREP_RULES_PATH),
                "--json",
                "--quiet",
                "--timeout",
                "120",
                "--no-git-ignore",
                str(root_dir),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Semgrep scan timed out — skipping")
        return []

    if not result.stdout:
        logger.warning("Semgrep produced no output: %s", (result.stderr or "").strip()[:500])
        return []

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.warning("Could not parse Semgrep JSON output")
        return []

    findings: list[Finding] = []
    for res in payload.get("results", []):
        extra = res.get("extra", {})
        metadata = extra.get("metadata", {})

        severity = _SEMGREP_METADATA_SEVERITY.get(
            str(metadata.get("severity", "")).lower()
        ) or _SEMGREP_SEVERITY_FALLBACK.get(extra.get("severity", "WARNING"), Severity.MEDIUM)

        file_path = Path(res.get("path", ""))
        try:
            rel_path = str(file_path.relative_to(root_dir))
        except ValueError:
            rel_path = str(file_path)

        check_id = res.get("check_id", "semgrep-unknown")
        local_rule_id = check_id.rsplit(".", 1)[-1]

        message = (extra.get("message") or "Semgrep finding").strip()
        title = message.split(". ")[0].split("\n")[0].strip()
        if len(title) > 140:
            title = title[:137] + "..."

        findings.append(
            Finding(
                rule_id=f"SEMGREP-{local_rule_id}",
                title=title,
                severity=severity,
                owasp_category=metadata.get("owasp"),
                file_path=rel_path,
                line_number=res.get("start", {}).get("line", 0),
                code_snippet=(extra.get("lines", "") or "").strip()[:500],
                description=message,
                source="semgrep",
            )
        )
    return findings


def run_scan(source_dir: Path) -> tuple[list[Finding], int]:
    """Scan a project's source tree and return (findings, files_scanned_count)."""
    files = list_source_files(source_dir)
    logger.info("Scanning %d source files under %s", len(files), source_dir)

    findings = _run_builtin_scan(files, source_dir)
    findings.extend(_run_bandit_scan(source_dir))
    findings.extend(_run_semgrep_scan(source_dir))

    return findings, len(files)
