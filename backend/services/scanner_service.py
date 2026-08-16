import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from app.config import get_settings
from database.models import Severity
from utils.file_handler import IGNORED_DIR_NAMES, list_source_files
from utils.logger import get_logger

logger = get_logger(__name__)
settings = get_settings()

SEMGREP_RULES_PATH = Path(__file__).resolve().parent.parent / "semgrep_rules" / "security_rules.yml"

CONTEXT_LINES = 5  # lines of context before/after a finding, each side
MAX_SNIPPET_CHARS = 2000

# Extensions -> the Semgrep language id(s) they represent, for language-aware
# rule filtering. Only languages that get their own AST-parsed rule set need
# an entry here — "generic" (regex/path) rules always run regardless.
EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".cs": "csharp",
}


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


def _read_context(file_path: Path, line_number: int, context: int = CONTEXT_LINES) -> str:
    """Read ~2*context+1 lines around line_number from disk, so every finding
    — regardless of which engine produced it — carries a consistent, useful
    window of surrounding code instead of a single bare line. This is what
    both the vulnerability-detail page and the AI prompt (which sends
    code_snippet verbatim) end up showing."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""

    if line_number <= 0 or not lines:
        return ""

    start = max(0, line_number - 1 - context)
    end = min(len(lines), line_number + context)
    width = len(str(end))
    numbered = [f"{i + 1:>{width}} {lines[i]}" for i in range(start, end)]
    snippet = "\n".join(numbered)
    return snippet[:MAX_SNIPPET_CHARS]


def _detect_languages(files: list[Path]) -> set[str]:
    languages: set[str] = set()
    for f in files:
        lang = EXTENSION_LANGUAGE_MAP.get(f.suffix.lower())
        if lang:
            languages.add(lang)
    return languages


@lru_cache
def _load_rules_yaml() -> dict:
    with SEMGREP_RULES_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _filtered_rules_path(languages: set[str]) -> Path | None:
    """Write a temp Semgrep config containing only rules relevant to the
    languages actually present in this repo (plus 'generic' rules, which are
    cheap regex/path checks rather than full-AST parses). Returns None if the
    filtered set is empty, so the caller can skip invoking Semgrep entirely."""
    try:
        raw = _load_rules_yaml()
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("Could not load Semgrep rules file: %s", exc)
        return None

    keep_languages = languages | {"generic"}
    filtered = [
        rule
        for rule in raw.get("rules", [])
        if set(rule.get("languages", [])) & keep_languages
    ]
    if not filtered:
        return None

    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".yml", prefix="semgrep_rules_", delete=False, encoding="utf-8"
    )
    try:
        yaml.safe_dump({"rules": filtered}, tmp)
    finally:
        tmp.close()
    return Path(tmp.name)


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

        for rule in rules:
            for match in rule.pattern.finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        owasp_category=rule.owasp_category,
                        file_path=str(file_path.relative_to(root_dir)),
                        line_number=line_number,
                        code_snippet=_read_context(file_path, line_number),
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


def _bandit_exclude_arg() -> str:
    return ",".join(f"*/{name}/*" for name in sorted(IGNORED_DIR_NAMES))


def _run_bandit_scan(root_dir: Path, files: list[Path]) -> list[Finding]:
    """Run Bandit against Python sources. Returns [] if bandit is unavailable or fails."""
    has_python_files = any(f.suffix.lower() == ".py" for f in files)
    if not has_python_files:
        return []

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "bandit",
                "-r",
                str(root_dir),
                "-x",
                _bandit_exclude_arg(),
                "-f",
                "json",
                "-q",
            ],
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

        line_number = issue.get("line_number", 0)
        findings.append(
            Finding(
                rule_id=f"BANDIT-{issue.get('test_id', 'UNKNOWN')}",
                title=issue.get("test_name", "Bandit finding"),
                severity=severity,
                owasp_category="A03:2021-Injection",
                file_path=rel_path,
                line_number=line_number,
                code_snippet=_read_context(file_path, line_number) or (issue.get("code", "") or "").strip()[:MAX_SNIPPET_CHARS],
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
    """Locate Semgrep from its isolated security-tools environment first."""
    if settings.SEMGREP_EXECUTABLE:
        configured = Path(settings.SEMGREP_EXECUTABLE)
        if configured.exists():
            return [str(configured)]
        logger.warning("Configured SEMGREP_EXECUTABLE does not exist: %s", configured)

    repo_root = Path(__file__).resolve().parents[2]
    tools_executable = repo_root / "security_tools" / "semgrep_env" / ("Scripts/semgrep.exe" if os.name == "nt" else "bin/semgrep")
    if tools_executable.exists():
        return [str(tools_executable)]

    # Compatibility fallbacks for deployments that have not provisioned tools yet.
    exe = shutil.which("semgrep")
    if exe:
        return [exe]
    candidate = Path(sys.executable).parent / ("semgrep.exe" if os.name == "nt" else "semgrep")
    if candidate.exists():
        return [str(candidate)]
    return None


def _semgrep_jobs() -> int:
    return settings.SEMGREP_JOBS or os.cpu_count() or 4


def _run_semgrep_scan(root_dir: Path, files: list[Path]) -> list[Finding]:
    """Run our custom Semgrep rule pack (SQLi, XSS, command injection, path
    traversal, SSRF, XXE, hardcoded secrets, weak auth, unsafe file ops,
    insecure deserialization, dangerous function calls) — filtered down to
    the languages actually present in this repo, and skipping the same
    noisy/vendor directories the rest of the pipeline ignores. Returns [] if
    Semgrep, the rule pack, or a matching language isn't available, rather
    than failing the scan."""
    command = _semgrep_command()
    if command is None:
        logger.warning("Semgrep is not installed — skipping semgrep scan")
        return []

    languages = _detect_languages(files)
    rules_path = _filtered_rules_path(languages)
    if rules_path is None:
        logger.info("No Semgrep rules match the languages in this repo (%s) — skipping", languages or "none detected")
        return []

    exclude_args = [f"--exclude={name}" for name in sorted(IGNORED_DIR_NAMES)]
    semgrep_args = [
        *command,
        "--config",
        str(rules_path),
        "--json",
        *([] if settings.SEMGREP_DEBUG else ["--quiet"]),
        "--metrics=off",
        "--jobs",
        str(_semgrep_jobs()),
        "--timeout",
        "120",
        "--no-git-ignore",
        *exclude_args,
        str(root_dir),
    ]
    if settings.SEMGREP_DEBUG:
        try:
            rules_preview = rules_path.read_text(encoding="utf-8")
        except OSError as exc:
            rules_preview = f"<could not read generated rules: {exc}>"
        logger.info(
            "Semgrep debug: backend_executable=%s terminal_PATH_executable=%s cwd=%s workspace=%s rules_file=%s rules_contents:\n%s\ncommand=%s",
            command[0], shutil.which("semgrep"), Path.cwd(), root_dir, rules_path, rules_preview, subprocess.list2cmdline(semgrep_args),
        )
    try:
        result = subprocess.run(
            semgrep_args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Semgrep scan timed out — skipping")
        return []
    finally:
        rules_path.unlink(missing_ok=True)

    if settings.SEMGREP_DEBUG:
        logger.info(
            "Semgrep debug: return_code=%s stdout:\n%s\nstderr:\n%s",
            result.returncode, result.stdout, result.stderr,
        )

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

        line_number = res.get("start", {}).get("line", 0)
        findings.append(
            Finding(
                rule_id=f"SEMGREP-{local_rule_id}",
                title=title,
                severity=severity,
                owasp_category=metadata.get("owasp"),
                file_path=rel_path,
                line_number=line_number,
                code_snippet=_read_context(file_path, line_number) or (extra.get("lines", "") or "").strip()[:MAX_SNIPPET_CHARS],
                description=message,
                source="semgrep",
            )
        )
    return findings


def run_builtin_scan(source_dir: Path, files: list[Path] | None = None) -> list[Finding]:
    files = files if files is not None else list_source_files(source_dir)
    return _run_builtin_scan(files, source_dir)


def run_bandit_scan(source_dir: Path, files: list[Path] | None = None) -> list[Finding]:
    files = files if files is not None else list_source_files(source_dir)
    return _run_bandit_scan(source_dir, files)


def run_semgrep_scan(source_dir: Path, files: list[Path] | None = None) -> list[Finding]:
    files = files if files is not None else list_source_files(source_dir)
    return _run_semgrep_scan(source_dir, files)


def run_scan(source_dir: Path) -> tuple[list[Finding], int]:
    """Scan a project's source tree with every engine and return
    (findings, files_scanned_count). Convenience wrapper for callers that
    don't need incremental/per-engine results — the scan API itself calls
    run_builtin_scan/run_bandit_scan/run_semgrep_scan directly so it can
    persist findings as each engine finishes."""
    files = list_source_files(source_dir)
    logger.info("Scanning %d source files under %s", len(files), source_dir)

    findings = run_builtin_scan(source_dir, files)
    findings.extend(run_bandit_scan(source_dir, files))
    findings.extend(run_semgrep_scan(source_dir, files))

    return findings, len(files)
