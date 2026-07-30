"""Specialist engines return the same Finding shape; persistence happens only in the aggregator."""
import json
import re
from pathlib import Path

from database.models import Severity
from services.scanner_service import Finding, _read_context

SECRET_RULES = [
    ("AWS access key", r"\b(AKIA[0-9A-Z]{16})\b", Severity.CRITICAL),
    ("Private SSH key", r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----", Severity.CRITICAL),
    ("JWT secret", r"(?i)(jwt[_-]?secret|secret[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}", Severity.HIGH),
    ("Credential or API token", r"(?i)(api[_-]?key|password|token)\s*[:=]\s*['\"][^'\"\s]{8,}", Severity.HIGH),
]
CONFIG_RULES = [
    ("Debug mode enabled", r"(?i)\b(DEBUG\s*=\s*True|debug\s*[:=]\s*true)\b", Severity.MEDIUM, "Disable debug mode outside development."),
    ("Permissive CORS policy", r"(?i)(allow_origins\s*=\s*\[?['\"]\*|Access-Control-Allow-Origin.*\*)", Severity.HIGH, "Allow only trusted origins."),
    ("Insecure cookie setting", r"(?i)(SESSION_COOKIE_SECURE\s*=\s*False|secure\s*[:=]\s*false)", Severity.MEDIUM, "Set Secure and HttpOnly cookie flags."),
    ("HTTPS enforcement missing", r"(?i)(SECURE_SSL_REDIRECT\s*=\s*False|force_https\s*[:=]\s*false)", Severity.MEDIUM, "Enforce HTTPS redirects in production."),
]


def _text_files(root: Path):
    for p in root.rglob("*"):
        if p.is_file() and not any(x in {".git", "node_modules", "venv", ".venv"} for x in p.parts):
            try: yield p, p.read_text(encoding="utf-8", errors="ignore")
            except OSError: continue


def scan_secrets(root: Path, metadata: dict) -> list[Finding]:
    findings = []
    for path, content in _text_files(root):
        for title, pattern, severity in SECRET_RULES:
            for match in re.finditer(pattern, content):
                line = content.count("\n", 0, match.start()) + 1
                findings.append(Finding("SECRET-" + title.upper().replace(" ", "-"), title, severity, "A07:2021-Identification and Authentication Failures", str(path.relative_to(root)), line, _read_context(path, line), "A potential exposed secret was detected. Rotate it and store it in a secret manager.", "secrets"))
    return findings


def scan_configuration(root: Path, metadata: dict) -> list[Finding]:
    findings = []
    for path, content in _text_files(root):
        for title, pattern, severity, recommendation in CONFIG_RULES:
            for match in re.finditer(pattern, content):
                line = content.count("\n", 0, match.start()) + 1
                findings.append(Finding("CONFIG-" + title.upper().replace(" ", "-"), title, severity, "A05:2021-Security Misconfiguration", str(path.relative_to(root)), line, _read_context(path, line), recommendation, "configuration"))
    return findings


def scan_dependencies(root: Path, metadata: dict) -> list[Finding]:
    """Manifest analysis is offline-safe. Version ranges are flagged for review; an OSV/SCA provider can enrich this engine."""
    findings = []
    for manifest in metadata["dependency_files"]:
        path = root / manifest
        text = path.read_text(encoding="utf-8", errors="ignore")
        if path.name == "package.json":
            try: packages = {**json.loads(text).get("dependencies", {}), **json.loads(text).get("devDependencies", {})}
            except json.JSONDecodeError: packages = {}
            rows = [(name, str(version)) for name, version in packages.items()]
        elif path.name == "requirements.txt":
            rows = [(m.group(1), m.group(2) or "") for m in re.finditer(r"^\s*([\w.-]+)\s*(?:==|>=|~=)?\s*([^\s#]*)", text, re.M)]
        else: rows = []
        for package, version in rows:
            if not version or version.startswith(("^", "~", ">", "*")):
                findings.append(Finding("DEPENDENCY-UNPINNED", f"Unpinned dependency: {package}", Severity.LOW, "A06:2021-Vulnerable and Outdated Components", manifest, 0, "", f"Dependency version '{version or 'unspecified'}' cannot be reliably assessed. Pin a reviewed secure version.", "dependencies"))
    return findings
