import hashlib
import json

from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from sqlalchemy.orm import Session

from app.config import get_settings
from database.models import AIExplanationCache, Vulnerability
from utils.logger import get_logger

logger = get_logger(__name__)
settings = get_settings()

_EXPLANATION_SCHEMA = {
    "type": "object",
    "properties": {
        "explanation": {
            "type": "string",
            "description": "Plain-English explanation of what the vulnerability is and why it's dangerous.",
        },
        "impact": {
            "type": "string",
            "description": "The realistic business/technical impact if this is exploited.",
        },
        "attack_scenario": {
            "type": "string",
            "description": "A concrete, step-by-step example of how an attacker could exploit this finding.",
        },
        "remediation_summary": {
            "type": "string",
            "description": "A concise, actionable explanation of how to fix the issue.",
        },
        "remediation_code": {
            "type": "string",
            "description": "A corrected code snippet demonstrating the secure approach. Use the same language as the original snippet.",
        },
    },
    "required": [
        "explanation",
        "impact",
        "attack_scenario",
        "remediation_summary",
        "remediation_code",
    ],
    "additionalProperties": False,
}

# finish_reason values that mean the model declined to answer rather than
# simply running out of tokens or hitting some other benign stop condition.
_REFUSAL_FINISH_REASONS = {
    types.FinishReason.SAFETY,
    types.FinishReason.PROHIBITED_CONTENT,
    types.FinishReason.BLOCKLIST,
    types.FinishReason.RECITATION,
    types.FinishReason.SPII,
}


class AIServiceError(Exception):
    pass


class AIRefusalError(AIServiceError):
    """Raised when the model declines to analyze the finding for safety reasons."""


def _get_client() -> genai.Client:
    try:
        return genai.Client(api_key=settings.GEMINI_API_KEY)
    except ValueError as exc:
        # google-genai raises a plain ValueError at client-construction time
        # when no API key is resolvable (no Vertex AI / ADC configured either).
        raise AIServiceError(
            "Gemini API is not configured on the server (missing GEMINI_API_KEY)"
        ) from exc


def _build_prompt(vuln: Vulnerability) -> str:
    return f"""You are a senior application security engineer reviewing a static-analysis finding.

Finding: {vuln.title}
Rule ID: {vuln.rule_id}
OWASP category: {vuln.owasp_category or "Unknown"}
Severity: {vuln.severity.value}
File: {vuln.file_path} (line {vuln.line_number})

Code snippet:
```
{vuln.code_snippet or "(snippet unavailable)"}
```

Scanner description: {vuln.description or "(none provided)"}

Analyze this finding for a developer who is not a security expert. Be specific to the code
shown rather than generic. This is defensive security review of the developer's own codebase.
"""


def _code_hash(code_snippet: str | None) -> str:
    return hashlib.sha256((code_snippet or "").encode("utf-8")).hexdigest()


def _get_cached_explanation(db: Session, rule_id: str, code_hash: str) -> dict | None:
    row = (
        db.query(AIExplanationCache)
        .filter(AIExplanationCache.rule_id == rule_id, AIExplanationCache.code_hash == code_hash)
        .first()
    )
    if not row:
        return None
    return {
        "explanation": row.explanation,
        "impact": row.impact,
        "attack_scenario": row.attack_scenario,
        "remediation_summary": row.remediation_summary,
        "remediation_code": row.remediation_code,
    }


def _store_cached_explanation(db: Session, rule_id: str, code_hash: str, result: dict) -> None:
    try:
        db.add(
            AIExplanationCache(
                rule_id=rule_id,
                code_hash=code_hash,
                explanation=result["explanation"],
                impact=result["impact"],
                attack_scenario=result["attack_scenario"],
                remediation_summary=result["remediation_summary"],
                remediation_code=result["remediation_code"],
            )
        )
        db.commit()
    except Exception:  # noqa: BLE001 - caching is an optimization, never fatal
        db.rollback()
        logger.warning("Could not write AI explanation cache entry for rule %s", rule_id)


def _call_gemini(prompt: str) -> dict:
    client = _get_client()

    try:
        response = client.models.generate_content(
            model=settings.GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                max_output_tokens=2048,
                response_mime_type="application/json",
                response_json_schema=_EXPLANATION_SCHEMA,
            ),
        )
    except genai_errors.APIError as exc:
        logger.error("Gemini API error while explaining a finding: %s", exc)
        raise AIServiceError(str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - last resort at this external-call boundary
        logger.exception("Unexpected error while calling Gemini")
        raise AIServiceError(f"Unexpected error calling Gemini: {exc}") from exc

    candidates = response.candidates or []
    if not candidates:
        block_reason = getattr(response.prompt_feedback, "block_reason", None) if response.prompt_feedback else None
        if block_reason:
            raise AIRefusalError("Gemini declined to analyze this finding. Try again or review it manually.")
        raise AIServiceError("Gemini returned no response content")

    if candidates[0].finish_reason in _REFUSAL_FINISH_REASONS:
        raise AIRefusalError("Gemini declined to analyze this finding. Try again or review it manually.")

    text = response.text
    if not text:
        raise AIServiceError("Gemini returned no explanation content")

    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise AIServiceError("Gemini returned malformed JSON") from exc


def explain_vulnerability(db: Session, vuln: Vulnerability) -> dict:
    """Explain a finding via Gemini, or return a cached explanation if the
    same rule has already been explained for identical code — across files,
    scans, and projects, not just within one scan."""
    code_hash = _code_hash(vuln.code_snippet)
    cached = _get_cached_explanation(db, vuln.rule_id, code_hash)
    if cached is not None:
        logger.info("AI explanation cache hit for rule %s", vuln.rule_id)
        return cached

    result = _call_gemini(_build_prompt(vuln))
    _store_cached_explanation(db, vuln.rule_id, code_hash, result)
    return result
