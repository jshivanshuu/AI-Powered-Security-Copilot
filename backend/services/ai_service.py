import json
from functools import lru_cache

import anthropic

from app.config import get_settings
from database.models import Vulnerability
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


class AIServiceError(Exception):
    pass


class AIRefusalError(AIServiceError):
    """Raised when the model declines to analyze the finding for safety reasons."""


@lru_cache
def _get_client() -> anthropic.Anthropic:
    if not settings.ANTHROPIC_API_KEY:
        # Falls through to anthropic's own credential resolution (env var /
        # `ant auth login` profile) if this is unset; only raise once we know
        # neither is available.
        pass
    return anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY or None)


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


def explain_vulnerability(vuln: Vulnerability) -> dict:
    """Call Claude to produce an explanation, risk assessment, attack scenario, and
    remediation for a single vulnerability finding. Returns a dict matching
    VulnerabilityExplainResponse."""
    client = _get_client()

    try:
        response = client.messages.create(
            model=settings.ANTHROPIC_MODEL,
            max_tokens=2048,
            output_config={"format": {"type": "json_schema", "schema": _EXPLANATION_SCHEMA}},
            messages=[{"role": "user", "content": _build_prompt(vuln)}],
        )
    except anthropic.APIStatusError as exc:
        logger.error("Anthropic API error while explaining %s: %s", vuln.id, exc)
        raise AIServiceError(str(exc)) from exc
    except anthropic.APIConnectionError as exc:
        logger.error("Anthropic connection error while explaining %s: %s", vuln.id, exc)
        raise AIServiceError("Could not reach the Claude API") from exc
    except (TypeError, ValueError) as exc:
        # The SDK raises a plain TypeError (not an APIStatusError) when no
        # credentials are resolvable at all — surface it as a clean 502
        # instead of letting it escape as an unhandled 500.
        logger.error("Anthropic client misconfigured while explaining %s: %s", vuln.id, exc)
        raise AIServiceError(
            "Claude API is not configured on the server (missing ANTHROPIC_API_KEY)"
        ) from exc
    except Exception as exc:  # noqa: BLE001 - last resort at this external-call boundary
        logger.exception("Unexpected error while explaining %s", vuln.id)
        raise AIServiceError(f"Unexpected error calling Claude: {exc}") from exc

    if response.stop_reason == "refusal":
        raise AIRefusalError(
            "Claude declined to analyze this finding. Try again or review it manually."
        )

    text_block = next((b.text for b in response.content if b.type == "text"), None)
    if not text_block:
        raise AIServiceError("Claude returned no explanation content")

    try:
        return json.loads(text_block)
    except json.JSONDecodeError as exc:
        raise AIServiceError("Claude returned malformed JSON") from exc
