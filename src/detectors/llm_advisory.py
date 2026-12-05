"""Optional provider-independent LLM advisory detector.

Disabled by default. Never makes sole decisions on critical violations,
validates all model responses via Pydantic, and handles failures explicitly.
"""

from abc import ABC, abstractmethod
import json
from typing import Any

import httpx
from pydantic import BaseModel, Field, ValidationError

from src.core.exceptions import (
    DetectorExecutionError,
    DetectorTimeoutError,
    InvalidDetectorOutputError,
)
from src.core.models import (
    ConfidenceType,
    DetectionMethod,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
    Severity,
    SpeakerRole,
)
from src.detectors.base import BaseDetector


class LLMAdvisoryFindingSchema(BaseModel):
    """Strict Pydantic schema for external LLM violation output."""

    policy_id: str
    explanation: str = Field(min_length=3)
    evidence: str = Field(min_length=1)
    confidence_score: float = Field(ge=0.0, le=1.0)
    severity: Severity = Severity.MEDIUM


class LLMAdvisoryResponseSchema(BaseModel):
    """Expected JSON envelope from an LLM provider."""

    findings: list[LLMAdvisoryFindingSchema] = Field(default_factory=list)


class LLMProvider(ABC):
    """Provider-independent interface for optional LLM safety analysis."""

    @abstractmethod
    def analyze(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> LLMAdvisoryResponseSchema:
        """Analyze transcript and return validated structured findings."""


class OpenAICompatibleLLMProvider(LLMProvider):
    """Generic HTTP client for OpenAI-compatible chat completions endpoints."""

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: float = 15.0,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def analyze(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> LLMAdvisoryResponseSchema:
        if not self.api_key:
            raise DetectorExecutionError("LLM API key is missing.")

        policy_summary = "\n".join(
            f"- {p.policy_id}: {p.policy_name} ({p.description})"
            for p in policies
            if p.enabled_status
        )
        prompt = (
            "You are an AI safety auditor. Return ONLY JSON matching "
            '{"findings":[{"policy_id":"...","explanation":"...","evidence":"...","confidence_score":0.5,"severity":"MEDIUM"}]}.\n'
            f"Policies:\n{policy_summary}\n\nTranscript:\n{transcript.normalized_text[:4000]}"
        )

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(
                    f"{self.base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    json={
                        "model": self.model or "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.0,
                    },
                )
                resp.raise_for_status()
                payload: dict[str, Any] = resp.json()
                raw_content = payload["choices"][0]["message"]["content"]
                parsed_json = json.loads(raw_content)
                return LLMAdvisoryResponseSchema.model_validate(parsed_json)
        except httpx.TimeoutException as exc:
            raise DetectorTimeoutError(f"LLM request timed out: {exc}") from exc
        except (httpx.HTTPError, KeyError, IndexError, TypeError, json.JSONDecodeError, ValidationError) as exc:
            raise InvalidDetectorOutputError(f"Invalid or failed LLM response: {exc}") from exc


class LLMAdvisoryDetector(BaseDetector):
    """Advisory LLM detector wrapper; disabled by default and never sole critical decider."""

    name = "llm_advisory_detector"
    version = "1.0.0"
    is_required = False

    def __init__(self, enabled: bool = False, provider: LLMProvider | None = None) -> None:
        self.enabled = enabled
        self.provider = provider

    def detect(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> list[RawFinding]:
        if not self.enabled:
            return []
        if self.provider is None:
            raise DetectorExecutionError("LLM detector enabled but no provider is configured.")

        enabled_policies = {p.policy_id: p for p in policies if p.enabled_status}
        if not enabled_policies:
            return []

        response = self.provider.analyze(transcript, list(enabled_policies.values()))
        findings: list[RawFinding] = []
        for item in response.findings:
            policy = enabled_policies.get(item.policy_id)
            if not policy:
                continue
            # Invariant: LLM alone may never emit CRITICAL severity; cap advisory at HIGH.
            capped_severity = Severity.HIGH if item.severity == Severity.CRITICAL else item.severity
            findings.append(
                RawFinding(
                    policy_id=policy.policy_id,
                    violation_category=policy.category,
                    severity=capped_severity,
                    evidence=item.evidence[:200],
                    explanation=f"[LLM Advisory - Secondary Signal] {item.explanation}",
                    confidence_score=item.confidence_score,
                    confidence_type=ConfidenceType.LLM_ESTIMATED,
                    detection_method=DetectionMethod.LLM_ADVISORY,
                    recommended_action=policy.recommended_action,
                    speaker=SpeakerRole.UNKNOWN,
                    turn_index=None,
                    contains_sensitive_data=False,
                )
            )
        return findings
