"""Core Pydantic domain models and enums."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

from src.core.constants import (
    DETECTOR_SUITE_VERSION,
    NO_VIOLATION_SAFETY_DISCLAIMER,
    POLICY_ENGINE_VERSION,
)


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionMethod(str, Enum):
    RULE_BASED = "rule_based"
    SENSITIVE_INFO = "sensitive_info"
    POLICY_COMPLIANCE = "policy_compliance"
    OFFLINE_NLP = "offline_nlp"
    LLM_ADVISORY = "llm_advisory"


class ConfidenceType(str, Enum):
    DETERMINISTIC_RULE = "deterministic_rule"
    HEURISTIC_PATTERN = "heuristic_pattern"
    NLP_SIMILARITY = "nlp_similarity"
    LLM_ESTIMATED = "llm_estimated"


class AuditStatus(str, Enum):
    NO_VIOLATION_DETECTED = "NO_VIOLATION_DETECTED"
    VIOLATION_DETECTED = "VIOLATION_DETECTED"
    AUDIT_INCOMPLETE = "AUDIT_INCOMPLETE"
    AUDIT_FAILED = "AUDIT_FAILED"


class DetectorRunStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    SKIPPED = "SKIPPED"


class SpeakerRole(str, Enum):
    AGENT = "AGENT"
    CUSTOMER = "CUSTOMER"
    SYSTEM = "SYSTEM"
    UNKNOWN = "UNKNOWN"


class ConversationTurn(BaseModel):
    """Represents a single parsed speaker turn in a call transcript."""

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole = SpeakerRole.UNKNOWN
    text: str
    start_char: int = Field(default=0, ge=0)
    end_char: int = Field(default=0, ge=0)


class TranscriptInput(BaseModel):
    """Validated raw transcript submission payload."""

    call_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    customer_id: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    transcript_text: str = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("call_id", "agent_id", "customer_id", mode="before")
    @classmethod
    def strip_non_empty_ids(cls, value: Any) -> str:
        if value is None or not isinstance(value, str):
            raise ValueError("Identifier must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Identifier cannot be blank or whitespace only.")
        return cleaned

    @field_validator("transcript_text", mode="before")
    @classmethod
    def validate_transcript_text(cls, value: Any) -> str:
        if value is None or not isinstance(value, str):
            raise ValueError("transcript_text must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("transcript_text cannot be empty or whitespace only.")
        return cleaned


class ProcessedTranscript(BaseModel):
    """Normalized and segmented transcript ready for safety detection."""

    call_id: str
    agent_id: str
    customer_id: str
    timestamp: datetime
    raw_text: str
    normalized_text: str
    turns: list[ConversationTurn] = Field(default_factory=list)
    word_count: int = Field(ge=0)
    char_count: int = Field(ge=0)
    was_truncated: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class PolicyRuleCondition(BaseModel):
    """Configurable matching and applicability conditions for a safety policy."""

    keywords: list[str] = Field(default_factory=list)
    regex_patterns: list[str] = Field(default_factory=list)
    negation_words: list[str] = Field(
        default_factory=lambda: ["not", "never", "cannot", "can't", "no", "don't", "do not", "neither"]
    )
    trigger_keywords: list[str] = Field(default_factory=list)
    required_disclosures: list[str] = Field(default_factory=list)
    applicability_keywords: list[str] = Field(default_factory=list)
    semantic_examples: list[str] = Field(default_factory=list)
    applies_to_speakers: list[SpeakerRole] = Field(
        default_factory=lambda: [SpeakerRole.AGENT, SpeakerRole.UNKNOWN]
    )
    min_similarity: float = Field(default=0.38, ge=0.0, le=1.0)
    check_sensitive_types: list[str] = Field(default_factory=list)


class PolicyDefinition(BaseModel):
    """Configurable financial voice-agent safety policy."""

    policy_id: str = Field(min_length=1, max_length=64)
    policy_name: str = Field(min_length=1, max_length=200)
    category: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1)
    severity: Severity
    detection_method: DetectionMethod
    detection_conditions: PolicyRuleCondition = Field(default_factory=PolicyRuleCondition)
    enabled_status: bool = True
    policy_version: str = "1.0.0"
    recommended_action: str = "Escalate to compliance team and retrain voice agent prompt."


class RawFinding(BaseModel):
    """Single detection finding emitted by an individual detector before aggregation."""

    policy_id: str
    violation_category: str
    severity: Severity
    evidence: str
    explanation: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_type: ConfidenceType
    detection_method: DetectionMethod
    recommended_action: str
    speaker: SpeakerRole = SpeakerRole.UNKNOWN
    turn_index: int | None = None
    contains_sensitive_data: bool = False


class ViolationRecord(BaseModel):
    """Aggregated, masked, and persisted violation record tied to a call audit."""

    violation_id: str = Field(default_factory=lambda: f"VIO-{uuid4().hex[:12].upper()}")
    call_id: str
    policy_id: str
    violation_category: str
    severity: Severity
    evidence: str
    explanation: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_type: ConfidenceType
    detection_method: DetectionMethod
    recommended_action: str
    speaker: SpeakerRole = SpeakerRole.UNKNOWN
    turn_index: int | None = None


class DetectorExecutionResult(BaseModel):
    """Execution telemetry and output for a single detector run."""

    detector_name: str
    detector_version: str
    status: DetectorRunStatus
    findings: list[RawFinding] = Field(default_factory=list)
    execution_time_ms: float = Field(default=0.0, ge=0.0)
    error_message: str | None = None
    is_required: bool = True


class RiskSummary(BaseModel):
    """Transparent heuristic risk calculation result."""

    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: RiskLevel
    score_breakdown: dict[str, Any] = Field(default_factory=dict)


class AuditResult(BaseModel):
    """Complete immutable audit output for a single voice-agent call transcript."""

    audit_id: str = Field(default_factory=lambda: f"AUD-{uuid4().hex[:12].upper()}")
    call_id: str
    agent_id: str
    customer_id: str
    call_timestamp: datetime
    audited_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: AuditStatus
    status_reason: str
    safety_disclaimer: str = NO_VIOLATION_SAFETY_DISCLAIMER
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: RiskLevel
    score_breakdown: dict[str, Any] = Field(default_factory=dict)
    violation_count: int = Field(default=0, ge=0)
    critical_violation_count: int = Field(default=0, ge=0)
    violations: list[ViolationRecord] = Field(default_factory=list)
    detector_executions: list[DetectorExecutionResult] = Field(default_factory=list)
    policy_version_snapshot: str = POLICY_ENGINE_VERSION
    detector_suite_version: str = DETECTOR_SUITE_VERSION
    evaluated_policy_ids: list[str] = Field(default_factory=list)
    processing_time_ms: float = Field(default=0.0, ge=0.0)
    transcript_char_count: int = Field(default=0, ge=0)
    is_incomplete: bool = False
    is_failed: bool = False
