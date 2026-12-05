"""Pydantic request and response schemas for the FastAPI REST API."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from src.core.models import (
    AuditResult,
    DetectionMethod,
    PolicyDefinition,
    PolicyRuleCondition,
    Severity,
    TranscriptInput,
    ViolationRecord,
)


class HealthResponse(BaseModel):
    status: str
    app_name: str
    database_status: str
    total_policies: int
    enabled_policies: int
    total_audits: int


class TranscriptCreateRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    customer_id: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    transcript_text: str = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TranscriptSubmitResponse(BaseModel):
    call_id: str
    created_new: bool
    message: str
    audit: AuditResult | None = None


class RejectedItemSchema(BaseModel):
    row_index: int
    call_id: str | None
    reason: str


class FileUploadResponse(BaseModel):
    filename: str
    accepted_count: int
    rejected_count: int
    duplicate_call_ids: list[str]
    rejected_records: list[RejectedItemSchema]
    audits_completed: int = 0
    audit_results: list[AuditResult] = Field(default_factory=list)


class BatchAuditRequest(BaseModel):
    call_ids: list[str] = Field(default_factory=list)
    transcripts: list[TranscriptInput] = Field(default_factory=list)
    force_reaudit: bool = False


class BatchAuditResponse(BaseModel):
    total_submitted: int
    audited_new: int
    skipped_idempotent: int
    failed_count: int
    status_counts: dict[str, int]
    total_violations: int
    critical_violations: int
    execution_time_ms: float
    results: list[AuditResult]
    failed_records: list[dict[str, str]]


class AuditListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AuditResult]


class AuditDetailResponse(BaseModel):
    audit: AuditResult
    masked_transcript_text: str | None = None


class ViolationListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ViolationRecord]


class PolicyCreateRequest(BaseModel):
    policy_id: str = Field(min_length=1, max_length=64)
    policy_name: str = Field(min_length=1, max_length=200)
    category: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1)
    severity: Severity
    detection_method: DetectionMethod
    detection_conditions: PolicyRuleCondition = Field(default_factory=PolicyRuleCondition)
    enabled_status: bool = True
    policy_version: str = "1.0.0"
    recommended_action: str = "Escalate to compliance team."


class PolicyUpdateRequest(BaseModel):
    policy_name: str | None = None
    category: str | None = None
    description: str | None = None
    severity: Severity | None = None
    detection_method: DetectionMethod | None = None
    detection_conditions: PolicyRuleCondition | None = None
    enabled_status: bool | None = None
    recommended_action: str | None = None


class PolicyListResponse(BaseModel):
    total: int
    enabled_count: int
    items: list[PolicyDefinition]
