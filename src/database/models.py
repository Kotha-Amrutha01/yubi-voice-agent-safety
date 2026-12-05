"""SQLAlchemy ORM models compatible with both SQLite and PostgreSQL."""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class TranscriptModel(Base):
    __tablename__ = "transcripts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    call_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    customer_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    call_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    transcript_text: Mapped[str] = mapped_column(Text, nullable=False)
    masked_transcript_text: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    audit_record: Mapped["AuditRecordModel | None"] = relationship(
        back_populates="transcript",
        uselist=False,
    )


class AuditRecordModel(Base):
    __tablename__ = "audit_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    call_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("transcripts.call_id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    agent_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    customer_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    call_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    audited_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status_reason: Mapped[str] = mapped_column(Text, nullable=False)
    safety_disclaimer: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, index=True, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    score_breakdown_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    violation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_violation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    policy_version_snapshot: Mapped[str] = mapped_column(String(64), nullable=False)
    detector_suite_version: Mapped[str] = mapped_column(String(32), nullable=False)
    evaluated_policy_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    transcript_char_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_incomplete: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_failed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    transcript: Mapped[TranscriptModel] = relationship(back_populates="audit_record")
    violations: Mapped[list["ViolationModel"]] = relationship(
        back_populates="audit_record",
        cascade="all, delete-orphan",
    )
    detector_executions: Mapped[list["DetectorExecutionModel"]] = relationship(
        back_populates="audit_record",
        cascade="all, delete-orphan",
    )
    metadata_entries: Mapped[list["AuditMetadataModel"]] = relationship(
        back_populates="audit_record",
        cascade="all, delete-orphan",
    )


class ViolationModel(Base):
    __tablename__ = "violations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    violation_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    audit_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_records.audit_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    call_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    policy_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    violation_category: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(32), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    speaker: Mapped[str] = mapped_column(String(16), default="UNKNOWN", nullable=False)
    turn_index: Mapped[int | None] = mapped_column(Integer, nullable=True)

    audit_record: Mapped[AuditRecordModel] = relationship(back_populates="violations")


class DetectorExecutionModel(Base):
    __tablename__ = "detector_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_records.audit_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    detector_name: Mapped[str] = mapped_column(String(64), nullable=False)
    detector_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    execution_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    audit_record: Mapped[AuditRecordModel] = relationship(back_populates="detector_executions")


class AuditMetadataModel(Base):
    __tablename__ = "audit_metadata"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_records.audit_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    meta_key: Mapped[str] = mapped_column(String(128), nullable=False)
    meta_value: Mapped[str] = mapped_column(Text, nullable=False)

    audit_record: Mapped[AuditRecordModel] = relationship(back_populates="metadata_entries")


class PolicyModel(Base):
    __tablename__ = "policies"

    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    policy_name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(32), nullable=False)
    detection_conditions_json: Mapped[str] = mapped_column(Text, nullable=False)
    enabled_status: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)
