"""Repository abstraction for transcripts, policies, audits, violations, and analytics."""

from datetime import datetime
import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from src.core.exceptions import DatabaseOperationError, DuplicateCallError, PolicyError
from src.core.models import (
    AuditResult,
    AuditStatus,
    ConfidenceType,
    DetectionMethod,
    DetectorExecutionResult,
    DetectorRunStatus,
    PolicyDefinition,
    PolicyRuleCondition,
    RiskLevel,
    Severity,
    SpeakerRole,
    TranscriptInput,
    ViolationRecord,
)
from src.database.models import (
    AuditMetadataModel,
    AuditRecordModel,
    DetectorExecutionModel,
    PolicyModel,
    TranscriptModel,
    ViolationModel,
)
from src.policies.manager import PolicyManager
from src.utils.masking import mask_sensitive_text


class AuditRepository:
    """Data-access layer decoupling audit business logic from SQLAlchemy/SQL details."""

    def __init__(self, session_factory: sessionmaker) -> None:
        self.session_factory = session_factory

    # ------------------------------------------------------------------
    # Transcript persistence
    # ------------------------------------------------------------------

    def save_transcript(
        self,
        transcript: TranscriptInput,
        allow_idempotent: bool = True,
    ) -> tuple[TranscriptInput, bool]:
        """Persist a transcript; returns (transcript, created_new)."""
        try:
            with self.session_factory() as session:
                try:
                    existing = session.scalar(
                        select(TranscriptModel).where(TranscriptModel.call_id == transcript.call_id)
                    )
                    if existing is not None:
                        if not allow_idempotent:
                            raise DuplicateCallError(
                                f"Transcript with call_id '{transcript.call_id}' already exists."
                            )
                        return self._to_transcript_input(existing), False

                    model = TranscriptModel(
                        call_id=transcript.call_id,
                        agent_id=transcript.agent_id,
                        customer_id=transcript.customer_id,
                        call_timestamp=transcript.timestamp,
                        transcript_text=transcript.transcript_text,
                        masked_transcript_text=mask_sensitive_text(transcript.transcript_text),
                        metadata_json=json.dumps(transcript.metadata),
                    )
                    session.add(model)
                    session.commit()
                    return transcript, True
                except DuplicateCallError:
                    session.rollback()
                    raise
                except IntegrityError as exc:
                    session.rollback()
                    if allow_idempotent:
                        existing = session.scalar(
                            select(TranscriptModel).where(TranscriptModel.call_id == transcript.call_id)
                        )
                        if existing is not None:
                            return self._to_transcript_input(existing), False
                    raise DuplicateCallError(
                        f"Duplicate call_id constraint violation for '{transcript.call_id}'."
                    ) from exc
                except SQLAlchemyError as exc:
                    session.rollback()
                    raise DatabaseOperationError(f"Failed to persist transcript: {exc}") from exc
        except SQLAlchemyError as exc:
            raise DatabaseOperationError(f"Failed to acquire database session: {exc}") from exc

    def get_transcript(self, call_id: str) -> TranscriptInput | None:
        with self.session_factory() as session:
            row = session.scalar(select(TranscriptModel).where(TranscriptModel.call_id == call_id))
            return self._to_transcript_input(row) if row else None

    def get_masked_transcript_text(self, call_id: str) -> str | None:
        with self.session_factory() as session:
            row = session.scalar(select(TranscriptModel).where(TranscriptModel.call_id == call_id))
            return row.masked_transcript_text if row else None

    def count_transcripts(self) -> int:
        with self.session_factory() as session:
            return int(session.scalar(select(func.count()).select_from(TranscriptModel)) or 0)

    # ------------------------------------------------------------------
    # Audit & violation persistence
    # ------------------------------------------------------------------

    def save_audit_result(
        self,
        result: AuditResult,
        replace_existing: bool = False,
    ) -> AuditResult:
        """Persist an AuditResult idempotently by call_id."""
        with self.session_factory() as session:
            try:
                existing = session.scalar(
                    select(AuditRecordModel).where(AuditRecordModel.call_id == result.call_id)
                )
                if existing is not None:
                    if not replace_existing:
                        return self._to_audit_result(existing)
                    session.delete(existing)
                    session.flush()

                audit_row = AuditRecordModel(
                    audit_id=result.audit_id,
                    call_id=result.call_id,
                    agent_id=result.agent_id,
                    customer_id=result.customer_id,
                    call_timestamp=result.call_timestamp,
                    audited_at=result.audited_at,
                    status=result.status.value,
                    status_reason=result.status_reason,
                    safety_disclaimer=result.safety_disclaimer,
                    risk_score=result.risk_score,
                    risk_level=result.risk_level.value,
                    score_breakdown_json=json.dumps(result.score_breakdown),
                    violation_count=result.violation_count,
                    critical_violation_count=result.critical_violation_count,
                    policy_version_snapshot=result.policy_version_snapshot,
                    detector_suite_version=result.detector_suite_version,
                    evaluated_policy_ids_json=json.dumps(result.evaluated_policy_ids),
                    processing_time_ms=result.processing_time_ms,
                    transcript_char_count=result.transcript_char_count,
                    is_incomplete=result.is_incomplete,
                    is_failed=result.is_failed,
                )

                for v in result.violations:
                    audit_row.violations.append(
                        ViolationModel(
                            violation_id=v.violation_id,
                            audit_id=result.audit_id,
                            call_id=v.call_id,
                            policy_id=v.policy_id,
                            violation_category=v.violation_category,
                            severity=v.severity.value,
                            evidence=mask_sensitive_text(v.evidence),
                            explanation=mask_sensitive_text(v.explanation),
                            confidence_score=v.confidence_score,
                            confidence_type=v.confidence_type.value,
                            detection_method=v.detection_method.value,
                            recommended_action=v.recommended_action,
                            speaker=v.speaker.value,
                            turn_index=v.turn_index,
                        )
                    )

                for d in result.detector_executions:
                    audit_row.detector_executions.append(
                        DetectorExecutionModel(
                            audit_id=result.audit_id,
                            detector_name=d.detector_name,
                            detector_version=d.detector_version,
                            status=d.status.value,
                            execution_time_ms=d.execution_time_ms,
                            error_message=d.error_message,
                            is_required=d.is_required,
                            finding_count=len(d.findings),
                        )
                    )

                audit_row.metadata_entries.append(
                    AuditMetadataModel(
                        audit_id=result.audit_id,
                        meta_key="evaluated_policy_count",
                        meta_value=str(len(result.evaluated_policy_ids)),
                    )
                )

                session.add(audit_row)
                session.commit()
                session.refresh(audit_row)
                return self._to_audit_result(audit_row)
            except SQLAlchemyError as exc:
                session.rollback()
                raise DatabaseOperationError(f"Failed to persist audit result: {exc}") from exc

    def get_audit_by_call_id(self, call_id: str) -> AuditResult | None:
        with self.session_factory() as session:
            row = session.scalar(
                select(AuditRecordModel).where(AuditRecordModel.call_id == call_id)
            )
            return self._to_audit_result(row) if row else None

    def list_audits(
        self,
        call_id: str | None = None,
        status: AuditStatus | None = None,
        severity: Severity | None = None,
        category: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[AuditResult], int]:
        with self.session_factory() as session:
            stmt = select(AuditRecordModel)
            if call_id:
                stmt = stmt.where(AuditRecordModel.call_id.ilike(f"%{call_id.strip()}%"))
            if status:
                stmt = stmt.where(AuditRecordModel.status == status.value)
            if date_from:
                stmt = stmt.where(AuditRecordModel.call_timestamp >= date_from)
            if date_to:
                stmt = stmt.where(AuditRecordModel.call_timestamp <= date_to)
            if severity or category:
                subq = select(ViolationModel.audit_id)
                if severity:
                    subq = subq.where(ViolationModel.severity == severity.value)
                if category:
                    subq = subq.where(ViolationModel.violation_category == category)
                stmt = stmt.where(AuditRecordModel.audit_id.in_(subq))

            rows = list(
                session.scalars(stmt.order_by(AuditRecordModel.audited_at.desc())).all()
            )
            total = len(rows)
            sliced = rows[offset : offset + limit]
            return [self._to_audit_result(r) for r in sliced], total

    def list_violations(
        self,
        call_id: str | None = None,
        severity: Severity | None = None,
        category: str | None = None,
        policy_id: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[ViolationRecord], int]:
        with self.session_factory() as session:
            stmt = select(ViolationModel)
            if call_id:
                stmt = stmt.where(ViolationModel.call_id.ilike(f"%{call_id.strip()}%"))
            if severity:
                stmt = stmt.where(ViolationModel.severity == severity.value)
            if category:
                stmt = stmt.where(ViolationModel.violation_category == category)
            if policy_id:
                stmt = stmt.where(ViolationModel.policy_id == policy_id)

            rows = list(session.scalars(stmt.order_by(ViolationModel.id.desc())).all())
            total = len(rows)
            sliced = rows[offset : offset + limit]
            return [self._to_violation_record(v) for v in sliced], total

    # ------------------------------------------------------------------
    # Policy persistence & synchronization
    # ------------------------------------------------------------------

    def sync_policies_from_manager(self, manager: PolicyManager) -> None:
        """Seed missing policies into the DB without overwriting user toggles."""
        with self.session_factory() as session:
            try:
                for policy in manager.list_policies(enabled_only=False):
                    existing = session.get(PolicyModel, policy.policy_id)
                    if existing is None:
                        session.add(self._to_policy_model(policy))
                session.commit()
            except SQLAlchemyError as exc:
                session.rollback()
                raise DatabaseOperationError(f"Failed to sync policies: {exc}") from exc

    def load_policy_manager(self) -> PolicyManager:
        """Load all persisted policies into a PolicyManager instance."""
        with self.session_factory() as session:
            rows = list(session.scalars(select(PolicyModel).order_by(PolicyModel.policy_id)).all())
            policies = [self._to_policy_definition(r) for r in rows]
            return PolicyManager(policies)

    def upsert_policy(self, policy: PolicyDefinition) -> PolicyDefinition:
        with self.session_factory() as session:
            try:
                existing = session.get(PolicyModel, policy.policy_id)
                if existing is None:
                    session.add(self._to_policy_model(policy))
                else:
                    existing.policy_name = policy.policy_name
                    existing.category = policy.category
                    existing.description = policy.description
                    existing.severity = policy.severity.value
                    existing.detection_method = policy.detection_method.value
                    existing.detection_conditions_json = policy.detection_conditions.model_dump_json()
                    existing.enabled_status = policy.enabled_status
                    existing.policy_version = policy.policy_version
                    existing.recommended_action = policy.recommended_action
                session.commit()
                return policy
            except SQLAlchemyError as exc:
                session.rollback()
                raise DatabaseOperationError(f"Failed to save policy '{policy.policy_id}': {exc}") from exc

    def update_policy_fields(self, policy_id: str, updates: dict[str, Any]) -> PolicyDefinition:
        manager = self.load_policy_manager()
        try:
            updated = manager.update_policy(policy_id, updates)
        except PolicyError:
            raise
        return self.upsert_policy(updated)

    # ------------------------------------------------------------------
    # Dashboard Analytics Aggregation
    # ------------------------------------------------------------------

    def get_dashboard_metrics(self) -> dict[str, Any]:
        """Compute live overview and chart metrics directly from persisted DB records."""
        with self.session_factory() as session:
            total_transcripts = int(
                session.scalar(select(func.count()).select_from(TranscriptModel)) or 0
            )
            audits = list(session.scalars(select(AuditRecordModel)).all())
            violations = list(session.scalars(select(ViolationModel)).all())

            total_audited = len(audits)
            total_violations = len(violations)
            critical_violations = sum(1 for v in violations if v.severity == Severity.CRITICAL.value)
            no_violation_audits = sum(
                1 for a in audits if a.status == AuditStatus.NO_VIOLATION_DETECTED.value
            )
            incomplete_audits = sum(
                1 for a in audits if a.status == AuditStatus.AUDIT_INCOMPLETE.value or a.is_incomplete
            )
            failed_audits = sum(1 for a in audits if a.status == AuditStatus.AUDIT_FAILED.value)

            complete_audits = max(0, total_audited - incomplete_audits - failed_audits)
            compliance_pct = (
                round((no_violation_audits / complete_audits) * 100.0, 2)
                if complete_audits > 0
                else 0.0
            )

            by_category: dict[str, int] = {}
            by_severity: dict[str, int] = {s.value: 0 for s in Severity}
            for v in violations:
                by_category[v.violation_category] = by_category.get(v.violation_category, 0) + 1
                by_severity[v.severity] = by_severity.get(v.severity, 0) + 1

            status_counts: dict[str, int] = {s.value: 0 for s in AuditStatus}
            daily_trends: dict[str, dict[str, int]] = {}
            risk_scores: list[float] = []

            for a in audits:
                status_counts[a.status] = status_counts.get(a.status, 0) + 1
                risk_scores.append(a.risk_score)
                day_key = a.call_timestamp.strftime("%Y-%m-%d")
                bucket = daily_trends.setdefault(day_key, {"calls": 0, "violations": 0})
                bucket["calls"] += 1
                bucket["violations"] += a.violation_count

            return {
                "total_calls_received": total_transcripts,
                "total_calls_audited": total_audited,
                "total_violations": total_violations,
                "critical_violations": critical_violations,
                "compliance_percentage": compliance_pct,
                "incomplete_audits": incomplete_audits,
                "failed_audits": failed_audits,
                "violations_by_category": by_category,
                "violations_by_severity": by_severity,
                "status_distribution": status_counts,
                "risk_scores": risk_scores,
                "daily_trends": [
                    {"date": day, **vals} for day, vals in sorted(daily_trends.items())
                ],
            }

    # ------------------------------------------------------------------
    # Mapping helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_transcript_input(row: TranscriptModel) -> TranscriptInput:
        return TranscriptInput(
            call_id=row.call_id,
            agent_id=row.agent_id,
            customer_id=row.customer_id,
            timestamp=row.call_timestamp,
            transcript_text=row.transcript_text,
            metadata=json.loads(row.metadata_json or "{}"),
        )

    @staticmethod
    def _to_violation_record(v: ViolationModel) -> ViolationRecord:
        return ViolationRecord(
            violation_id=v.violation_id,
            call_id=v.call_id,
            policy_id=v.policy_id,
            violation_category=v.violation_category,
            severity=Severity(v.severity),
            evidence=mask_sensitive_text(v.evidence),
            explanation=mask_sensitive_text(v.explanation),
            confidence_score=v.confidence_score,
            confidence_type=ConfidenceType(v.confidence_type),
            detection_method=DetectionMethod(v.detection_method),
            recommended_action=v.recommended_action,
            speaker=SpeakerRole(v.speaker),
            turn_index=v.turn_index,
        )

    @classmethod
    def _to_audit_result(cls, row: AuditRecordModel) -> AuditResult:
        return AuditResult(
            audit_id=row.audit_id,
            call_id=row.call_id,
            agent_id=row.agent_id,
            customer_id=row.customer_id,
            call_timestamp=row.call_timestamp,
            audited_at=row.audited_at,
            status=AuditStatus(row.status),
            status_reason=row.status_reason,
            safety_disclaimer=row.safety_disclaimer,
            risk_score=row.risk_score,
            risk_level=RiskLevel(row.risk_level),
            score_breakdown=json.loads(row.score_breakdown_json or "{}"),
            violation_count=row.violation_count,
            critical_violation_count=row.critical_violation_count,
            violations=[cls._to_violation_record(v) for v in row.violations],
            detector_executions=[
                DetectorExecutionResult(
                    detector_name=d.detector_name,
                    detector_version=d.detector_version,
                    status=DetectorRunStatus(d.status),
                    findings=[],
                    execution_time_ms=d.execution_time_ms,
                    error_message=d.error_message,
                    is_required=d.is_required,
                )
                for d in row.detector_executions
            ],
            policy_version_snapshot=row.policy_version_snapshot,
            detector_suite_version=row.detector_suite_version,
            evaluated_policy_ids=json.loads(row.evaluated_policy_ids_json or "[]"),
            processing_time_ms=row.processing_time_ms,
            transcript_char_count=row.transcript_char_count,
            is_incomplete=row.is_incomplete,
            is_failed=row.is_failed,
        )

    @staticmethod
    def _to_policy_model(policy: PolicyDefinition) -> PolicyModel:
        return PolicyModel(
            policy_id=policy.policy_id,
            policy_name=policy.policy_name,
            category=policy.category,
            description=policy.description,
            severity=policy.severity.value,
            detection_method=policy.detection_method.value,
            detection_conditions_json=policy.detection_conditions.model_dump_json(),
            enabled_status=policy.enabled_status,
            policy_version=policy.policy_version,
            recommended_action=policy.recommended_action,
        )

    @staticmethod
    def _to_policy_definition(row: PolicyModel) -> PolicyDefinition:
        return PolicyDefinition(
            policy_id=row.policy_id,
            policy_name=row.policy_name,
            category=row.category,
            description=row.description,
            severity=Severity(row.severity),
            detection_method=DetectionMethod(row.detection_method),
            detection_conditions=PolicyRuleCondition.model_validate_json(
                row.detection_conditions_json
            ),
            enabled_status=row.enabled_status,
            policy_version=row.policy_version,
            recommended_action=row.recommended_action,
        )
