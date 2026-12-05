"""Report generation and masked CSV / JSON exporters."""

import csv
import io
import json
from typing import Any

from src.core.constants import NO_VIOLATION_SAFETY_DISCLAIMER, RISK_SCORE_DISCLAIMER
from src.core.models import AuditResult, AuditStatus, DetectorRunStatus, Severity
from src.utils.masking import mask_sensitive_text


def build_single_call_report(
    audit: AuditResult,
    masked_transcript: str | None = None,
) -> dict[str, Any]:
    """Generate a structured, masked report for an individual audited call."""
    failed_detectors = [
        {
            "detector_name": d.detector_name,
            "status": d.status.value,
            "error_message": d.error_message,
            "is_required": d.is_required,
        }
        for d in audit.detector_executions
        if d.status in {DetectorRunStatus.FAILED, DetectorRunStatus.TIMEOUT}
    ]

    masked_violations = [
        {
            "violation_id": v.violation_id,
            "policy_id": v.policy_id,
            "category": v.violation_category,
            "severity": v.severity.value,
            "evidence": mask_sensitive_text(v.evidence),
            "explanation": mask_sensitive_text(v.explanation),
            "confidence_score": v.confidence_score,
            "confidence_type": v.confidence_type.value,
            "detection_method": v.detection_method.value,
            "recommended_action": v.recommended_action,
            "speaker": v.speaker.value,
            "turn_index": v.turn_index,
        }
        for v in audit.violations
    ]

    return {
        "report_type": "individual_call_audit",
        "audit_id": audit.audit_id,
        "call_id": audit.call_id,
        "agent_id": audit.agent_id,
        "customer_id": audit.customer_id,
        "call_timestamp": audit.call_timestamp.isoformat(),
        "audited_at": audit.audited_at.isoformat(),
        "status": audit.status.value,
        "status_reason": audit.status_reason,
        "is_incomplete": audit.is_incomplete,
        "is_failed": audit.is_failed,
        "risk_score": audit.risk_score,
        "risk_level": audit.risk_level.value,
        "score_breakdown": audit.score_breakdown,
        "violation_count": audit.violation_count,
        "critical_violation_count": audit.critical_violation_count,
        "violations": masked_violations,
        "detector_executions": [d.model_dump() for d in audit.detector_executions],
        "detector_failures": failed_detectors,
        "versions": {
            "policy_version_snapshot": audit.policy_version_snapshot,
            "detector_suite_version": audit.detector_suite_version,
            "evaluated_policy_ids": audit.evaluated_policy_ids,
        },
        "disclaimers": {
            "safety": NO_VIOLATION_SAFETY_DISCLAIMER,
            "risk_score": RISK_SCORE_DISCLAIMER,
        },
        "masked_transcript_preview": mask_sensitive_text(masked_transcript) if masked_transcript else None,
    }


def build_batch_summary_report(audits: list[AuditResult]) -> dict[str, Any]:
    """Generate a batch-level safety summary highlighting incomplete/failed audits."""
    status_counts: dict[str, int] = {s.value: 0 for s in AuditStatus}
    severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
    category_counts: dict[str, int] = {}
    detector_failure_counts: dict[str, int] = {}

    incomplete_call_ids: list[str] = []
    failed_call_ids: list[str] = []
    risk_scores: list[float] = []
    total_violations = 0

    for audit in audits:
        status_counts[audit.status.value] = status_counts.get(audit.status.value, 0) + 1
        risk_scores.append(audit.risk_score)
        total_violations += audit.violation_count

        if audit.status == AuditStatus.AUDIT_INCOMPLETE or audit.is_incomplete:
            incomplete_call_ids.append(audit.call_id)
        if audit.status == AuditStatus.AUDIT_FAILED or audit.is_failed:
            failed_call_ids.append(audit.call_id)

        for v in audit.violations:
            severity_counts[v.severity.value] = severity_counts.get(v.severity.value, 0) + 1
            category_counts[v.violation_category] = category_counts.get(v.violation_category, 0) + 1

        for d in audit.detector_executions:
            if d.status in {DetectorRunStatus.FAILED, DetectorRunStatus.TIMEOUT}:
                detector_failure_counts[d.detector_name] = (
                    detector_failure_counts.get(d.detector_name, 0) + 1
                )

    avg_risk = round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0
    max_risk = round(max(risk_scores), 2) if risk_scores else 0.0

    return {
        "report_type": "batch_audit_summary",
        "total_audits": len(audits),
        "status_summary": status_counts,
        "incomplete_audit_call_ids": incomplete_call_ids,
        "failed_audit_call_ids": failed_call_ids,
        "total_violations": total_violations,
        "violations_by_severity": severity_counts,
        "violations_by_category": category_counts,
        "detector_failure_summary": detector_failure_counts,
        "risk_summary": {
            "average_risk_score": avg_risk,
            "max_risk_score": max_risk,
            "disclaimer": RISK_SCORE_DISCLAIMER,
        },
        "safety_disclaimer": NO_VIOLATION_SAFETY_DISCLAIMER,
    }


def export_audits_csv(audits: list[AuditResult]) -> str:
    """Export audit records and masked violation summaries as CSV text."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "audit_id",
            "call_id",
            "agent_id",
            "customer_id",
            "call_timestamp",
            "audited_at",
            "status",
            "is_incomplete",
            "is_failed",
            "risk_score",
            "risk_level",
            "violation_count",
            "critical_violation_count",
            "policy_ids_violated",
            "masked_evidence_summary",
            "policy_version_snapshot",
            "detector_suite_version",
            "status_reason",
        ]
    )

    for audit in audits:
        policy_ids = "; ".join(v.policy_id for v in audit.violations)
        evidence_summary = " | ".join(
            f"[{v.severity.value}] {mask_sensitive_text(v.evidence)}" for v in audit.violations
        )
        writer.writerow(
            [
                audit.audit_id,
                audit.call_id,
                audit.agent_id,
                audit.customer_id,
                audit.call_timestamp.isoformat(),
                audit.audited_at.isoformat(),
                audit.status.value,
                audit.is_incomplete,
                audit.is_failed,
                audit.risk_score,
                audit.risk_level.value,
                audit.violation_count,
                audit.critical_violation_count,
                policy_ids,
                evidence_summary,
                audit.policy_version_snapshot,
                audit.detector_suite_version,
                audit.status_reason,
            ]
        )

    return buffer.getvalue()


def export_audits_json(audits: list[AuditResult]) -> str:
    """Export detailed masked JSON report containing batch summary and call details."""
    payload = {
        "summary": build_batch_summary_report(audits),
        "audits": [build_single_call_report(audit) for audit in audits],
    }
    return json.dumps(payload, indent=2)
