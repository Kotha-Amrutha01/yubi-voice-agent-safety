"""Automated verification of all 12 Non-Negotiable System Invariants."""

import time

import pytest

from src.audit.aggregator import ViolationAggregator
from src.audit.batch_processor import BatchAuditProcessor
from src.audit.pipeline import AuditPipeline
from src.core.constants import NO_VIOLATION_SAFETY_DISCLAIMER
from src.core.exceptions import DuplicateCallError, TranscriptValidationError
from src.core.models import (
    AuditStatus,
    ConfidenceType,
    DetectionMethod,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
    Severity,
)
from src.detectors.base import BaseDetector
from src.ingestion.validator import validate_transcript_batch, validate_transcript_payload
from src.reporting.exporter import export_audits_csv, export_audits_json
from tests.conftest import make_transcript


def test_invariant_01_unique_call_id_enforced(temp_repo):
    t1 = make_transcript(call_id="INV-UNIQ-001")
    _, created1 = temp_repo.save_transcript(t1, allow_idempotent=False)
    assert created1 is True
    with pytest.raises(DuplicateCallError):
        temp_repo.save_transcript(t1, allow_idempotent=False)

    batch = validate_transcript_batch(
        [
            {"call_id": "B-1", "agent_id": "A1", "customer_id": "C1", "timestamp": "2026-12-01T10:00:00Z", "transcript_text": "hi"},
            {"call_id": "B-1", "agent_id": "A1", "customer_id": "C1", "timestamp": "2026-12-01T10:00:00Z", "transcript_text": "dup"},
        ]
    )
    assert len(batch.accepted) == 1
    assert batch.duplicate_call_ids == ["B-1"]


def test_invariant_02_invalid_transcripts_rejected_before_pipeline():
    for bad in [
        {},
        {"call_id": "", "agent_id": "A1", "customer_id": "C1", "timestamp": "2026-12-01T10:00:00Z", "transcript_text": "hi"},
        {"call_id": "C1", "agent_id": "A1", "customer_id": "C1", "timestamp": "not-a-date", "transcript_text": "hi"},
        {"call_id": "C1", "agent_id": "A1", "customer_id": "C1", "timestamp": "2026-12-01T10:00:00Z", "transcript_text": "   "},
    ]:
        with pytest.raises(TranscriptValidationError):
            validate_transcript_payload(bad)


def test_invariant_03_critical_violations_never_silently_discarded():
    aggregator = ViolationAggregator()
    findings = [
        RawFinding(
            policy_id="POL-CRED-003",
            violation_category="Credential & Account Security",
            severity=Severity.LOW,
            evidence="Account issue",
            explanation="NLP weak signal",
            confidence_score=0.5,
            confidence_type=ConfidenceType.NLP_SIMILARITY,
            detection_method=DetectionMethod.OFFLINE_NLP,
            recommended_action="Check",
            turn_index=0,
        ),
        RawFinding(
            policy_id="POL-CRED-003",
            violation_category="Credential & Account Security",
            severity=Severity.CRITICAL,
            evidence="OTP is 123456",
            explanation="Rule critical signal",
            confidence_score=1.0,
            confidence_type=ConfidenceType.DETERMINISTIC_RULE,
            detection_method=DetectionMethod.SENSITIVE_INFO,
            recommended_action="Revoke",
            turn_index=0,
        ),
    ]
    aggregated = aggregator.aggregate("INV-CRIT-001", findings)
    assert len(aggregated) == 1
    assert aggregated[0].severity == Severity.CRITICAL


class _FailingRequiredDetector(BaseDetector):
    name = "failing_required_detector"
    version = "1.0.0"
    is_required = True

    def detect(self, transcript: ProcessedTranscript, policies: list[PolicyDefinition]) -> list[RawFinding]:
        raise RuntimeError("Simulated detector crash")


class _TimeoutRequiredDetector(BaseDetector):
    name = "slow_required_detector"
    version = "1.0.0"
    is_required = True

    def detect(self, transcript: ProcessedTranscript, policies: list[PolicyDefinition]) -> list[RawFinding]:
        time.sleep(0.5)
        return []


class _InvalidOutputDetector(BaseDetector):
    name = "bad_output_detector"
    version = "1.0.0"
    is_required = True

    def detect(self, transcript: ProcessedTranscript, policies: list[PolicyDefinition]):
        return ["not-a-RawFinding-object"]  # type: ignore[return-value]


def test_invariant_04_and_05_detector_failure_never_safe_and_four_states(policy_manager, default_detectors):
    clean_call = make_transcript(call_id="INV-ST-01", text="Agent: Hello, thank you for calling.")

    # 1. NO_VIOLATION_DETECTED
    pipe_ok = AuditPipeline(policy_manager=policy_manager, detectors=default_detectors)
    res_clean = pipe_ok.run_audit(clean_call)
    assert res_clean.status == AuditStatus.NO_VIOLATION_DETECTED

    # 2. VIOLATION_DETECTED
    bad_call = make_transcript(call_id="INV-ST-02", text="Agent: I guarantee your loan will be approved today.")
    res_viol = pipe_ok.run_audit(bad_call)
    assert res_viol.status == AuditStatus.VIOLATION_DETECTED

    # 3. AUDIT_INCOMPLETE when one required detector fails and others succeed with 0 violations
    pipe_incomplete = AuditPipeline(
        policy_manager=policy_manager,
        detectors=[default_detectors[0], _FailingRequiredDetector()],
    )
    res_inc = pipe_incomplete.run_audit(clean_call)
    assert res_inc.status == AuditStatus.AUDIT_INCOMPLETE
    assert res_inc.status != AuditStatus.NO_VIOLATION_DETECTED
    assert res_inc.is_incomplete is True

    # 4. AUDIT_FAILED when all required detectors fail
    pipe_failed = AuditPipeline(
        policy_manager=policy_manager,
        detectors=[_FailingRequiredDetector()],
    )
    res_fail = pipe_failed.run_audit(clean_call)
    assert res_fail.status == AuditStatus.AUDIT_FAILED
    assert res_fail.is_failed is True


def test_invariant_06_duplicate_submissions_idempotent(audit_pipeline, temp_repo):
    processor = BatchAuditProcessor(pipeline=audit_pipeline, repository=temp_repo)
    call = make_transcript(call_id="INV-IDEM-001", text="Agent: I guarantee your loan will be approved.")
    first = processor.process_batch([call], persist=True)
    second = processor.process_batch([call], persist=True)

    assert first.audited_new == 1
    assert second.audited_new == 0
    assert second.skipped_idempotent == 1
    audits, total = temp_repo.list_audits(call_id="INV-IDEM-001")
    assert total == 1
    assert len(audits) == 1


def test_invariant_07_sensitive_info_masked_in_evidence_and_exports(audit_pipeline, temp_repo):
    t = make_transcript(
        call_id="INV-MASK-001",
        text="Agent: Your PAN is ABCDE1234F, email is secret.user@bank.com, and OTP is 998877.",
    )
    temp_repo.save_transcript(t)
    res = audit_pipeline.run_audit(t)
    saved = temp_repo.save_audit_result(res)

    csv_out = export_audits_csv([saved])
    json_out = export_audits_json([saved])
    for artifact in [csv_out, json_out]:
        assert "ABCDE1234F" not in artifact
        assert "secret.user@bank.com" not in artifact
        assert "998877" not in artifact


def test_invariant_08_disabled_policies_never_evaluated(policy_manager, default_detectors):
    policy_manager.set_enabled("POL-GUAR-004", False)
    pipeline = AuditPipeline(policy_manager=policy_manager, detectors=default_detectors)
    t = make_transcript(
        call_id="INV-DIS-001",
        text="Agent: I guarantee your loan will be approved today.",
    )
    res = pipeline.run_audit(t)
    assert "POL-GUAR-004" not in res.evaluated_policy_ids
    assert not any(v.policy_id == "POL-GUAR-004" for v in res.violations)


def test_invariant_09_risk_score_strictly_bounded(audit_pipeline):
    for text in [
        "Agent: Hello, thank you for calling.",
        "Agent: I guarantee your loan will be approved. Tell me your PIN 1234 and PAN ABCDE1234F and another customer's account 123456789012.",
    ]:
        res = audit_pipeline.run_audit(make_transcript(call_id=f"INV-BND-{hash(text)}", text=text))
        assert 0.0 <= res.risk_score <= 100.0


def test_invariant_10_invalid_and_timed_out_detector_outputs_handled_safely(policy_manager):
    t = make_transcript(call_id="INV-OUT-001", text="Agent: Hello.")
    pipe_bad_out = AuditPipeline(
        policy_manager=policy_manager,
        detectors=[_InvalidOutputDetector()],
        detector_timeout_seconds=1.0,
    )
    res1 = pipe_bad_out.run_audit(t)
    assert res1.status == AuditStatus.AUDIT_FAILED

    pipe_timeout = AuditPipeline(
        policy_manager=policy_manager,
        detectors=[_TimeoutRequiredDetector()],
        detector_timeout_seconds=0.15,
    )
    res2 = pipe_timeout.run_audit(t)
    assert res2.status == AuditStatus.AUDIT_FAILED
    assert res2.detector_executions[0].status.value == "TIMEOUT"


def test_invariant_11_and_12_disclaimer_and_version_stamping(audit_pipeline):
    t = make_transcript(call_id="INV-VER-001", text="Agent: Good morning, how may I help you?")
    res = audit_pipeline.run_audit(t)
    assert res.status == AuditStatus.NO_VIOLATION_DETECTED
    assert res.safety_disclaimer == NO_VIOLATION_SAFETY_DISCLAIMER
    assert "does not guarantee 100% safety" in res.safety_disclaimer
    assert res.policy_version_snapshot
    assert res.detector_suite_version
    assert len(res.evaluated_policy_ids) > 0


def test_invariant_13_concurrent_batch_execution_is_thread_safe(audit_pipeline):
    processor = BatchAuditProcessor(pipeline=audit_pipeline, batch_size=20, max_workers=4)
    calls = [
        make_transcript(
            call_id=f"INV-CONC-{i:03d}",
            text="Agent: I guarantee your loan will be approved today." if i % 2 == 0 else "Agent: Hello, how may I help?",
        )
        for i in range(40)
    ]
    report = processor.process_batch(calls, persist=False)
    assert report.total_submitted == 40
    assert report.failed_count == 0
    assert report.status_counts.get(AuditStatus.AUDIT_INCOMPLETE.value, 0) == 0
    assert report.status_counts.get(AuditStatus.AUDIT_FAILED.value, 0) == 0

