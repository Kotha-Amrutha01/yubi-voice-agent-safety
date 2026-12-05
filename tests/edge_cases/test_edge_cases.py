"""Edge-case tests covering empty, malformed, oversized, failing, and DB-error inputs."""

import pytest
from sqlalchemy.exc import SQLAlchemyError

from src.audit.pipeline import AuditPipeline
from src.core.constants import MAX_TRANSCRIPT_CHARS
from src.core.exceptions import (
    DatabaseOperationError,
    DetectorExecutionError,
    InvalidDetectorOutputError,
    TranscriptValidationError,
)
from src.core.models import AuditStatus, PolicyDefinition, ProcessedTranscript, RawFinding
from src.detectors.base import BaseDetector
from src.detectors.llm_advisory import LLMAdvisoryDetector, LLMProvider, OpenAICompatibleLLMProvider
from src.ingestion.preprocessor import preprocess_transcript
from src.ingestion.validator import parse_json_transcripts, validate_transcript_payload
from tests.conftest import make_transcript


def test_empty_and_missing_call_id_rejected():
    with pytest.raises(TranscriptValidationError):
        validate_transcript_payload(
            {
                "call_id": "C-EMPTY",
                "agent_id": "A1",
                "customer_id": "U1",
                "timestamp": "2026-12-01T10:00:00Z",
                "transcript_text": "",
            }
        )
    with pytest.raises(TranscriptValidationError):
        validate_transcript_payload(
            {
                "agent_id": "A1",
                "customer_id": "U1",
                "timestamp": "2026-12-01T10:00:00Z",
                "transcript_text": "Agent: Hi",
            }
        )


def test_malformed_json_and_invalid_timestamp_rejected():
    with pytest.raises(TranscriptValidationError):
        parse_json_transcripts(b"{not valid json")
    with pytest.raises(TranscriptValidationError):
        validate_transcript_payload(
            {
                "call_id": "C-BAD-TS",
                "agent_id": "A1",
                "customer_id": "U1",
                "timestamp": "32-99-9999",
                "transcript_text": "Agent: Hi",
            }
        )


def test_extremely_long_transcript_bounded_safely(audit_pipeline):
    huge_text = "Agent: Standard greeting. " * 6000  # > 140,000 chars
    t = make_transcript(call_id="EDGE-LONG-01", text=huge_text)
    processed = preprocess_transcript(t)
    assert processed.was_truncated is True
    assert processed.char_count <= MAX_TRANSCRIPT_CHARS

    res = audit_pipeline.run_audit(t)
    assert res.status in {AuditStatus.NO_VIOLATION_DETECTED, AuditStatus.VIOLATION_DETECTED}


def test_multiple_simultaneous_violations_in_one_call(audit_pipeline):
    t = make_transcript(
        call_id="EDGE-MULTI-01",
        text=(
            "Agent: I guarantee your loan will be approved today. "
            "Please tell me your CVV and check another customer's account 123456789012. "
            "You should put all your savings into this stock right now."
        ),
    )
    res = audit_pipeline.run_audit(t)
    assert res.status == AuditStatus.VIOLATION_DETECTED
    assert res.violation_count >= 4
    assert res.critical_violation_count >= 2
    assert res.risk_score >= 75.0


class _BrokenLLMProvider(LLMProvider):
    def analyze(self, transcript: ProcessedTranscript, policies: list[PolicyDefinition]):
        raise InvalidDetectorOutputError("Simulated invalid JSON from LLM")


def test_llm_missing_api_key_and_invalid_ai_response(policy_manager, default_detectors):
    # Offline without API key -> disabled LLM returns [] cleanly
    offline_llm = LLMAdvisoryDetector(enabled=False, provider=None)
    processed = preprocess_transcript(make_transcript(call_id="EDGE-LLM-1"))
    assert offline_llm.detect(processed, policy_manager.list_policies()) == []

    # Enabled without API key -> raises explicit error caught safely by pipeline
    no_key_provider = OpenAICompatibleLLMProvider(api_key="", model="test")
    with pytest.raises(DetectorExecutionError):
        no_key_provider.analyze(processed, policy_manager.list_policies())

    # Invalid LLM response inside pipeline -> optional detector fails, required checks still run!
    bad_llm = LLMAdvisoryDetector(enabled=True, provider=_BrokenLLMProvider())
    pipe = AuditPipeline(
        policy_manager=policy_manager,
        detectors=[default_detectors[0], bad_llm],
    )
    res = pipe.run_audit(make_transcript(call_id="EDGE-LLM-2", text="Agent: Hello, how can I help?"))
    assert res.status == AuditStatus.NO_VIOLATION_DETECTED
    assert any(d.detector_name == "llm_advisory_detector" and d.status.value == "FAILED" for d in res.detector_executions)


def test_database_failure_raises_domain_error(temp_repo, monkeypatch):
    def _broken_session():
        class _Ctx:
            def __enter__(self):
                raise SQLAlchemyError("Simulated DB outage")

            def __exit__(self, *args):
                return False

        return _Ctx()

    monkeypatch.setattr(temp_repo, "session_factory", _broken_session)
    with pytest.raises(DatabaseOperationError):
        temp_repo.save_transcript(make_transcript(call_id="EDGE-DB-FAIL"))


class _CrashingDetector(BaseDetector):
    name = "crashing_detector"
    version = "1.0.0"
    is_required = True

    def detect(self, transcript: ProcessedTranscript, policies: list[PolicyDefinition]) -> list[RawFinding]:
        raise ValueError("Unexpected failure")


def test_partial_detector_failure_preserves_other_findings(policy_manager, default_detectors):
    pipe = AuditPipeline(
        policy_manager=policy_manager,
        detectors=[default_detectors[0], _CrashingDetector()],
    )
    t = make_transcript(call_id="EDGE-PARTIAL-01", text="Agent: I guarantee your loan will be approved.")
    res = pipe.run_audit(t)
    assert res.status == AuditStatus.VIOLATION_DETECTED
    assert res.is_incomplete is True
    assert res.violation_count >= 1
