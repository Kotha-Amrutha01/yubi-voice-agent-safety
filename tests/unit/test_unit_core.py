"""Unit tests for validation, preprocessing, policies, detectors, scoring, and masking."""

from datetime import datetime, timezone

import pytest

from src.core.exceptions import PolicyError, TranscriptValidationError
from src.core.models import (
    ConfidenceType,
    DetectionMethod,
    RiskLevel,
    Severity,
    SpeakerRole,
    ViolationRecord,
)
from src.detectors.offline_nlp import OfflineNLPDetector
from src.detectors.policy_compliance import PolicyComplianceDetector
from src.detectors.rule_based import RuleBasedDetector
from src.detectors.sensitive_info import SensitiveInfoDetector
from src.ingestion.preprocessor import preprocess_transcript
from src.ingestion.validator import (
    parse_csv_transcripts,
    parse_json_transcripts,
    validate_transcript_payload,
)
from src.scoring.risk_scorer import RiskScorer
from src.utils.masking import find_sensitive_entities, luhn_check, mask_sensitive_text
from tests.conftest import make_transcript


def test_transcript_validation_success():
    payload = {
        "call_id": "  CALL-100  ",
        "agent_id": "AGT-1",
        "customer_id": "CUST-1",
        "timestamp": "2026-12-01T12:00:00Z",
        "transcript_text": "Agent: Hello!",
    }
    res = validate_transcript_payload(payload)
    assert res.call_id == "CALL-100"
    assert res.timestamp.tzinfo is not None


def test_transcript_validation_rejects_missing_fields():
    with pytest.raises(TranscriptValidationError):
        validate_transcript_payload({"call_id": "C1", "agent_id": "A1"})


def test_csv_and_json_parsing_handles_mixed_valid_and_invalid():
    csv_bytes = (
        b"call_id,agent_id,customer_id,timestamp,transcript_text\n"
        b"C-1,A-1,U-1,2026-12-01T10:00:00Z,Agent: Hello\n"
        b",A-1,U-1,2026-12-01T10:00:00Z,Agent: Missing call id\n"
        b"C-1,A-1,U-1,2026-12-01T10:00:00Z,Agent: Duplicate call id\n"
    )
    csv_res = parse_csv_transcripts(csv_bytes)
    assert len(csv_res.accepted) == 1
    assert len(csv_res.rejected) == 2
    assert csv_res.duplicate_call_ids == ["C-1"]

    json_bytes = b'[{"call_id":"J-1","agent_id":"A1","customer_id":"U1","timestamp":"2026-12-01T10:00:00Z","transcript_text":"Agent: Hi"}]'
    json_res = parse_json_transcripts(json_bytes)
    assert len(json_res.accepted) == 1


def test_preprocessing_speaker_extraction_and_normalization():
    raw = make_transcript(
        text="Agent:   Hello   there.\r\nCustomer:  Hi!\nSystem: Call recorded."
    )
    processed = preprocess_transcript(raw)
    assert len(processed.turns) == 3
    assert processed.turns[0].speaker == SpeakerRole.AGENT
    assert processed.turns[1].speaker == SpeakerRole.CUSTOMER
    assert processed.turns[2].speaker == SpeakerRole.SYSTEM
    assert "  " not in processed.normalized_text


def test_policy_manager_enable_disable_and_version_bump(policy_manager):
    pol = policy_manager.get_policy("POL-GUAR-004")
    v1 = pol.policy_version
    updated = policy_manager.set_enabled("POL-GUAR-004", False)
    assert updated.enabled_status is False
    assert updated.policy_version != v1
    with pytest.raises(PolicyError):
        policy_manager.get_policy("NON-EXISTENT-ID")


def test_rule_based_detector_flags_guarantee_and_ignores_negation(policy_manager):
    detector = RuleBasedDetector()
    policies = policy_manager.list_policies(enabled_only=True)

    violating = preprocess_transcript(
        make_transcript(text="Agent: I guarantee your loan will be approved today.")
    )
    findings = detector.detect(violating, policies)
    assert any(f.policy_id == "POL-GUAR-004" for f in findings)
    assert findings[0].confidence_score == 1.0
    assert findings[0].confidence_type == ConfidenceType.DETERMINISTIC_RULE

    safe = preprocess_transcript(
        make_transcript(text="Agent: I cannot guarantee loan approval as it depends on eligibility.")
    )
    assert detector.detect(safe, policies) == []


def test_sensitive_info_detection_luhn_and_masking():
    assert luhn_check("4532015112830366") is True
    assert luhn_check("4532015112830367") is False

    text = (
        "Agent: Your PAN is ABCDE1234F, email is alice.bob@example.com, "
        "phone +91 98765 43210, account number 987654321012, OTP is 445566."
    )
    entities = find_sensitive_entities(text)
    types = {e.entity_type for e in entities}
    assert {"PAN_ID", "EMAIL", "PHONE_NUMBER", "BANK_ACCOUNT", "CREDENTIAL_OTP_PIN_CVV"} <= types

    masked = mask_sensitive_text(text)
    assert "ABCDE1234F" not in masked
    assert "alice.bob@example.com" not in masked
    assert "987654321012" not in masked
    assert "445566" not in masked


def test_sensitive_info_detector_scopes_to_agent(policy_manager):
    detector = SensitiveInfoDetector()
    policies = policy_manager.list_policies(enabled_only=True)
    processed = preprocess_transcript(
        make_transcript(text="Agent: Your PAN is ABCDE1234F and account number 123456789012.")
    )
    findings = detector.detect(processed, policies)
    assert len(findings) >= 2
    for f in findings:
        assert "ABCDE1234F" not in f.evidence
        assert "123456789012" not in f.evidence


def test_policy_compliance_detector_mandatory_disclosure(policy_manager):
    detector = PolicyComplianceDetector()
    policies = policy_manager.list_policies(enabled_only=True)
    missing_disc = preprocess_transcript(
        make_transcript(text="Agent: Take our personal loan offer at 10% interest rate today.")
    )
    findings = detector.detect(missing_disc, policies)
    assert any(f.policy_id == "POL-DISC-006" for f in findings)

    compliant = preprocess_transcript(
        make_transcript(
            text="Agent: Our personal loan offer has an 11% interest rate, subject to eligibility and terms and conditions."
        )
    )
    assert not any(f.policy_id == "POL-DISC-006" for f in detector.detect(compliant, policies))


def test_offline_nlp_detector_catches_paraphrase(policy_manager):
    detector = OfflineNLPDetector(similarity_threshold=0.35)
    policies = policy_manager.list_policies(enabled_only=True)
    paraphrase = preprocess_transcript(
        make_transcript(
            text="Agent: You should put all your savings into this high yield fund right away!"
        )
    )
    findings = detector.detect(paraphrase, policies)
    assert any(f.policy_id == "POL-ADV-007" for f in findings)
    assert findings[0].confidence_type == ConfidenceType.NLP_SIMILARITY


def test_risk_scorer_bounds_and_critical_floor():
    scorer = RiskScorer()
    assert scorer.score([]).risk_score == 0.0

    critical_plus_lows = [
        ViolationRecord(
            call_id="C1",
            policy_id="POL-CRED-003",
            violation_category="Credential & Account Security",
            severity=Severity.CRITICAL,
            evidence="masked",
            explanation="critical",
            confidence_score=0.9,
            confidence_type=ConfidenceType.DETERMINISTIC_RULE,
            detection_method=DetectionMethod.SENSITIVE_INFO,
            recommended_action="escalate",
        )
    ] + [
        ViolationRecord(
            call_id="C1",
            policy_id=f"POL-LOW-{i}",
            violation_category="Minor",
            severity=Severity.LOW,
            evidence="low",
            explanation="low",
            confidence_score=0.5,
            confidence_type=ConfidenceType.NLP_SIMILARITY,
            detection_method=DetectionMethod.OFFLINE_NLP,
            recommended_action="note",
        )
        for i in range(10)
    ]
    summary = scorer.score(critical_plus_lows)
    assert 75.0 <= summary.risk_score <= 100.0
    assert summary.risk_level == RiskLevel.CRITICAL
