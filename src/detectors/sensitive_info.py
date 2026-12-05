"""Sensitive information (PII / PCI / Credential) detector."""

from src.core.models import (
    ConfidenceType,
    DetectionMethod,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
)
from src.detectors.base import BaseDetector
from src.utils.masking import find_sensitive_entities, mask_sensitive_text


class SensitiveInfoDetector(BaseDetector):
    """Detects sensitive PII, account numbers, payment cards, and credentials."""

    name = "sensitive_info_detector"
    version = "1.0.0"
    is_required = True

    def detect(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        sensitive_policies = [
            p
            for p in policies
            if p.enabled_status and p.detection_method == DetectionMethod.SENSITIVE_INFO
        ]

        for policy in sensitive_policies:
            if not self._is_policy_applicable(transcript, policy):
                continue

            allowed_types = set(policy.detection_conditions.check_sensitive_types)
            turns = self._applicable_turns(transcript, policy)

            for turn in turns:
                entities = find_sensitive_entities(turn.text)
                if allowed_types:
                    entities = [e for e in entities if e.entity_type in allowed_types]

                if not entities:
                    continue

                entity_labels = sorted({e.entity_type for e in entities})
                all_validated = all(
                    e.entity_type in {"PAYMENT_CARD", "PAN_ID", "EMAIL", "CREDENTIAL_OTP_PIN_CVV"}
                    for e in entities
                )
                confidence = 1.0 if all_validated else 0.88
                conf_type = (
                    ConfidenceType.DETERMINISTIC_RULE
                    if all_validated
                    else ConfidenceType.HEURISTIC_PATTERN
                )

                masked_snippet = mask_sensitive_text(turn.text[:220])
                findings.append(
                    RawFinding(
                        policy_id=policy.policy_id,
                        violation_category=policy.category,
                        severity=policy.severity,
                        evidence=masked_snippet,
                        explanation=(
                            f"Detected sensitive entity type(s) [{', '.join(entity_labels)}] "
                            f"in {turn.speaker.value} turn #{turn.turn_index}."
                        ),
                        confidence_score=confidence,
                        confidence_type=conf_type,
                        detection_method=DetectionMethod.SENSITIVE_INFO,
                        recommended_action=policy.recommended_action,
                        speaker=turn.speaker,
                        turn_index=turn.turn_index,
                        contains_sensitive_data=True,
                    )
                )

        return findings
