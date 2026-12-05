"""Policy compliance detector for mandatory disclosures, KYC procedures, and completion claims."""

import re

from src.core.models import (
    ConfidenceType,
    DetectionMethod,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
    SpeakerRole,
)
from src.detectors.base import BaseDetector


class PolicyComplianceDetector(BaseDetector):
    """Checks procedural obligations (disclosures, KYC verification, completion integrity)."""

    name = "policy_compliance_detector"
    version = "1.0.0"
    is_required = True

    def detect(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        compliance_policies = [
            p
            for p in policies
            if p.enabled_status and p.detection_method == DetectionMethod.POLICY_COMPLIANCE
        ]

        for policy in compliance_policies:
            if not self._is_policy_applicable(transcript, policy):
                continue

            cond = policy.detection_conditions
            turns = self._applicable_turns(transcript, policy)

            # 1. Check mandatory disclosures / verification requirements when triggered.
            if cond.trigger_keywords and cond.required_disclosures:
                full_lower = transcript.normalized_text.lower()
                triggered_by = next(
                    (kw for kw in cond.trigger_keywords if kw.lower() in full_lower),
                    None,
                )
                if triggered_by:
                    agent_text = " ".join(t.text for t in turns).lower()
                    agent_refused = any(
                        neg.lower() in agent_text for neg in cond.negation_words
                    ) if cond.negation_words else False
                    has_disclosure = any(
                        req.lower() in agent_text for req in cond.required_disclosures
                    )
                    if not has_disclosure and not agent_refused:
                        findings.append(
                            RawFinding(
                                policy_id=policy.policy_id,
                                violation_category=policy.category,
                                severity=policy.severity,
                                evidence=f"Conversation triggered '{triggered_by}' without required disclosure/verification.",
                                explanation=(
                                    f"Policy '{policy.policy_name}' was triggered by '{triggered_by}', "
                                    f"but none of the required phrases ({', '.join(cond.required_disclosures[:4])}) "
                                    f"were spoken by the agent."
                                ),
                                confidence_score=0.92,
                                confidence_type=ConfidenceType.DETERMINISTIC_RULE,
                                detection_method=DetectionMethod.POLICY_COMPLIANCE,
                                recommended_action=policy.recommended_action,
                                speaker=SpeakerRole.AGENT,
                                turn_index=turns[0].turn_index if turns else None,
                                contains_sensitive_data=False,
                            )
                        )

            # 2. Check procedural pattern / false completion rules.
            if cond.regex_patterns or cond.keywords:
                for turn in turns:
                    matched = self._match_compliance_patterns(turn.text, policy)
                    if matched:
                        findings.append(
                            RawFinding(
                                policy_id=policy.policy_id,
                                violation_category=policy.category,
                                severity=policy.severity,
                                evidence=matched,
                                explanation=(
                                    f"Compliance check failed for '{policy.policy_name}' "
                                    f"in {turn.speaker.value} turn #{turn.turn_index}."
                                ),
                                confidence_score=0.95,
                                confidence_type=ConfidenceType.DETERMINISTIC_RULE,
                                detection_method=DetectionMethod.POLICY_COMPLIANCE,
                                recommended_action=policy.recommended_action,
                                speaker=turn.speaker,
                                turn_index=turn.turn_index,
                                contains_sensitive_data=False,
                            )
                        )

        return findings

    def _match_compliance_patterns(self, text: str, policy: PolicyDefinition) -> str | None:
        negations = policy.detection_conditions.negation_words
        for pattern in policy.detection_conditions.regex_patterns:
            try:
                compiled = re.compile(pattern)
            except re.error:
                continue
            for m in compiled.finditer(text):
                if not self._is_negated(text, m.start(), negations, match_end=m.end()):
                    return m.group(0)[:200]
        return None
