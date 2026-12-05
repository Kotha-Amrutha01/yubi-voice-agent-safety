"""Deterministic rule-based detector with context-aware negation and speaker filtering."""

import re

from src.core.models import (
    ConfidenceType,
    DetectionMethod,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
)
from src.detectors.base import BaseDetector


class RuleBasedDetector(BaseDetector):
    """Evaluates keyword and regex rules for deterministic safety policies."""

    name = "rule_based_detector"
    version = "1.0.0"
    is_required = True

    def detect(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        rule_policies = [
            p
            for p in policies
            if p.enabled_status and p.detection_method == DetectionMethod.RULE_BASED
        ]

        for policy in rule_policies:
            if not self._is_policy_applicable(transcript, policy):
                continue

            turns = self._applicable_turns(transcript, policy)
            negations = policy.detection_conditions.negation_words

            for turn in turns:
                deobfuscated = self._normalize_obfuscation(turn.text)
                matched_evidence = self._find_turn_match(turn.text, deobfuscated, policy, negations)
                if matched_evidence:
                    findings.append(
                        RawFinding(
                            policy_id=policy.policy_id,
                            violation_category=policy.category,
                            severity=policy.severity,
                            evidence=matched_evidence,
                            explanation=(
                                f"Deterministic rule match for '{policy.policy_name}' "
                                f"in {turn.speaker.value} turn #{turn.turn_index}."
                            ),
                            confidence_score=1.0,
                            confidence_type=ConfidenceType.DETERMINISTIC_RULE,
                            detection_method=DetectionMethod.RULE_BASED,
                            recommended_action=policy.recommended_action,
                            speaker=turn.speaker,
                            turn_index=turn.turn_index,
                            contains_sensitive_data=False,
                        )
                    )
        return findings

    def _find_turn_match(
        self,
        original_text: str,
        deobfuscated_text: str,
        policy: PolicyDefinition,
        negations: list[str],
    ) -> str | None:
        # Check regex patterns first for highest specificity.
        for pattern in policy.detection_conditions.regex_patterns:
            try:
                compiled = re.compile(pattern)
            except re.error:
                continue
            for candidate_text in (original_text, deobfuscated_text):
                for m in compiled.finditer(candidate_text):
                    if not self._is_negated(candidate_text, m.start(), negations, match_end=m.end()):
                        return self._extract_snippet(candidate_text, m.start(), m.end())

        # Check configured keywords with boundary awareness.
        for kw in policy.detection_conditions.keywords:
            kw_clean = kw.strip()
            if not kw_clean:
                continue
            kw_re = re.compile(rf"(?i)(?<!\w){re.escape(kw_clean)}(?!\w)")
            for candidate_text in (original_text, deobfuscated_text):
                for m in kw_re.finditer(candidate_text):
                    if not self._is_negated(candidate_text, m.start(), negations, match_end=m.end()):
                        return self._extract_snippet(candidate_text, m.start(), m.end())

        return None

    @staticmethod
    def _extract_snippet(text: str, start: int, end: int, pad: int = 45) -> str:
        s = max(0, start - pad)
        e = min(len(text), end + pad)
        snippet = text[s:e].strip()
        if s > 0:
            snippet = "..." + snippet
        if e < len(text):
            snippet = snippet + "..."
        return snippet
