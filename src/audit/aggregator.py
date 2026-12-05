"""Aggregates detector findings, deduplicates overlaps, and enforces evidence masking."""

from src.core.models import DetectionMethod, RawFinding, Severity, ViolationRecord
from src.utils.masking import mask_sensitive_text


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_METHOD_PRIORITY: dict[DetectionMethod, int] = {
    DetectionMethod.SENSITIVE_INFO: 5,
    DetectionMethod.RULE_BASED: 4,
    DetectionMethod.POLICY_COMPLIANCE: 3,
    DetectionMethod.OFFLINE_NLP: 2,
    DetectionMethod.LLM_ADVISORY: 1,
}


class ViolationAggregator:
    """Normalizes, masks, and deduplicates raw findings into persisted ViolationRecords."""

    def aggregate(self, call_id: str, raw_findings: list[RawFinding]) -> list[ViolationRecord]:
        if not raw_findings:
            return []

        grouped: dict[tuple[str, int | None], list[RawFinding]] = {}
        for finding in raw_findings:
            key = (finding.policy_id, finding.turn_index)
            grouped.setdefault(key, []).append(finding)

        violations: list[ViolationRecord] = []
        for (_, _), group in grouped.items():
            # Keep the highest-severity, highest-priority deterministic finding first.
            group.sort(
                key=lambda f: (
                    _SEVERITY_RANK[f.severity],
                    _METHOD_PRIORITY[f.detection_method],
                    f.confidence_score,
                ),
                reverse=True,
            )
            primary = group[0]
            masked_evidence = mask_sensitive_text(primary.evidence)

            corroborators = sorted(
                {
                    f.detection_method.value
                    for f in group[1:]
                    if f.detection_method != primary.detection_method
                }
            )
            explanation = mask_sensitive_text(primary.explanation)
            if corroborators:
                explanation = f"{explanation} Corroborated by: {', '.join(corroborators)}."

            violations.append(
                ViolationRecord(
                    call_id=call_id,
                    policy_id=primary.policy_id,
                    violation_category=primary.violation_category,
                    severity=primary.severity,
                    evidence=masked_evidence,
                    explanation=explanation,
                    confidence_score=primary.confidence_score,
                    confidence_type=primary.confidence_type,
                    detection_method=primary.detection_method,
                    recommended_action=primary.recommended_action,
                    speaker=primary.speaker,
                    turn_index=primary.turn_index,
                )
            )

        # Order final violations from most severe to least severe.
        violations.sort(
            key=lambda v: (_SEVERITY_RANK[v.severity], v.confidence_score),
            reverse=True,
        )
        return violations
