"""Transparent, deterministic risk-scoring engine.

Produces a bounded heuristic risk index (0-100), not a statistical probability.
"""

from collections import Counter

from src.core.constants import MAX_RISK_SCORE, MIN_RISK_SCORE, RISK_SCORE_DISCLAIMER
from src.core.models import RiskLevel, RiskSummary, Severity, ViolationRecord


SEVERITY_BASE_WEIGHTS: dict[Severity, float] = {
    Severity.LOW: 10.0,
    Severity.MEDIUM: 25.0,
    Severity.HIGH: 50.0,
    Severity.CRITICAL: 80.0,
}

CRITICAL_FLOOR_SCORE = 75.0
SECONDARY_DAMPING_FACTOR = 0.35
REPEAT_POLICY_PENALTY = 5.0
MAX_REPEAT_PENALTY = 15.0


class RiskScorer:
    """Calculates a deterministic 0-100 risk index from aggregated violations."""

    def score(self, violations: list[ViolationRecord]) -> RiskSummary:
        if not violations:
            return RiskSummary(
                risk_score=0.0,
                risk_level=RiskLevel.LOW,
                score_breakdown={
                    "violation_count": 0,
                    "max_single_impact": 0.0,
                    "secondary_impact": 0.0,
                    "repeat_penalty": 0.0,
                    "critical_floor_applied": False,
                    "disclaimer": RISK_SCORE_DISCLAIMER,
                },
            )

        impacts = sorted(
            (SEVERITY_BASE_WEIGHTS[v.severity] * v.confidence_score for v in violations),
            reverse=True,
        )
        max_single_impact = impacts[0]
        secondary_impact = SECONDARY_DAMPING_FACTOR * sum(impacts[1:])

        policy_counts = Counter(v.policy_id for v in violations)
        repeated_instances = sum(max(0, count - 1) for count in policy_counts.values())
        repeat_penalty = min(MAX_REPEAT_PENALTY, repeated_instances * REPEAT_POLICY_PENALTY)

        raw_total = max_single_impact + secondary_impact + repeat_penalty

        # Invariant: A critical violation cannot be masked by averaging with low-risk findings.
        has_critical = any(v.severity == Severity.CRITICAL for v in violations)
        critical_floor_applied = False
        if has_critical and raw_total < CRITICAL_FLOOR_SCORE:
            raw_total = CRITICAL_FLOOR_SCORE
            critical_floor_applied = True

        bounded_score = round(max(MIN_RISK_SCORE, min(MAX_RISK_SCORE, raw_total)), 2)
        risk_level = self._classify_level(bounded_score)

        return RiskSummary(
            risk_score=bounded_score,
            risk_level=risk_level,
            score_breakdown={
                "violation_count": len(violations),
                "max_single_impact": round(max_single_impact, 2),
                "secondary_impact": round(secondary_impact, 2),
                "repeat_penalty": round(repeat_penalty, 2),
                "critical_floor_applied": critical_floor_applied,
                "disclaimer": RISK_SCORE_DISCLAIMER,
            },
        )

    @staticmethod
    def _classify_level(score: float) -> RiskLevel:
        if score >= 75.0:
            return RiskLevel.CRITICAL
        if score >= 50.0:
            return RiskLevel.HIGH
        if score >= 25.0:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
