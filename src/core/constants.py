"""System-wide constants and version identifiers."""

POLICY_ENGINE_VERSION = "1.0.0"
DETECTOR_SUITE_VERSION = "1.0.0"
RISK_SCORING_VERSION = "1.0.0"

MAX_TRANSCRIPT_CHARS = 100_000
MIN_RISK_SCORE = 0.0
MAX_RISK_SCORE = 100.0

NO_VIOLATION_SAFETY_DISCLAIMER = (
    "No policy violations were detected by the enabled automated checks. "
    "Automated auditing reduces risk but does not guarantee 100% safety or legal compliance."
)

RISK_SCORE_DISCLAIMER = (
    "Deterministic heuristic risk index (0-100) derived from violation severity, "
    "confidence weights, and repetition count. It is NOT a calibrated statistical probability."
)
