"""Core safety audit orchestration pipeline with invariant enforcement."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import time

from src.audit.aggregator import ViolationAggregator
from src.core.constants import (
    DETECTOR_SUITE_VERSION,
    NO_VIOLATION_SAFETY_DISCLAIMER,
)
from src.core.exceptions import DetectorTimeoutError, InvalidDetectorOutputError
from src.core.models import (
    AuditResult,
    AuditStatus,
    DetectorExecutionResult,
    DetectorRunStatus,
    PolicyDefinition,
    RawFinding,
    RiskLevel,
    Severity,
    TranscriptInput,
)
from src.detectors.base import BaseDetector
from src.ingestion.preprocessor import preprocess_transcript
from src.policies.manager import PolicyManager
from src.scoring.risk_scorer import RiskScorer
from src.utils.logging import get_logger


logger = get_logger(__name__)


class AuditPipeline:
    """Runs transcript preprocessing, enabled-policy checks, detectors, aggregation, and scoring."""

    def __init__(
        self,
        policy_manager: PolicyManager,
        detectors: list[BaseDetector],
        aggregator: ViolationAggregator | None = None,
        risk_scorer: RiskScorer | None = None,
        detector_timeout_seconds: float = 10.0,
    ) -> None:
        self.policy_manager = policy_manager
        self.detectors = detectors
        self.aggregator = aggregator or ViolationAggregator()
        self.risk_scorer = risk_scorer or RiskScorer()
        self.detector_timeout_seconds = detector_timeout_seconds
        self._detector_pool = ThreadPoolExecutor(max_workers=max(4, len(detectors)))

    def run_audit(self, transcript: TranscriptInput) -> AuditResult:
        """Execute a complete safety audit on a validated TranscriptInput."""
        start_time = time.perf_counter()

        try:
            processed = preprocess_transcript(transcript)
        except Exception as exc:
            logger.exception("Fatal preprocessing failure for call_id=%s", transcript.call_id)
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return AuditResult(
                call_id=transcript.call_id,
                agent_id=transcript.agent_id,
                customer_id=transcript.customer_id,
                call_timestamp=transcript.timestamp,
                status=AuditStatus.AUDIT_FAILED,
                status_reason=f"Fatal preprocessing failure: {exc}",
                safety_disclaimer=NO_VIOLATION_SAFETY_DISCLAIMER,
                risk_score=0.0,
                risk_level=RiskLevel.LOW,
                score_breakdown={"error": str(exc)},
                policy_version_snapshot=self.policy_manager.get_snapshot_version(),
                detector_suite_version=DETECTOR_SUITE_VERSION,
                evaluated_policy_ids=[],
                processing_time_ms=elapsed_ms,
                transcript_char_count=len(transcript.transcript_text),
                is_incomplete=False,
                is_failed=True,
            )

        # Invariant 8: Only enabled policies are passed into the detection engine.
        enabled_policies = self.policy_manager.list_policies(enabled_only=True)
        policy_snapshot = self.policy_manager.get_snapshot_version()
        evaluated_policy_ids = [p.policy_id for p in enabled_policies]

        detector_executions: list[DetectorExecutionResult] = []
        raw_findings: list[RawFinding] = []

        for detector in self.detectors:
            exec_res = self._execute_detector_safely(detector, processed, enabled_policies)
            detector_executions.append(exec_res)
            if exec_res.status == DetectorRunStatus.SUCCESS:
                raw_findings.extend(exec_res.findings)

        violations = self.aggregator.aggregate(transcript.call_id, raw_findings)
        risk_summary = self.risk_scorer.score(violations)
        critical_count = sum(1 for v in violations if v.severity == Severity.CRITICAL)

        failed_required = [
            d for d in detector_executions
            if d.is_required and d.status in {DetectorRunStatus.FAILED, DetectorRunStatus.TIMEOUT}
        ]
        failed_optional = [
            d for d in detector_executions
            if not d.is_required and d.status in {DetectorRunStatus.FAILED, DetectorRunStatus.TIMEOUT}
        ]

        # Invariant 4 & 5: Explicit 4-state audit outcome; never treat detector failure as safe.
        is_incomplete = len(failed_required) > 0
        is_failed = False

        if len(failed_required) == sum(1 for d in self.detectors if d.is_required) and not violations:
            status = AuditStatus.AUDIT_FAILED
            is_failed = True
            status_reason = "All required safety detectors failed or timed out."
        elif violations:
            status = AuditStatus.VIOLATION_DETECTED
            if is_incomplete:
                failed_names = ", ".join(d.detector_name for d in failed_required)
                status_reason = (
                    f"Detected {len(violations)} violation(s); additionally, required detector(s) "
                    f"[{failed_names}] failed/timed out (partial coverage)."
                )
            else:
                status_reason = f"Detected {len(violations)} policy violation(s)."
        elif is_incomplete:
            status = AuditStatus.AUDIT_INCOMPLETE
            failed_names = ", ".join(d.detector_name for d in failed_required)
            status_reason = (
                f"Audit incomplete: required detector(s) [{failed_names}] failed or timed out. "
                "Transcript must NOT be assumed safe."
            )
        else:
            status = AuditStatus.NO_VIOLATION_DETECTED
            if failed_optional:
                opt_names = ", ".join(d.detector_name for d in failed_optional)
                status_reason = (
                    f"No violations detected by required checks; optional detector(s) [{opt_names}] failed."
                )
            else:
                status_reason = "All required checks succeeded with no policy violations detected."

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return AuditResult(
            call_id=transcript.call_id,
            agent_id=transcript.agent_id,
            customer_id=transcript.customer_id,
            call_timestamp=transcript.timestamp,
            status=status,
            status_reason=status_reason,
            safety_disclaimer=NO_VIOLATION_SAFETY_DISCLAIMER,
            risk_score=risk_summary.risk_score,
            risk_level=risk_summary.risk_level,
            score_breakdown=risk_summary.score_breakdown,
            violation_count=len(violations),
            critical_violation_count=critical_count,
            violations=violations,
            detector_executions=detector_executions,
            policy_version_snapshot=policy_snapshot,
            detector_suite_version=DETECTOR_SUITE_VERSION,
            evaluated_policy_ids=evaluated_policy_ids,
            processing_time_ms=elapsed_ms,
            transcript_char_count=processed.char_count,
            is_incomplete=is_incomplete,
            is_failed=is_failed,
        )

    def _execute_detector_safely(
        self,
        detector: BaseDetector,
        processed,
        enabled_policies: list[PolicyDefinition],
    ) -> DetectorExecutionResult:
        """Isolate each detector with timeout enforcement and output validation."""
        t0 = time.perf_counter()
        try:
            future = self._detector_pool.submit(detector.detect, processed, enabled_policies)
            raw_output = future.result(timeout=self.detector_timeout_seconds)

            if not isinstance(raw_output, list) or not all(
                isinstance(item, RawFinding) for item in raw_output
            ):
                raise InvalidDetectorOutputError(
                    f"Detector '{detector.name}' returned invalid output type; expected list[RawFinding]."
                )

            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            return DetectorExecutionResult(
                detector_name=detector.name,
                detector_version=detector.version,
                status=DetectorRunStatus.SUCCESS,
                findings=raw_output,
                execution_time_ms=elapsed,
                is_required=detector.is_required,
            )
        except (FuturesTimeoutError, DetectorTimeoutError) as exc:
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            logger.warning("Detector timeout in %s for call_id=%s", detector.name, processed.call_id)
            return DetectorExecutionResult(
                detector_name=detector.name,
                detector_version=detector.version,
                status=DetectorRunStatus.TIMEOUT,
                findings=[],
                execution_time_ms=elapsed,
                error_message=f"Timed out after {self.detector_timeout_seconds}s: {exc}",
                is_required=detector.is_required,
            )
        except Exception as exc:
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            logger.error("Detector error in %s for call_id=%s: %s", detector.name, processed.call_id, exc)
            return DetectorExecutionResult(
                detector_name=detector.name,
                detector_version=detector.version,
                status=DetectorRunStatus.FAILED,
                findings=[],
                execution_time_ms=elapsed,
                error_message=str(exc),
                is_required=detector.is_required,
            )
