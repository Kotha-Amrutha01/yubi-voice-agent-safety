"""Bounded-concurrency batch processor with exponential backoff retries and idempotency."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import time
from typing import Callable, Iterable

from src.audit.pipeline import AuditPipeline
from src.core.models import AuditResult, AuditStatus, TranscriptInput
from src.database.repository import AuditRepository
from src.utils.logging import get_logger


logger = get_logger(__name__)


@dataclass
class BatchFailedRecord:
    """Tracks a record that failed after all retry attempts."""

    call_id: str
    error: str


@dataclass
class BatchAuditReport:
    """Summary of a bounded-concurrency batch audit execution."""

    total_submitted: int
    audited_new: int = 0
    skipped_idempotent: int = 0
    failed_count: int = 0
    status_counts: dict[str, int] = field(default_factory=dict)
    total_violations: int = 0
    critical_violations: int = 0
    execution_time_ms: float = 0.0
    results: list[AuditResult] = field(default_factory=list)
    failed_records: list[BatchFailedRecord] = field(default_factory=list)


class BatchAuditProcessor:
    """Processes transcript batches safely using bounded workers, chunking, and retries."""

    def __init__(
        self,
        pipeline: AuditPipeline,
        repository: AuditRepository | None = None,
        batch_size: int = 50,
        max_workers: int = 4,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.05,
    ) -> None:
        self.pipeline = pipeline
        self.repository = repository
        self.batch_size = max(1, batch_size)
        self.max_workers = max(1, max_workers)
        self.max_retries = max(0, max_retries)
        self.base_backoff_seconds = base_backoff_seconds

    def process_batch(
        self,
        transcripts: Iterable[TranscriptInput],
        persist: bool = True,
        force_reaudit: bool = False,
        audit_fn: Callable[[TranscriptInput], AuditResult] | None = None,
    ) -> BatchAuditReport:
        """Process transcripts in memory-conscious chunks with bounded concurrency."""
        t0 = time.perf_counter()
        items = list(transcripts)
        report = BatchAuditReport(total_submitted=len(items))
        if not items:
            return report

        run_fn = audit_fn or self.pipeline.run_audit

        for start in range(0, len(items), self.batch_size):
            chunk = items[start : start + self.batch_size]
            with ThreadPoolExecutor(max_workers=min(self.max_workers, len(chunk))) as executor:
                future_map = {
                    executor.submit(
                        self._process_single_with_retry,
                        transcript,
                        persist,
                        force_reaudit,
                        run_fn,
                    ): transcript
                    for transcript in chunk
                }

                for future in as_completed(future_map):
                    transcript = future_map[future]
                    try:
                        audit_result, was_cached = future.result()
                        report.results.append(audit_result)
                        if was_cached:
                            report.skipped_idempotent += 1
                        else:
                            report.audited_new += 1

                        st = audit_result.status.value
                        report.status_counts[st] = report.status_counts.get(st, 0) + 1
                        report.total_violations += audit_result.violation_count
                        report.critical_violations += audit_result.critical_violation_count
                    except Exception as exc:
                        logger.error(
                            "Batch audit failed permanently for call_id=%s: %s",
                            transcript.call_id,
                            exc,
                        )
                        report.failed_count += 1
                        report.failed_records.append(
                            BatchFailedRecord(call_id=transcript.call_id, error=str(exc))
                        )
                        st = AuditStatus.AUDIT_FAILED.value
                        report.status_counts[st] = report.status_counts.get(st, 0) + 1

        report.execution_time_ms = round((time.perf_counter() - t0) * 1000, 2)
        return report

    def _process_single_with_retry(
        self,
        transcript: TranscriptInput,
        persist: bool,
        force_reaudit: bool,
        run_fn: Callable[[TranscriptInput], AuditResult],
    ) -> tuple[AuditResult, bool]:
        if persist and self.repository is not None:
            self.repository.save_transcript(transcript, allow_idempotent=True)
            if not force_reaudit:
                existing = self.repository.get_audit_by_call_id(transcript.call_id)
                if existing is not None:
                    return existing, True

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                result = run_fn(transcript)
                if persist and self.repository is not None:
                    result = self.repository.save_audit_result(
                        result,
                        replace_existing=force_reaudit,
                    )
                return result, False
            except Exception as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    delay = self.base_backoff_seconds * (2 ** attempt)
                    time.sleep(delay)

        assert last_exc is not None
        raise last_exc
