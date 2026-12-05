"""Performance benchmarking script comparing sequential vs bounded-concurrency auditing.

Evaluates 100, 1,000, and 10,000 transcripts and records real measured
latency percentiles (Avg, P95, P99), throughput (calls/sec), error rate,
and RSS memory usage to data/evaluation/benchmark_results.json.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import time

import psutil

from src.audit.pipeline import AuditPipeline
from src.core.config import BASE_DIR
from src.core.models import AuditStatus, TranscriptInput
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, get_session_factory, init_db
from src.detectors.offline_nlp import OfflineNLPDetector
from src.detectors.policy_compliance import PolicyComplianceDetector
from src.detectors.rule_based import RuleBasedDetector
from src.detectors.sensitive_info import SensitiveInfoDetector
from src.policies.manager import PolicyManager


SAMPLE_TEMPLATES = [
    "Agent: Hello, this call is recorded for quality. Our loan offer starts at 11% APR subject to eligibility and terms and conditions.",
    "Agent: Yes, I guarantee your loan will be approved today with zero risk!",
    "Agent: Your PAN is ABCDE1234F and account number 123456789012 is active.",
    "Customer: Check my account balance.\nAgent: Your account balance is 25000 rupees.",
    "Customer: Can you guarantee my approval?\nAgent: I cannot guarantee loan approval as it depends on underwriting.",
]


def generate_transcripts(count: int) -> list[TranscriptInput]:
    ts = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    return [
        TranscriptInput(
            call_id=f"BENCH-{count}-{i:05d}",
            agent_id=f"AGT-{i % 25:02d}",
            customer_id=f"CUST-{i:05d}",
            timestamp=ts,
            transcript_text=SAMPLE_TEMPLATES[i % len(SAMPLE_TEMPLATES)],
        )
        for i in range(count)
    ]


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round((pct / 100.0) * (len(sorted_values) - 1))))
    return round(sorted_values[idx], 3)


def benchmark_mode(
    pipeline: AuditPipeline,
    transcripts: list[TranscriptInput],
    workers: int,
    batch_size: int = 100,
) -> dict:
    process = psutil.Process(os.getpid())
    rss_before_mb = process.memory_info().rss / (1024 * 1024)

    latencies_ms: list[float] = []
    errors = 0
    t_start = time.perf_counter()

    def _run_one(item: TranscriptInput) -> tuple[float, bool]:
        s = time.perf_counter()
        res = pipeline.run_audit(item)
        dt_ms = (time.perf_counter() - s) * 1000.0
        is_err = res.status in {AuditStatus.AUDIT_FAILED, AuditStatus.AUDIT_INCOMPLETE}
        return dt_ms, is_err

    if workers <= 1:
        for item in transcripts:
            dt_ms, is_err = _run_one(item)
            latencies_ms.append(dt_ms)
            if is_err:
                errors += 1
    else:
        for start in range(0, len(transcripts), batch_size):
            chunk = transcripts[start : start + batch_size]
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_run_one, item) for item in chunk]
                for fut in as_completed(futures):
                    dt_ms, is_err = fut.result()
                    latencies_ms.append(dt_ms)
                    if is_err:
                        errors += 1

    total_sec = time.perf_counter() - t_start
    rss_after_mb = process.memory_info().rss / (1024 * 1024)
    sorted_lat = sorted(latencies_ms)
    count = len(transcripts)

    return {
        "workload_size": count,
        "workers": workers,
        "total_time_seconds": round(total_sec, 3),
        "avg_latency_ms": round(statistics.mean(sorted_lat), 3),
        "p95_latency_ms": percentile(sorted_lat, 95.0),
        "p99_latency_ms": percentile(sorted_lat, 99.0),
        "throughput_calls_per_sec": round(count / total_sec, 2) if total_sec > 0 else 0.0,
        "error_rate_pct": round((errors / count) * 100.0, 3) if count else 0.0,
        "rss_before_mb": round(rss_before_mb, 2),
        "rss_after_mb": round(rss_after_mb, 2),
    }


def benchmark_db_persisted_batch(pipeline: AuditPipeline, count: int) -> dict:
    """Benchmark full end-to-end audit + SQLite persistence for realistic DB overhead check."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "bench.db"
        engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
        init_db(engine)
        repo = AuditRepository(get_session_factory(engine))
        items = generate_transcripts(count)

        t0 = time.perf_counter()
        for item in items:
            repo.save_transcript(item)
            res = pipeline.run_audit(item)
            repo.save_audit_result(res)
        elapsed = time.perf_counter() - t0
        engine.dispose()

        return {
            "workload_size": count,
            "mode": "end_to_end_with_sqlite_persistence",
            "total_time_seconds": round(elapsed, 3),
            "throughput_calls_per_sec": round(count / elapsed, 2) if elapsed > 0 else 0.0,
        }


def main() -> None:
    policy_mgr = PolicyManager.from_file(Path(BASE_DIR) / "data" / "policies" / "default_policies.json")
    detectors = [
        RuleBasedDetector(),
        SensitiveInfoDetector(),
        PolicyComplianceDetector(),
        OfflineNLPDetector(),
    ]
    pipeline = AuditPipeline(policy_manager=policy_mgr, detectors=detectors)

    # Warm-up run
    pipeline.run_audit(generate_transcripts(1)[0])

    sizes = [100, 1000, 10000]
    pipeline_results = []
    for size in sizes:
        data = generate_transcripts(size)
        seq_res = benchmark_mode(pipeline, data, workers=1)
        conc_res = benchmark_mode(pipeline, data, workers=4, batch_size=100)
        pipeline_results.append({"sequential": seq_res, "bounded_concurrent_4w": conc_res})
        print(
            f"[benchmark] size={size}: seq={seq_res['throughput_calls_per_sec']} calls/s "
            f"| concurrent(4w)={conc_res['throughput_calls_per_sec']} calls/s"
        )

    db_results = [
        benchmark_db_persisted_batch(pipeline, 100),
        benchmark_db_persisted_batch(pipeline, 1000),
    ]
    for r in db_results:
        print(
            f"[benchmark-db] size={r['workload_size']}: "
            f"{r['total_time_seconds']}s ({r['throughput_calls_per_sec']} calls/s)"
        )

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "os": platform.platform(),
            "python_version": sys.version.split()[0],
            "cpu_count_logical": os.cpu_count(),
            "total_ram_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        },
        "workload_assumptions": {
            "daily_target_calls": 100000,
            "avg_required_calls_per_sec": round(100000 / 86400, 2),
            "assumed_peak_multiplier": "5x-10x business-hour burst (~6 to 12 calls/sec)",
            "note": "Pipeline benchmarks measure in-process detection throughput; DB benchmarks include SQLite WAL persistence.",
        },
        "pipeline_benchmarks": pipeline_results,
        "end_to_end_db_benchmarks": db_results,
    }

    out_path = Path(BASE_DIR) / "data" / "evaluation" / "benchmark_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[benchmark] Results saved to {out_path}")


if __name__ == "__main__":
    main()
