"""Database initialization and sample data seeding script."""

import argparse
from pathlib import Path

from src.core.config import BASE_DIR, get_settings
from src.core.container import SafetyServiceContainer
from src.ingestion.validator import parse_json_transcripts


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize DB, seed policies, and optionally load sample calls.")
    parser.add_argument(
        "--with-samples",
        action="store_true",
        help="Also ingest and audit sample transcripts from data/sample_transcripts/sample_transcripts.json",
    )
    args = parser.parse_args()

    settings = get_settings()
    container = SafetyServiceContainer(settings)
    policies = container.repository.load_policy_manager().list_policies()
    print(f"[seed] Database initialized at: {settings.database_url}")
    print(f"[seed] Policies loaded: {len(policies)} ({sum(p.enabled_status for p in policies)} enabled)")

    if args.with_samples:
        sample_file = Path(BASE_DIR) / "data" / "sample_transcripts" / "sample_transcripts.json"
        if sample_file.exists():
            parsed = parse_json_transcripts(sample_file.read_bytes())
            processor = container.build_batch_processor()
            report = processor.process_batch(parsed.accepted, persist=True)
            print(
                f"[seed] Sample transcripts processed: total={report.total_submitted}, "
                f"new={report.audited_new}, cached={report.skipped_idempotent}, "
                f"violations={report.total_violations}"
            )


if __name__ == "__main__":
    main()
