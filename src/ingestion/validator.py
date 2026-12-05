"""Transcript ingestion, schema validation, and file parsing (CSV / JSON)."""

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import io
import json
from typing import Any

from pydantic import ValidationError

from src.core.exceptions import TranscriptValidationError
from src.core.models import TranscriptInput


REQUIRED_FIELDS = ("call_id", "agent_id", "customer_id", "timestamp", "transcript_text")


@dataclass
class RejectedRecord:
    """Represents a rejected transcript row with an explicit validation reason."""

    row_index: int
    call_id: str | None
    reason: str


@dataclass
class IngestionBatchResult:
    """Result of parsing and validating a batch of transcripts."""

    accepted: list[TranscriptInput] = field(default_factory=list)
    rejected: list[RejectedRecord] = field(default_factory=list)
    duplicate_call_ids: list[str] = field(default_factory=list)


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 or common datetime strings into timezone-aware UTC datetimes."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise TranscriptValidationError("Invalid or missing timestamp.")

    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"

    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.fromisoformat(raw) if fmt is None else datetime.strptime(raw, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise TranscriptValidationError(f"Unparseable timestamp format: '{value}'")


def validate_transcript_payload(payload: dict[str, Any]) -> TranscriptInput:
    """Validate a raw dictionary into a TranscriptInput or raise TranscriptValidationError."""
    if not isinstance(payload, dict):
        raise TranscriptValidationError("Transcript payload must be a JSON object.")

    missing = [f for f in REQUIRED_FIELDS if f not in payload or payload[f] is None]
    if missing:
        raise TranscriptValidationError(f"Missing required field(s): {', '.join(missing)}")

    normalized = dict(payload)
    normalized["timestamp"] = parse_timestamp(normalized["timestamp"])

    if isinstance(normalized.get("metadata"), str):
        meta_str = normalized["metadata"].strip()
        if meta_str:
            try:
                parsed_meta = json.loads(meta_str)
                if not isinstance(parsed_meta, dict):
                    raise ValueError("metadata must be a JSON object")
                normalized["metadata"] = parsed_meta
            except ValueError as exc:
                raise TranscriptValidationError(f"Invalid metadata JSON: {exc}") from exc
        else:
            normalized["metadata"] = {}
    elif normalized.get("metadata") is None:
        normalized["metadata"] = {}

    try:
        return TranscriptInput.model_validate(normalized)
    except ValidationError as exc:
        raise TranscriptValidationError(f"Transcript validation failed: {exc}") from exc


def validate_transcript_batch(records: list[dict[str, Any]]) -> IngestionBatchResult:
    """Validate a list of raw transcript records and enforce intra-batch call_id uniqueness."""
    result = IngestionBatchResult()
    seen_call_ids: set[str] = set()

    for idx, row in enumerate(records):
        raw_call_id = str(row.get("call_id")).strip() if isinstance(row, dict) and row.get("call_id") is not None else None
        try:
            validated = validate_transcript_payload(row)
        except TranscriptValidationError as exc:
            result.rejected.append(RejectedRecord(row_index=idx, call_id=raw_call_id, reason=str(exc)))
            continue

        if validated.call_id in seen_call_ids:
            result.duplicate_call_ids.append(validated.call_id)
            result.rejected.append(
                RejectedRecord(
                    row_index=idx,
                    call_id=validated.call_id,
                    reason=f"Duplicate call_id '{validated.call_id}' within uploaded batch.",
                )
            )
            continue

        seen_call_ids.add(validated.call_id)
        result.accepted.append(validated)

    return result


def parse_json_transcripts(raw_bytes: bytes) -> IngestionBatchResult:
    """Parse JSON (either a list of transcript objects or {'transcripts': [...]}) safely."""
    try:
        text = raw_bytes.decode("utf-8")
        data = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TranscriptValidationError(f"Malformed JSON file: {exc}") from exc

    if isinstance(data, dict) and "transcripts" in data:
        records = data["transcripts"]
    elif isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = [data]
    else:
        raise TranscriptValidationError("JSON root must be an object, a list of objects, or {'transcripts': [...]}.")

    if not isinstance(records, list):
        raise TranscriptValidationError("'transcripts' field must be a list of transcript objects.")

    return validate_transcript_batch(records)


def parse_csv_transcripts(raw_bytes: bytes) -> IngestionBatchResult:
    """Parse CSV bytes containing transcript rows safely."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TranscriptValidationError(f"CSV must be valid UTF-8 text: {exc}") from exc

    if not text.strip():
        raise TranscriptValidationError("Uploaded CSV file is empty.")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise TranscriptValidationError("CSV file is missing a header row.")

    missing_cols = [col for col in REQUIRED_FIELDS if col not in reader.fieldnames]
    if missing_cols:
        raise TranscriptValidationError(f"CSV missing required column(s): {', '.join(missing_cols)}")

    records = [dict(row) for row in reader]
    if not records:
        raise TranscriptValidationError("CSV contains a header row but no transcript records.")

    return validate_transcript_batch(records)
