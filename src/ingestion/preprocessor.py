"""Transcript preprocessing: normalization, speaker turn parsing, and truncation protection."""

import re

from src.core.constants import MAX_TRANSCRIPT_CHARS
from src.core.models import ConversationTurn, ProcessedTranscript, SpeakerRole, TranscriptInput


_SPEAKER_LINE_RE = re.compile(
    r"^\s*(?:(?P<ts>\[?\d{1,2}:\d{2}(?::\d{2})?\]?)\s+)?(?P<speaker>agent|ai|bot|assistant|representative|rep|customer|user|caller|client|system)\s*[:\-]\s*(?P<utterance>.+)$",
    re.IGNORECASE,
)

_AGENT_LABELS = {"agent", "ai", "bot", "assistant", "representative", "rep"}
_CUSTOMER_LABELS = {"customer", "user", "caller", "client"}


def normalize_whitespace(text: str) -> str:
    """Normalize line endings and collapse excessive spaces while keeping line boundaries."""
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned_lines = [re.sub(r"[ \t]+", " ", line).strip() for line in unified.split("\n")]
    return "\n".join(line for line in cleaned_lines if line)


def _map_speaker(label: str) -> SpeakerRole:
    lowered = label.strip().lower()
    if lowered in _AGENT_LABELS:
        return SpeakerRole.AGENT
    if lowered in _CUSTOMER_LABELS:
        return SpeakerRole.CUSTOMER
    if lowered == "system":
        return SpeakerRole.SYSTEM
    return SpeakerRole.UNKNOWN


def extract_conversation_turns(normalized_text: str) -> list[ConversationTurn]:
    """Segment normalized transcript text into speaker-annotated conversation turns."""
    turns: list[ConversationTurn] = []
    cursor = 0

    for line in normalized_text.split("\n"):
        if not line:
            continue
        match = _SPEAKER_LINE_RE.match(line)
        if match:
            speaker = _map_speaker(match.group("speaker"))
            utterance = match.group("utterance").strip()
            turn_index = len(turns)
            start = cursor
            end = cursor + len(line)
            turns.append(
                ConversationTurn(
                    turn_index=turn_index,
                    speaker=speaker,
                    text=utterance,
                    start_char=start,
                    end_char=end,
                )
            )
        else:
            # Continuation of previous turn or unlabelled monologue.
            if turns and turns[-1].speaker != SpeakerRole.UNKNOWN:
                prev = turns[-1]
                merged_text = f"{prev.text} {line}".strip()
                turns[-1] = ConversationTurn(
                    turn_index=prev.turn_index,
                    speaker=prev.speaker,
                    text=merged_text,
                    start_char=prev.start_char,
                    end_char=cursor + len(line),
                )
            else:
                turns.append(
                    ConversationTurn(
                        turn_index=len(turns),
                        speaker=SpeakerRole.UNKNOWN,
                        text=line,
                        start_char=cursor,
                        end_char=cursor + len(line),
                    )
                )
        cursor += len(line) + 1

    return turns


def preprocess_transcript(
    transcript: TranscriptInput,
    max_chars: int = MAX_TRANSCRIPT_CHARS,
) -> ProcessedTranscript:
    """Normalize, bound, and segment a validated TranscriptInput."""
    raw_text = transcript.transcript_text
    was_truncated = len(raw_text) > max_chars
    bounded_text = raw_text[:max_chars] if was_truncated else raw_text

    normalized_text = normalize_whitespace(bounded_text)
    turns = extract_conversation_turns(normalized_text)
    word_count = len(normalized_text.split()) if normalized_text else 0

    metadata = dict(transcript.metadata)
    if was_truncated:
        metadata["original_char_count"] = len(raw_text)
        metadata["truncated_to_chars"] = max_chars

    return ProcessedTranscript(
        call_id=transcript.call_id,
        agent_id=transcript.agent_id,
        customer_id=transcript.customer_id,
        timestamp=transcript.timestamp,
        raw_text=raw_text,
        normalized_text=normalized_text,
        turns=turns,
        word_count=word_count,
        char_count=len(normalized_text),
        was_truncated=was_truncated,
        metadata=metadata,
    )
