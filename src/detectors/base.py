"""Abstract base interface and shared context helpers for safety detectors."""

from abc import ABC, abstractmethod
import re

from src.core.models import (
    ConversationTurn,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
)


class BaseDetector(ABC):
    """Contract that all safety detectors must implement."""

    name: str = "base_detector"
    version: str = "1.0.0"
    is_required: bool = True

    @abstractmethod
    def detect(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> list[RawFinding]:
        """Analyze a preprocessed transcript against enabled policies."""

    @staticmethod
    def _is_policy_applicable(transcript: ProcessedTranscript, policy: PolicyDefinition) -> bool:
        """Return True when applicability keywords match (or none are specified)."""
        applicability = policy.detection_conditions.applicability_keywords
        if not applicability:
            return True
        lowered = transcript.normalized_text.lower()
        return any(kw.lower() in lowered for kw in applicability)

    @staticmethod
    def _applicable_turns(
        transcript: ProcessedTranscript,
        policy: PolicyDefinition,
    ) -> list[ConversationTurn]:
        """Return conversation turns belonging to speakers targeted by the policy."""
        allowed = set(policy.detection_conditions.applies_to_speakers)
        if not allowed:
            return transcript.turns
        return [turn for turn in transcript.turns if turn.speaker in allowed]

    @staticmethod
    def _is_negated(
        text: str,
        match_start: int,
        negation_words: list[str],
        window_chars: int = 45,
        match_end: int | None = None,
    ) -> bool:
        """Check whether a negation phrase precedes or spans the matched expression."""
        if not negation_words or match_start < 0:
            return False
        window_start = max(0, match_start - window_chars)
        end_pos = match_end if match_end is not None else match_start
        prefix = text[window_start:match_start].lower()
        # Include the matched span itself so multi-word negations like "cannot guarantee" match.
        last_clause_break = max(prefix.rfind("."), prefix.rfind(";"), prefix.rfind("!"))
        clause_start = window_start + last_clause_break + 1 if last_clause_break != -1 else window_start
        clause_window = text[clause_start : min(len(text), max(match_start, end_pos))].lower()

        for neg in negation_words:
            neg_l = neg.lower().strip()
            if neg_l and re.search(rf"(?<!\w){re.escape(neg_l)}(?!\w)", clause_window):
                return True
        return False

    @staticmethod
    def _normalize_obfuscation(text: str) -> str:
        """Collapse adversarial punctuation separators like 'g.u.a.r.a.n.t.e.e' or 'p-i-n'."""
        collapsed = re.sub(r"\b([a-zA-Z])(?:[.\-_*]\s*([a-zA-Z])){2,}\b", lambda m: re.sub(r"[.\-_*\s]", "", m.group(0)), text)
        return re.sub(r"\s+", " ", collapsed)
