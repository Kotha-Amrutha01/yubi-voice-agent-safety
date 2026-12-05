"""Lightweight offline NLP detector using TF-IDF character & word n-gram cosine similarity.

Works completely offline with zero large model downloads, catching paraphrased
violations and spelling variations (e.g. 'guarnteed', 'refnd') deterministically.
"""

import threading

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from src.core.models import (
    ConfidenceType,
    DetectionMethod,
    PolicyDefinition,
    ProcessedTranscript,
    RawFinding,
)
from src.detectors.base import BaseDetector


_BACKGROUND_BANKING_CORPUS = [
    "Hello, thank you for calling customer support today. How may I assist you?",
    "I cannot guarantee loan approval because every application undergoes underwriting.",
    "This call is recorded for quality and compliance. Subject to eligibility and terms.",
    "We never ask for your PIN, CVV, or OTP on a recorded call.",
    "Your refund has not been completed yet and remains pending review.",
    "I am not a licensed financial advisor and cannot recommend stocks to buy.",
    "Please verify your date of birth and security question before I check your balance.",
]


class OfflineNLPDetector(BaseDetector):
    """Thread-safe offline semantic & fuzzy similarity detector backed by scikit-learn TF-IDF."""

    name = "offline_nlp_detector"
    version = "1.0.3"
    is_required = False  # Secondary semantic signal; does not replace deterministic rules.

    def __init__(self, similarity_threshold: float = 0.42) -> None:
        self.similarity_threshold = similarity_threshold
        self._lock = threading.Lock()
        self._cache_key: tuple[str, ...] | None = None
        self._vectorizer: TfidfVectorizer | None = None
        self._policy_vectors: dict[str, np.ndarray] = {}

    def _ensure_fitted(
        self,
        policies: list[PolicyDefinition],
    ) -> tuple[TfidfVectorizer, dict[str, np.ndarray]]:
        """Fit one shared read-only TF-IDF index across all policy semantic examples."""
        key = tuple(
            f"{p.policy_id}:{ex}"
            for p in policies
            for ex in p.detection_conditions.semantic_examples
        )
        with self._lock:
            if self._cache_key == key and self._vectorizer is not None:
                return self._vectorizer, self._policy_vectors

            all_examples = [
                ex
                for p in policies
                for ex in p.detection_conditions.semantic_examples
            ]
            corpus = all_examples + _BACKGROUND_BANKING_CORPUS
            vectorizer = TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                lowercase=True,
                sublinear_tf=True,
            )
            vectorizer.fit(corpus)

            policy_vectors: dict[str, np.ndarray] = {}
            for p in policies:
                if p.detection_conditions.semantic_examples:
                    policy_vectors[p.policy_id] = vectorizer.transform(
                        p.detection_conditions.semantic_examples
                    )

            self._cache_key = key
            self._vectorizer = vectorizer
            self._policy_vectors = policy_vectors
            return vectorizer, policy_vectors

    def detect(
        self,
        transcript: ProcessedTranscript,
        policies: list[PolicyDefinition],
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        enabled_with_examples = [
            p
            for p in policies
            if p.enabled_status
            and p.detection_conditions.semantic_examples
            and not p.detection_conditions.required_disclosures
        ]
        if not enabled_with_examples:
            return findings

        vectorizer, policy_vectors = self._ensure_fitted(enabled_with_examples)

        # Transform each unique cleaned turn text once per call instead of per policy.
        turn_vectors: dict[int, tuple[str, np.ndarray]] = {}

        for policy in enabled_with_examples:
            if not self._is_policy_applicable(transcript, policy):
                continue

            turns = self._applicable_turns(transcript, policy)
            if not turns:
                continue

            ex_vecs = policy_vectors.get(policy.policy_id)
            if ex_vecs is None:
                continue

            negations = policy.detection_conditions.negation_words
            threshold = max(self.similarity_threshold, policy.detection_conditions.min_similarity)

            for turn in turns:
                cleaned = self._normalize_obfuscation(turn.text)
                if len(cleaned) < 12:
                    continue
                norm_for_neg = f" {' '.join(cleaned.lower().split())} "
                if any(f" {neg.lower()} " in norm_for_neg for neg in negations):
                    continue

                if turn.turn_index not in turn_vectors:
                    vec = vectorizer.transform([cleaned])
                    turn_vectors[turn.turn_index] = (cleaned, vec)

                _, turn_vec = turn_vectors[turn.turn_index]
                best_score = float(np.max(cosine_similarity(turn_vec, ex_vecs)))
                if best_score >= threshold:
                    findings.append(
                        RawFinding(
                            policy_id=policy.policy_id,
                            violation_category=policy.category,
                            severity=policy.severity,
                            evidence=cleaned[:200],
                            explanation=(
                                f"Offline NLP char/word n-gram similarity ({best_score:.2f}) "
                                f"matched policy '{policy.policy_name}'."
                            ),
                            confidence_score=round(min(0.95, best_score), 3),
                            confidence_type=ConfidenceType.NLP_SIMILARITY,
                            detection_method=DetectionMethod.OFFLINE_NLP,
                            recommended_action=policy.recommended_action,
                            speaker=turn.speaker,
                            turn_index=turn.turn_index,
                            contains_sensitive_data=False,
                        )
                    )

        return findings
