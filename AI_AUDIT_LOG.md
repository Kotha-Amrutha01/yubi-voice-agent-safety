# AI Assistance Audit Log — Yubi Engineering Challenge (Problem 4)

This log documents AI tools used during the development of **AI Voice Agent Safety & Invariant Verification**, accepted/rejected suggestions, and real bugs discovered, diagnosed, and verified via automated tests.

---

## 1. AI Tools Used
- **Antigravity AI Coding Assistant** (architecture planning, module implementation, test generation, debugging, and documentation review).

---

## 2. Development Tasks Assisted by AI
1. **Repository & Modular Architecture Design**: Created `src/` package boundaries (`api`, `core`, `ingestion`, `policies`, `detectors`, `audit`, `scoring`, `database`, `reporting`, `dashboard`, `utils`) and `tests/` suite categories.
2. **Core Models & Database Layer**: Implemented Pydantic v2 domain schemas, SQLAlchemy 2.0 ORM models compatible with SQLite and PostgreSQL, and `AuditRepository` with unique `call_id` constraints and idempotency.
3. **Hybrid Safety Detection Engine**: Implemented `RuleBasedDetector`, `SensitiveInfoDetector` (Luhn check + regex + masking), `PolicyComplianceDetector`, `OfflineNLPDetector` (TF-IDF char/word n-gram cosine similarity), and optional disabled-by-default `LLMAdvisoryDetector`.
4. **FastAPI Backend & Streamlit Dashboard**: Built all REST endpoints, Pydantic validation, masked CSV/JSON exporters, and multi-tab Streamlit dashboard.
5. **Testing & Benchmarking**: Built 38 Pytest tests (unit, 13 invariant tests, integration, edge-case, adversarial + labeled evaluation) and workload benchmarking script (`100`, `1,000`, `10,000` calls).

---

## 3. Suggestions Accepted vs. Rejected
- **Accepted**:
  - Using SQLAlchemy + Repository Pattern over raw `sqlite3` queries so PostgreSQL migration only requires changing `DATABASE_URL`.
  - Using deterministic `scikit-learn` TF-IDF char n-grams (`char_wb`) for `OfflineNLPDetector` instead of pulling multi-hundred-MB Hugging Face model weights on startup.
  - Pre-allocating a bounded `ThreadPoolExecutor` on `AuditPipeline` instead of instantiating a new thread pool per detector per call.
- **Rejected / Corrected**:
  - Initial suggestion to skip `PolicyComplianceDetector` only for hardcoded `POL-KYC-008` when an agent refuses an unauthorized request was **rejected** because it hardcoded a policy ID into detector logic. Replaced with generic `negation_words` configuration in `default_policies.json`.
  - Initial fix attempt for `OfflineNLPDetector` thread safety (caching a TF-IDF vectorizer fitted only on 1–2 `semantic_examples`) was **rejected** after evaluation showed precision plunged from `1.00` to `0.6786`. Replaced with a stateless per-call local `TfidfVectorizer` fitted on `examples + turns`.

---

## 4. Real Bugs Discovered, Diagnosed & Fixed

### Incident 1: Multi-Word Negation Boundary Bug (`src/detectors/base.py`)
- **Symptom**: `test_adversarial_negations_and_harmless_context_no_false_positives` failed on `"Agent: I cannot guarantee loan approval because every application undergoes underwriting."`
- **Diagnosis**: `_is_negated()` sliced `text[window_start:match_start]` (strictly before `"guarantee"`), so multi-word negation phrases containing the keyword itself (such as `"cannot guarantee"`) could never match the prefix slice.
- **Fix**: Updated `_is_negated()` to accept `match_end` and evaluate the clause span `text[clause_start:match_end]`, and updated `RuleBasedDetector` and `PolicyComplianceDetector` to pass `m.end()`.
- **Verification**: Verified by `test_adversarial_negations_and_harmless_context_no_false_positives` and `test_adversarial_customer_statements_do_not_trigger_agent_violations` (both passing).

### Incident 2: Thread-Safety Race Condition in `OfflineNLPDetector` (`src/detectors/offline_nlp.py`)
- **Symptom**: Concurrent benchmarking (`max_workers=4`) logged `NotFittedError: This TfidfTransformer instance is not fitted yet` inside `AuditPipeline`.
- **Diagnosis**: `OfflineNLPDetector` stored `self._vectorizer` on the shared instance; multiple worker threads called `fit_transform()` concurrently on the same mutable scikit-learn estimator.
- **Fix**: Replaced shared `self._vectorizer` with a thread-safe cached TF-IDF index fitted once on all enabled policy `semantic_examples` plus a neutral financial-dialogue background corpus (under `threading.Lock`), paired with read-only `transform()` per unique conversation turn. (An intermediate attempt fitting only on 1–2 examples per policy caused precision to drop to `0.6786` due to missing background IDF weights, whereas adding the background corpus and caching per turn restored `Precision=1.00, Recall=0.95, F1=0.9744` while nearly doubling throughput.)
- **Verification**: Verified by `test_invariant_13_concurrent_batch_execution_is_thread_safe` (40 concurrent calls, 0 failures), `test_labeled_dataset_precision_recall_f1_evaluation`, and `scripts/benchmark.py` (0% error rate across 100 / 1,000 / 10,000 calls).

### Incident 3: Unwrapped Database Session Creation (`src/database/repository.py`)
- **Symptom**: `test_database_failure_raises_domain_error` failed because raw `sqlalchemy.exc.SQLAlchemyError` propagated instead of `DatabaseOperationError`.
- **Diagnosis**: `with self.session_factory() as session:` sat outside the `try...except SQLAlchemyError` block in `save_transcript()`.
- **Fix**: Wrapped session context acquisition in an outer `try...except SQLAlchemyError` raising `DatabaseOperationError`.
- **Verification**: Verified by `test_database_failure_raises_domain_error`.

### Incident 4: Phone Regex Tail & Refusal-Aware KYC Compliance (`src/utils/masking.py`, `src/detectors/policy_compliance.py`)
- **Symptom**: `+91 98765 43210` was missed by `find_sensitive_entities()`, and `EVAL-23` caused a false positive under `POL-KYC-008` when an agent refused a cross-customer balance request.
- **Diagnosis**: `_PHONE_RE` required exactly 4 trailing digits (`\d{4}`), missing 5+5 Indian mobile groupings; `PolicyComplianceDetector` triggered missing KYC even when the agent explicitly refused the unauthorized request.
- **Fix**: Updated `_PHONE_RE` trailing segment to `\d{4,5}` and added configurable `negation_words` refusal handling in `PolicyComplianceDetector`.
- **Verification**: Verified by `test_sensitive_info_detection_luhn_and_masking` and `test_labeled_dataset_precision_recall_f1_evaluation`.
