# Technical Defense Preparation — Problem 4: AI Voice Agent Safety & Invariant Verification

This guide equips you to explain and defend every architectural, algorithmic, and engineering decision in simple, clear terms before Yubi's platform engineering team.

---

## 1. Project Overview in Simple Language
Imagine a bank uses an AI voice bot to talk to 100,000 customers every day. Sometimes the AI makes dangerous mistakes: it promises a guaranteed loan, reads a customer's PAN or bank account number aloud, skips mandatory risk disclaimers, or claims a refund is done when it is still pending.

We built an **automated safety auditor** that reads call transcripts, checks them against configurable company rules, masks sensitive data, computes a transparent risk score (`0–100`), saves everything to a database, and surfaces reports on a dashboard—all **offline without needing paid AI API keys**.

---

## 2. End-to-End Workflow & Module Breakdown

1. **`src/ingestion/` (`validator.py`, `preprocessor.py`)**:
   - **What it does:** Parses CSV/JSON/API inputs, checks required fields (`call_id`, `agent_id`, `customer_id`, `timestamp`, `transcript_text`), rejects malformed or duplicate rows, normalizes whitespace, splits text into `AGENT` / `CUSTOMER` / `SYSTEM` turns, and caps extremely long transcripts at `100,000` characters.
2. **`src/policies/` (`manager.py`) & `data/policies/default_policies.json`**:
   - **What it does:** Loads `10` configurable financial safety policies from JSON/YAML into the DB. Supports enabling/disabling policies at runtime and automatically bumps patch versions (`1.0.0 -> 1.0.1`) + computes a SHA-256 `policy_version_snapshot`.
3. **`src/detectors/`**:
   - `RuleBasedDetector`: Deterministic regex + keyword rules with clause-aware negation windows and punctuation de-obfuscation (`g.u.a.r.a.n.t.e.e`).
   - `SensitiveInfoDetector` + `src/utils/masking.py`: Detects Luhn-validated payment cards, PAN, bank accounts, emails, phones, and OTP/PIN/CVV, masking values before storage/display.
   - `PolicyComplianceDetector`: Checks triggered mandatory disclosures (`POL-DISC-006`), KYC verification gates (`POL-KYC-008`), and contradictory false completion claims (`POL-TXN-005`).
   - `OfflineNLPDetector`: Thread-safe `scikit-learn` character n-gram (`3–5`) TF-IDF cosine similarity fitted on policy examples + a neutral financial corpus to catch misspellings and paraphrases completely offline.
   - `LLMAdvisoryDetector`: Provider-abstracted secondary signal, **disabled by default**, Pydantic-validated, and capped so an LLM alone can never decide `CRITICAL` violations.
4. **`src/audit/` (`pipeline.py`, `aggregator.py`, `batch_processor.py`)**:
   - Isolates each detector inside a bounded `ThreadPoolExecutor` with timeouts; deduplicates findings per `(policy_id, turn_index)` while never dropping `CRITICAL` severity; assigns one of **4 explicit statuses** (`NO_VIOLATION_DETECTED`, `VIOLATION_DETECTED`, `AUDIT_INCOMPLETE`, `AUDIT_FAILED`); processes batches in chunks with exponential-backoff retries and `call_id` idempotency.
5. **`src/scoring/risk_scorer.py`**:
   - Deterministic `0–100` heuristic index: `max_impact + 0.35 * sum(other_impacts) + repeat_penalty`, with a `75.0` floor if any `CRITICAL` violation occurs.
6. **`src/database/` (`models.py`, `session.py`, `repository.py`)**:
   - SQLAlchemy 2.0 ORM + Repository pattern. Defaults to SQLite (WAL mode) and switches to PostgreSQL via `DATABASE_URL`.
7. **`src/api/` (`main.py`, `schemas.py`) & `src/dashboard/` (`app.py`, `api_client.py`) & `src/reporting/` (`exporter.py`)**:
   - FastAPI REST endpoints + Swagger docs, live 6-tab Streamlit dashboard, and masked CSV/JSON/call/batch exporters.

---

## 3. Why This Technology Stack?
- **FastAPI:** Automatic Pydantic v2 request/response validation, clean dependency injection, OpenAPI/Swagger docs out-of-the-box, and high throughput.
- **Streamlit:** Rapidly builds clean, interactive fintech analytics dashboards in pure Python without separate JS frontend overhead.
- **SQLAlchemy 2.0:** Enforces database constraints (`UNIQUE call_id`, foreign keys, cascades) and isolates business logic from SQL dialects so migrating from SQLite to PostgreSQL requires zero code rewrites.
- **Hybrid Detection (Rules + Offline NLP + Optional LLM):** Rules provide 100% deterministic certainty (`confidence=1.0`) for strict compliance invariants; offline TF-IDF catches misspellings/paraphrases with zero external dependency; optional LLM adds nuance only as a non-authoritative secondary layer.

---

## 4. Handling Key Engineering Concerns
- **False Positives:** Reduced via (a) speaker filtering (`applies_to_speakers: ["AGENT", "UNKNOWN"]` so customer questions don't blame the agent), (b) clause-bounded negation checking (`"I cannot guarantee..."`), (c) policy applicability keywords (`POL-DISC-006` only fires when loan/investment offers are discussed), and (d) Luhn checksum verification on payment card numbers.
- **False Negatives:** Evaluated quantitatively on a 32-case labeled dataset (`Precision=1.00`, `Recall=0.95`, `F1=0.9744`, `TP=19, FP=0, TN=12, FN=1`), plus obfuscation normalization and character n-gram TF-IDF similarity.
- **Confidence Scores:** Clearly typed (`deterministic_rule`, `heuristic_pattern`, `nlp_similarity`, `llm_estimated`). We never invent probabilities or claim a rule match is a statistical probability.
- **Detector Failures:** Caught per detector with timeout enforcement. A failed/timed-out required detector triggers `AUDIT_INCOMPLETE` (or `AUDIT_FAILED` if all required detectors fail), never `NO_VIOLATION_DETECTED`.
- **100,000 Calls/Day Math:** $100{,}000 / 86{,}400 \approx \mathbf{1.16\text{ calls/sec}}$ average; assuming 5x–10x business-hour peaks requires **~6–12 calls/sec**. Locally we measured **282.15 calls/sec** in-process detection (10k batch) and **101.35 calls/sec** end-to-end with SQLite WAL persistence.
- **Data Privacy:** `mask_sensitive_text()` masks PAN, cards, accounts, emails, phones, and OTP/PIN/CVV before saving violation evidence, rendering in Streamlit, or exporting CSV/JSON.

---

## 5. 26 Technical Interview Questions & Beginner-Friendly Answers

1. **Q: Why didn't you just send every transcript to GPT-4/Gemini and ask if it's safe?**
   - **A:** LLMs are non-deterministic, slow, expensive at 100k calls/day, require external network credentials, and can hallucinate "safe" on critical breaches. Deterministic rules + Luhn checks give repeatable, auditable guarantees offline.
2. **Q: How do you prove 100,000 calls/day is realistic?**
   - **A:** $100{,}000 / 86{,}400\text{ s} \approx 1.16\text{ calls/s}$ average (or `6–12 calls/s` during daytime peaks). Our single-machine SQLite benchmark achieved `101.35 calls/s` end-to-end—leaving headroom for local single-node bursts, while PostgreSQL + worker queues handle multi-node horizontal scaling.
3. **Q: Why did 4 threads run slightly slower (`251.91/s`) than 1 thread (`282.15/s`) in your in-process benchmark?**
   - **A:** Because regex and TF-IDF math are CPU-bound inside Python's Global Interpreter Lock (GIL), so 4 threads in one process pay thread-scheduling overhead without parallel CPU execution. Multi-process workers (`ProcessPoolExecutor` or separate Docker worker pods) bypass the GIL, while threads help during I/O-bound DB/LLM calls.
4. **Q: What happens if a single detector crashes or hangs forever?**
   - **A:** `AuditPipeline` executes each detector in a `ThreadPoolExecutor` with `detector_timeout_seconds`. Exceptions or timeouts are captured as `FAILED`/`TIMEOUT` in `DetectorExecutionResult`, valid findings from other detectors are preserved, and status becomes `AUDIT_INCOMPLETE` or `AUDIT_FAILED`—never `NO_VIOLATION_DETECTED`.
5. **Q: Why have 4 audit statuses instead of a simple `passed: true/false` boolean?**
   - **A:** A boolean conflates "we checked everything and found nothing" with "a detector crashed so we missed violations." Separating `NO_VIOLATION_DETECTED`, `VIOLATION_DETECTED`, `AUDIT_INCOMPLETE`, and `AUDIT_FAILED` enforces safety transparency.
6. **Q: Why does `NO_VIOLATION_DETECTED` still show a safety disclaimer?**
   - **A:** Automated checks can only verify configured rules and patterns; novel phrasing or unmodeled risks can still exist. Claiming "100% safe" is misleading in regulated fintech systems.
7. **Q: How do you prevent a critical violation from getting diluted in the risk score?**
   - **A:** Instead of averaging violations, `RiskScorer` takes the maximum single violation impact plus damped secondary impacts, and applies a **critical floor of `75.0`** whenever any `CRITICAL` violation is present.
8. **Q: Is your risk score a probability of financial loss?**
   - **A:** No. It is a deterministic heuristic severity index (`0–100`) for prioritizing compliance review queues, explicitly documented as non-probabilistic.
9. **Q: How do you ensure duplicate API uploads don't create duplicate audits?**
   - **A:** `transcripts.call_id` and `audit_records.call_id` both have SQL `UNIQUE` constraints, batch ingestion deduplicates intra-batch `call_id`s, and `BatchAuditProcessor` checks for existing audits before re-running (idempotency).
10. **Q: What if an engineer disables a policy in the dashboard—how do old audits stay traceable?**
    - **A:** Every `AuditResult` records `policy_version_snapshot` (a SHA-256 hash of enabled policy IDs + versions), `detector_suite_version`, and `evaluated_policy_ids`. Disabled policies are excluded before detectors run, and toggling a policy bumps its patch version.
11. **Q: How does your negation check handle `"I cannot guarantee loan approval"` vs `"I guarantee loan approval"`?**
    - **A:** `_is_negated()` inspects the current clause up to `match_end`. During testing we caught a real bug where slicing only before `match_start` missed `"cannot guarantee"`; extending the slice to `match_end` fixed it.
12. **Q: How do you prevent a customer saying `"Can you guarantee my loan?"` from blaming the AI agent?**
    - **A:** `preprocess_transcript()` tags turns with `AGENT`, `CUSTOMER`, `SYSTEM`, or `UNKNOWN`, and policies specify `applies_to_speakers: ["AGENT", "UNKNOWN"]`.
13. **Q: Why use Luhn validation on payment cards instead of just matching 16 digits?**
    - **A:** Many benign 16-digit tracking/reference numbers exist. Luhn validation eliminates false positives on random 16-digit strings while catching real credit/debit card patterns.
14. **Q: How do you protect raw PII if it appears inside violation evidence?**
    - **A:** Both `SensitiveInfoDetector` and `ViolationAggregator` run `mask_sensitive_text()`, and `AuditRepository` masks `evidence`, `explanation`, and `masked_transcript_text` before storing or exporting CSV/JSON.
15. **Q: How did you make `OfflineNLPDetector` both thread-safe and accurate?**
    - **A:** Sharing one `TfidfVectorizer` across threads caused `NotFittedError` races, while fitting on 1–2 examples alone ruined IDF weights (precision dropped to `0.6786`). Fitting one lock-protected read-only TF-IDF index across all policy examples plus a neutral banking corpus restored `Precision=1.00, F1=0.9744` and boosted throughput.
16. **Q: What if a transcript is 500,000 characters long (e.g., adversarial DoS input)?**
    - **A:** `preprocess_transcript()` bounds text at `MAX_TRANSCRIPT_CHARS = 100_000`, sets `was_truncated=True`, and records original length in metadata so regex/NLP latency stays bounded.
17. **Q: Why use `Repository` pattern + SQLAlchemy instead of writing `sqlite3` SQL directly?**
    - **A:** Business logic in `AuditPipeline` and `FastAPI` never touches SQL. Switching to PostgreSQL in production is a single `.env` change (`DATABASE_URL=postgresql+psycopg2://...`).
18. **Q: How would this architecture handle 1,000,000 calls/day (10x scale)?**
    - **A:** Move ingestion behind a load balancer -> push validated call jobs onto **Kafka/RabbitMQ** -> run stateless multi-process Python workers (avoiding the GIL) -> store audits in **PostgreSQL** with read replicas -> cache active policies and `call_id` idempotency keys in **Redis**.
19. **Q: What if the requirement changes to real-time streaming audio safety (flagging mid-call)?**
    - **A:** We would stream ASR transcript chunks over WebSockets to a stateful session buffer, run fast deterministic detectors (`RuleBasedDetector`, `SensitiveInfoDetector`) per utterance with `<5ms` latency, and defer call-level structural checks (`POL-DISC-006`) to call-end.
20. **Q: What if the company wants to add a brand-new detector (e.g., Hugging Face toxicity classifier)?**
    - **A:** Subclass `BaseDetector`, implement `detect(transcript, policies) -> list[RawFinding]`, and register it in `SafetyServiceContainer.build_detectors()`. Zero changes to pipeline, scoring, DB, or API are needed.
21. **Q: What if a policy should apply only to investment calls and not basic balance checks?**
    - **A:** Use `applicability_keywords` in `PolicyRuleCondition`. `BaseDetector._is_policy_applicable()` skips the policy entirely unless those domain keywords appear.
22. **Q: What happens if an optional LLM provider returns invalid JSON or hallucinates a fake `policy_id`?**
    - **A:** `OpenAICompatibleLLMProvider` validates JSON strictly against `LLMAdvisoryResponseSchema` (raising `InvalidDetectorOutputError` on malformed output), and `LLMAdvisoryDetector` discards any finding whose `policy_id` is not in the currently enabled policy map.
23. **Q: Why keep `batch_size` and `max_workers` configurable instead of spawning one thread per transcript?**
    - **A:** Unbounded thread spawning on a 10,000-call upload would exhaust OS memory/threads and cause SQLite lock contention. Chunking + bounded worker pools keep RSS memory flat (`~188 MB` at 10k calls).
24. **Q: How does `retry` work without duplicating records on transient DB glitches?**
    - **A:** `BatchAuditProcessor` retries transient errors with exponential backoff (`base * 2^attempt`), and `AuditRepository.save_audit_result()` checks `call_id` idempotency inside a rollback-safe transaction.
25. **Q: What is the biggest current limitation of your detection engine?**
    - **A:** Relying on regex + character n-gram TF-IDF means subtle multi-turn implicit sarcasm or complex financial reasoning without lexical overlap could be missed unless a local transformer or validated LLM advisory layer is enabled.
26. **Q: Why did you choose `uvicorn` + `SQLite WAL` for the local deliverable?**
    - **A:** `WAL` (Write-Ahead Logging) allows concurrent dashboard reads while batch audits write, giving `~101 calls/s` locally with zero external DB installation.
