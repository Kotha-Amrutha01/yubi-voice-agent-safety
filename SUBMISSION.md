# Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** [PLACEHOLDER]  
**Institution & Roll Identifier:** [VIT-AP | ROLL NUMBER PLACEHOLDER]  
**GitHub Repository Link:** [PLACEHOLDER]  
**Target Commit Hash:** [PLACEHOLDER]  

---

## 1. Problem Definition
Autonomous financial voice agents can leak PII/credentials, make unauthorized loan guarantees, omit regulatory disclosures, falsely claim transaction completion, or give unlicensed investment advice. We built an offline-capable transcript auditing and invariant-verification framework designed for 100,000 daily calls (`~1.16 calls/sec` average; `~6–12 calls/sec` at 5x–10x peaks), independent of telephony infrastructure or paid LLM APIs.

---

## 2. Solution Approach with Use Case
**User Flow:** Compliance teams upload CSV/JSON batches or submit transcripts via FastAPI/Streamlit. Payloads pass schema and `call_id` uniqueness validation, undergo speaker-turn segmentation (`AGENT`, `CUSTOMER`, `SYSTEM`), and evaluate enabled configurable policies across isolated detectors. Findings are deduplicated, PII-masked, risk-scored (`0–100`), persisted to SQLite/PostgreSQL, and exported as masked CSV/JSON reports.

**Trade-offs & Rationale:** We chose a deterministic-first hybrid architecture (rules + Luhn PII detection + procedural compliance + offline TF-IDF similarity) over an LLM-only pipeline, guaranteeing zero API cost, millisecond latency, explainable evidence, and strict invariant enforcement without hallucination risk.

---

## 3. User Interface Design
The Streamlit dashboard delivers six live FastAPI-backed views:
1. **Overview:** Received/audited counts, violations, critical breaches, compliance %, incomplete/failed audits, and safety disclaimers.
2. **Analytics:** Plotly charts for category/severity breakdowns, risk distribution, 4-state status shares, and daily trends.
3. **Transcript Auditing:** CSV/JSON batch upload and single-call auditing with highlighted masked evidence.
4. **Audit History:** Search/filter by `call_id`, date, severity, and category with detector telemetry.
5. **Policy Management:** Runtime enable/disable toggles and policy version visibility.
6. **Reports:** Masked CSV, detailed JSON, batch summaries, and single-call downloads.

---

## 4. System Architecture & Technical Approach
- **Pipeline:** `Validation -> Preprocessing -> Enabled Policy Filtering -> Isolated Detectors -> Aggregation & Masking -> Risk Scoring -> Persistence -> Reporting`.
- **Data Structures & Algorithms:** Pydantic v2 schemas (`TranscriptInput`, `PolicyDefinition`, `AuditResult`), Luhn card validation, regex/context masking, and `scikit-learn` character n-gram (`3–5`) TF-IDF cosine similarity (`OfflineNLPDetector`).
- **Risk Formula:** Sorted impacts $w_i = \text{weight}(s_i)\times c_i$ (`LOW=10`, `MEDIUM=25`, `HIGH=50`, `CRITICAL=80`) yield $\min(100, \max(F, w_1 + 0.35\sum_{i\ge 2}w_i + \min(15, 5\cdot\text{repeats})))$ with critical floor $F=75.0$ so critical breaches are never diluted. This is a heuristic risk index, not a statistical probability.
- **Runtime & DB:** Python 3.11, FastAPI, SQLAlchemy 2.0 (SQLite WAL locally, PostgreSQL via `DATABASE_URL`). Optional `LLMAdvisoryDetector` is disabled by default and capped below critical authority.

---

## 5. Invariants, Concurrency & Edge Conditions
- **Invariants (13 automated tests):** Unique `call_id` constraints, invalid record rejection, critical-finding preservation, 4 explicit states (`NO_VIOLATION_DETECTED`, `VIOLATION_DETECTED`, `AUDIT_INCOMPLETE`, `AUDIT_FAILED`) where detector errors are never treated as safe, idempotency, mandatory PII masking, disabled-policy skipping, `[0,100]` risk bounds, detector/LLM output validation, safety disclaimers, and version stamping.
- **Concurrency:** `BatchAuditProcessor` uses chunked `batch_size`, bounded `ThreadPoolExecutor`, exponential-backoff retries, and `call_id` idempotency.
- **Edge & Adversarial:** Handles empty/140k-char transcripts, malformed JSON, detector crashes/timeouts, missing API keys, negations, speaker attribution, obfuscation, and misspellings (`Precision=1.00`, `Recall=0.95`, `F1=0.9744` on 32 labeled cases: `TP=19, FP=0, TN=12, FN=1`).

---

## 6. Empirical Benchmarks & Performance Metrics
Measured on Windows 10 (`Python 3.11.9`, 12 logical CPUs, 7.68 GB RAM):
- **In-Process Pipeline (100 / 1,000 / 10,000 calls):**
  - Sequential (`1` worker): `343.21` / `307.40` / `282.15 calls/sec` (`3.54 ms` avg, `4.83 ms` P95, `5.55 ms` P99 at 10k; RSS `~188 MB`; `0%` errors).
  - Bounded Concurrent (`4` workers): `312.47` / `298.22` / `251.91 calls/sec` (`15.68 ms` avg, `23.99 ms` P95, `28.87 ms` P99 at 10k; `0%` errors).
- **End-to-End SQLite WAL Persistence (100 / 1,000 calls):** `94.17 calls/sec` (`1.062 s`) and `101.35 calls/sec` (`9.867 s`).

---

## 7. Trade-Off Analysis & Scalability Limits
- **Space vs. Speed & GIL:** Caching a read-only TF-IDF index boosted throughput from `~193` to `~282–343 calls/sec`. Due to Python's GIL, 4 threads (`251.91/s`) slightly trailed 1 thread (`282.15/s`) on CPU-bound detection.
- **10x Bottlenecks & Remediation:** Single-node SQLite write serialization (`~101/s`) and single-process GIL limit scale-out. Production architecture replaces SQLite with **PostgreSQL**, decouples FastAPI from multi-process workers via **Kafka/RabbitMQ**, caches policies/idempotency in **Redis**, and horizontally scales behind a load balancer.

---

## 8. AI Assistance Audit Log
**Tools:** Antigravity AI Coding Assistant for scaffolding, detector/API/test implementation, and debugging.  
**Real Bugs Diagnosed & Fixed:**
1. *Negation boundary (`src/detectors/base.py`):* `_is_negated()` sliced before `match_start`, missing `"cannot guarantee"` when `"guarantee"` started the match; fixed by scanning to `match_end`.
2. *Thread race (`src/detectors/offline_nlp.py`):* Shared `self._vectorizer` raised `NotFittedError` under 4-thread stress; fixed using a lock-protected read-only TF-IDF index + neutral corpus (`0%` concurrent errors, `F1=0.9744`).
3. *DB error wrapping & phone regex (`repository.py`, `masking.py`):* Wrapped session acquisition in `DatabaseOperationError` and supported 5+5 Indian mobile digits (`\d{4,5}`).
