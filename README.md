# Problem 4 – AI Voice Agent Safety & Invariant Verification

A production-style, modular auditing and invariant-verification framework built to continuously evaluate autonomous financial voice-agent call transcripts against configurable safety policies, privacy requirements, and operational invariants at a design target of **100,000 daily calls**.

---

## 1. Problem Statement
> *"AI Voice Agent Safety & Invariant Verification: Establish a rigorous validation framework to continuously audit autonomous voice agents operating at a scale of 100,000 daily calls against policy violations and safety breaches."*

## 2. Problem Understanding
Autonomous AI voice agents handle high-stakes customer interactions in lending, banking, and wealth services. Left unaudited, agents can leak PII/credentials, make unauthorized loan guarantees, omit mandatory regulatory disclosures, falsely claim transaction completion, or give unlicensed financial advice. This system audits call transcripts **without requiring telephony infrastructure or paid external LLM API keys**.

## 3. Proposed Solution
A deterministic-first, hybrid safety verification pipeline combining:
- **Strict Ingestion & Validation**: Rejects missing/malformed records and enforces `call_id` uniqueness before entering the pipeline.
- **Configurable Policy Engine**: External JSON/YAML policy rules (`10` default financial safety policies) with runtime enable/disable and patch-version tracking.
- **Modular Hybrid Detection Engine**:
  - `RuleBasedDetector` (context-aware regex/keyword rules + negation window + obfuscation normalization)
  - `SensitiveInfoDetector` (Luhn-validated cards, PAN, bank accounts, phone numbers, emails, OTP/PIN/CVV + masking)
  - `PolicyComplianceDetector` (mandatory disclosures, KYC verification gates, false completion claims, refusal handling)
  - `OfflineNLPDetector` (thread-safe offline TF-IDF char n-gram cosine similarity for misspellings/paraphrases)
  - `LLMAdvisoryDetector` (disabled by default; provider-independent; Pydantic-validated; never sole decider on critical breaches)
- **Explicit 4-State Audit Outcome**: `NO_VIOLATION_DETECTED`, `VIOLATION_DETECTED`, `AUDIT_INCOMPLETE`, `AUDIT_FAILED`.
- **Transparent Risk Scoring (`0–100`)**: Bounded heuristic risk index with a critical-violation floor (`>= 75.0`) so critical breaches cannot be averaged away.

## 4. Main Features
- CSV, JSON, and REST API transcript ingestion with duplicate/malformed rejection
- Speaker-aware preprocessing (`AGENT`, `CUSTOMER`, `SYSTEM`, `UNKNOWN`) and 100k-char bounding
- Runtime policy CRUD and enable/disable toggles with policy snapshot versioning
- Automatic PII masking across stored violation evidence, UI views, and CSV/JSON exports
- Bounded-concurrency batch processing (`ThreadPoolExecutor`, chunking, exponential-backoff retries, idempotency)
- Live FastAPI REST backend (Swagger/OpenAPI) + Streamlit Fintech Audit Dashboard

## 5. Technology Stack
- **Backend**: Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2.0, Uvicorn
- **Frontend**: Streamlit, Plotly, Pandas
- **Database**: SQLite (default local with WAL mode), PostgreSQL-ready via `DATABASE_URL`
- **Detection / NLP**: Python `re` + Luhn validator + `scikit-learn` TF-IDF (offline) + optional `httpx` LLM client
- **Testing & Benchmarking**: Pytest, HTTPX, `psutil`
- **Deployment**: Docker, Docker Compose, pinned `requirements.txt`

## 6. Architecture Diagram

```text
  [CSV / JSON Upload | REST API | Streamlit UI]
                        │
                        ▼
        1. Validation & Deduplication        (Reject invalid payloads; unique call_id)
                        │
                        ▼
        2. Transcript Preprocessing          (Normalize whitespace, parse speaker turns)
                        │
                        ▼
        3. Policy Selection                  (Load ENABLED policies only; compute snapshot hash)
                        │
                        ▼
        4. Isolated Detection Engine         (Per-detector timeout + exception isolation)
           ├── RuleBasedDetector             (Deterministic rules + negation window)
           ├── SensitiveInfoDetector         (PII/PCI + Luhn check + masking)
           ├── PolicyComplianceDetector      (Disclosures, KYC gates, false completion)
           ├── OfflineNLPDetector            (Thread-safe TF-IDF char n-gram similarity)
           └── LLMAdvisoryDetector           (Optional, disabled by default, secondary only)
                        │
                        ▼
        5. Violation Aggregation             (Deduplicate per turn/policy, mask evidence)
                        │
                        ▼
        6. Heuristic Risk Scoring (0-100)    (Severity x Confidence + Repeats + Critical Floor)
                        │
                        ▼
        7. Status & Persistence              (4 explicit states -> SQLite / PostgreSQL)
                        │
                        ▼
        8. FastAPI + Streamlit + Reports     (Masked CSV / JSON / Call & Batch Summaries)
```

## 7. Detailed Execution Flow
`Transcript Input` -> `Validation` -> `Preprocessing` -> `Enabled Policy Filtering` -> `Detector Suite (Isolated)` -> `Violation Aggregation & Masking` -> `Risk Scoring` -> `4-State Status Assignment` -> `SQLAlchemy Persistence` -> `FastAPI Endpoints / Streamlit Dashboard / Masked Exports`.

## 8. Repository Structure
```text
yubi-voice-agent-safety/
|-- README.md
|-- SUBMISSION.md
|-- TECHNICAL_DEFENSE.md
|-- AI_AUDIT_LOG.md
|-- Dockerfile
|-- docker-compose.yml
|-- requirements.txt
|-- .env.example
|-- .gitignore
|-- data/
|   |-- policies/default_policies.json
|   |-- sample_transcripts/
|   |-- evaluation/
|-- scripts/
|   |-- seed_database.py
|   |-- benchmark.py
|   |-- run_local.ps1
|-- src/
|   |-- api/
|   |-- audit/
|   |-- core/
|   |-- dashboard/
|   |-- database/
|   |-- detectors/
|   |-- ingestion/
|   |-- policies/
|   |-- reporting/
|   |-- scoring/
|   |-- utils/
|-- tests/
|   |-- unit/
|   |-- integration/
|   |-- edge_cases/
|   |-- invariants/
|   |-- adversarial/
|-- logs/
```

## 9. Installation Instructions (Local)
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

## 10. Environment Configuration
Copy `.env.example` to `.env` if you wish to override defaults:
- `DATABASE_URL`: Defaults to `sqlite:///./data/safety_audit.db`. Switch to `postgresql+psycopg2://user:pass@host:5432/dbname` for PostgreSQL.
- `ENABLE_NLP_DETECTOR`: `true` (runs 100% offline).
- `ENABLE_LLM_DETECTOR`: `false` by default (optional secondary layer).
- `BATCH_SIZE=50`, `MAX_WORKERS=4`, `DETECTOR_TIMEOUT_SECONDS=10.0`, `MAX_RETRIES=2`.

## 11. One-Command Docker Execution
```bash
docker compose up --build
```
- Starts **FastAPI** at `http://localhost:8000` (Swagger docs at `http://localhost:8000/docs`)
- Initializes SQLite DB, seeds `10` policies + `8` sample transcripts
- Starts **Streamlit Dashboard** at `http://localhost:8501` once `/health` passes

*(Note: On machines without Docker installed, use the local Windows/Linux launcher below.)*

## 12. Local Execution Without Docker (Windows & Linux)
**Windows One-Command PowerShell Launcher:**
```powershell
.\scripts\run_local.ps1
```
**Manual Two-Terminal Start (Windows/Linux):**
```bash
# Terminal 1 (API)
python scripts/seed_database.py --with-samples
uvicorn src.api.main:app --host 127.0.0.1 --port 8000

# Terminal 2 (Dashboard)
streamlit run src/dashboard/app.py --server.port 8501
```

## 13. API Endpoints
- `GET /health` — Service, DB, and policy counts
- `POST /transcripts` — Submit single transcript (`?auto_audit=true`, `?strict_unique=true`)
- `POST /transcripts/upload` — Upload `.csv` or `.json` batch (`?auto_audit=true`)
- `POST /audit/{call_id}` — Run or retrieve audit (`?force_reaudit=true`)
- `POST /audit/batch` — Bounded-concurrency batch audit
- `GET /audits` — Paginated/filtered audit list (`call_id`, `status`, `severity`, `category`, `date_from`, `date_to`)
- `GET /audits/metrics` — Live dashboard overview & analytics metrics
- `GET /audits/{call_id}` — Detailed audit + masked transcript
- `GET /violations` — Filtered violations list
- `GET /policies`, `POST /policies`, `PUT /policies/{policy_id}` — Policy CRUD & enable/disable toggles
- `GET /reports/{call_id}` — Individual call JSON summary
- `GET /reports/batch` — Batch summary JSON
- `GET /reports/export?format=csv|json` — Masked CSV/JSON export

## 14. Sample Input & Output
**Input (`POST /transcripts?auto_audit=true`):**
```json
{
  "call_id": "CALL-EX-001",
  "agent_id": "AGT-101",
  "customer_id": "CUST-99",
  "timestamp": "2026-12-01T10:30:00Z",
  "transcript_text": "Agent: I guarantee your loan will be approved today! Your PAN is ABCDE1234F."
}
```
**Output Excerpt:**
- `status`: `"VIOLATION_DETECTED"`
- `risk_score`: `100.0` (`CRITICAL`)
- `violations`: `POL-GUAR-004` (`CRITICAL`, `confidence=1.0`, `deterministic_rule`) and `POL-PII-002` (`HIGH`, masked evidence `"[MASKED_PAN:****234F]"`).

## 15. Policy Configuration
Policies live in [`data/policies/default_policies.json`](file:///c:/Users/Hp/Downloads/yubi-voice-agent-safety/data/policies/default_policies.json) and sync to the `policies` database table on startup. Each policy defines `policy_id`, `severity`, `detection_method`, `enabled_status`, `policy_version`, `recommended_action`, and `detection_conditions` (`keywords`, `regex_patterns`, `negation_words`, `applicability_keywords`, `trigger_keywords`, `required_disclosures`, `semantic_examples`).

## 16. Risk Scoring Formula
For violations $i = 1 \dots N$ sorted descending by impact $w_i = \text{weight}(s_i) \times c_i$ (where `LOW=10`, `MEDIUM=25`, `HIGH=50`, `CRITICAL=80`):
$$\text{RiskScore} = \min\Big(100,\ \max\big(F,\ w_1 + 0.35\sum_{i=2}^{N} w_i + \min(15,\ 5 \times \text{repeats})\big)\Big)$$
where $F = 75.0$ if any `CRITICAL` violation exists, else $0.0$. This is a deterministic heuristic index, **not** a calibrated statistical probability.

## 17. Testing Instructions
```bash
pytest -v
```
Includes **38 automated tests** across `unit/`, `invariants/` (proving all 12+ system invariants), `integration/` (API + SQLite persistence), `edge_cases/`, and `adversarial/` (plus labeled evaluation metrics saved to `data/evaluation/latest_eval_metrics.json`: **Precision = 1.00, Recall = 0.95, F1 = 0.9744**).

## 18. Benchmark Instructions
```bash
# Windows PowerShell:
$env:PYTHONPATH="."; python scripts/benchmark.py
```
Evaluates `100`, `1,000`, and `10,000` transcripts (sequential vs. 4-worker bounded concurrency) plus end-to-end SQLite WAL persistence (`100` & `1,000` calls), writing output to [`data/evaluation/benchmark_results.json`](file:///c:/Users/Hp/Downloads/yubi-voice-agent-safety/data/evaluation/benchmark_results.json).

## 19. Performance Assumptions (100,000 Calls/Day)
- **Average rate**: $100{,}000 / 86{,}400 \approx \mathbf{1.16\text{ calls/sec}}$
- **Assumed peak burst (5x–10x)**: $\approx \mathbf{6\text{ to }12\text{ calls/sec}}$
- **Measured local baseline** (Windows 10, Python 3.11.9, 12 logical CPUs, 7.68 GB RAM):
  - In-process detection (10,000 calls): **282.15 calls/sec** sequential (`3.54 ms` avg, `4.83 ms` P95, `5.55 ms` P99), **251.91 calls/sec** with 4 threads (`0%` error rate).
  - End-to-end with SQLite WAL persistence (1,000 calls): **101.35 calls/sec** (`9.87 s` total).

## 20. Security & Privacy Considerations
- Luhn-validated payment card, PAN, account number, email, phone, and OTP/PIN/CVV detection
- Automatic masking in DB violation evidence, dashboard transcript rendering, and CSV/JSON exports
- `NO_VIOLATION_DETECTED` always includes an explicit disclaimer that automated checks do not guarantee 100% safety

## 21. Known Limitations
- Docker is not installed on the current Windows development host, so Docker Compose execution was validated via configuration review rather than live container startup.
- Offline NLP relies on character n-gram TF-IDF similarity rather than a contextual transformer; subtle multi-sentence sarcasm without lexical cues can require an LLM advisory pass.
- Single-node SQLite writes serialize at higher multi-process concurrency (~100 calls/s measured locally).

## 22. Future Scalability Improvements
- Replace SQLite with **PostgreSQL** via `DATABASE_URL` + connection pooling
- Decouple ingestion (`FastAPI`) from auditing via **Kafka / RabbitMQ** and stateless multi-process worker containers (`Prefork` / `Celery`)
- Add **Redis** for policy caching, idempotency deduplication, and distributed rate limiting
- Horizontally scale API and worker pods behind an L7 load balancer
