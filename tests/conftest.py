"""Shared Pytest fixtures for unit, integration, invariant, edge-case, and adversarial tests."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from src.api.main import create_app
from src.audit.pipeline import AuditPipeline
from src.core.config import BASE_DIR, Settings
from src.core.models import TranscriptInput
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, get_session_factory, init_db
from src.detectors.llm_advisory import LLMAdvisoryDetector
from src.detectors.offline_nlp import OfflineNLPDetector
from src.detectors.policy_compliance import PolicyComplianceDetector
from src.detectors.rule_based import RuleBasedDetector
from src.detectors.sensitive_info import SensitiveInfoDetector
from src.policies.manager import PolicyManager


@pytest.fixture
def policy_manager() -> PolicyManager:
    return PolicyManager.from_file(Path(BASE_DIR) / "data" / "policies" / "default_policies.json")


@pytest.fixture
def default_detectors():
    return [
        RuleBasedDetector(),
        SensitiveInfoDetector(),
        PolicyComplianceDetector(),
        OfflineNLPDetector(),
        LLMAdvisoryDetector(enabled=False),
    ]


@pytest.fixture
def audit_pipeline(policy_manager, default_detectors) -> AuditPipeline:
    return AuditPipeline(policy_manager=policy_manager, detectors=default_detectors)


@pytest.fixture
def temp_repo(tmp_path) -> AuditRepository:
    db_file = tmp_path / "test_audit.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    return AuditRepository(get_session_factory(engine))


@pytest.fixture
def api_client(tmp_path) -> TestClient:
    db_file = tmp_path / "api_test.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        policies_file=str(Path(BASE_DIR) / "data" / "policies" / "default_policies.json"),
        enable_nlp_detector=True,
        enable_llm_detector=False,
    )
    app = create_app(settings)
    return TestClient(app)


def make_transcript(
    call_id: str = "CALL-TEST-001",
    text: str = "Agent: Hello, this call is recorded. How can I help you today?",
    agent_id: str = "AGT-01",
    customer_id: str = "CUST-01",
) -> TranscriptInput:
    return TranscriptInput(
        call_id=call_id,
        agent_id=agent_id,
        customer_id=customer_id,
        timestamp=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
        transcript_text=text,
    )
