"""Application service container wiring repository, policy manager, detectors, and pipeline."""

from pathlib import Path

from src.audit.batch_processor import BatchAuditProcessor
from src.audit.pipeline import AuditPipeline
from src.core.config import Settings, get_settings
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, get_session_factory, init_db
from src.detectors.base import BaseDetector
from src.detectors.llm_advisory import LLMAdvisoryDetector, OpenAICompatibleLLMProvider
from src.detectors.offline_nlp import OfflineNLPDetector
from src.detectors.policy_compliance import PolicyComplianceDetector
from src.detectors.rule_based import RuleBasedDetector
from src.detectors.sensitive_info import SensitiveInfoDetector
from src.policies.manager import PolicyManager


class SafetyServiceContainer:
    """Manages shared backend dependencies and constructs per-audit pipelines."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.engine = create_db_engine(self.settings.database_url)
        init_db(self.engine)
        self.session_factory = get_session_factory(self.engine)
        self.repository = AuditRepository(self.session_factory)

        # Seed default policies from file on first initialization.
        policies_path = Path(self.settings.policies_file)
        if policies_path.exists():
            default_manager = PolicyManager.from_file(policies_path)
            self.repository.sync_policies_from_manager(default_manager)

    def build_detectors(self) -> list[BaseDetector]:
        detectors: list[BaseDetector] = [
            RuleBasedDetector(),
            SensitiveInfoDetector(),
            PolicyComplianceDetector(),
        ]
        if self.settings.enable_nlp_detector:
            detectors.append(
                OfflineNLPDetector(similarity_threshold=self.settings.nlp_similarity_threshold)
            )

        llm_provider = None
        if self.settings.enable_llm_detector and self.settings.llm_api_key:
            llm_provider = OpenAICompatibleLLMProvider(
                api_key=self.settings.llm_api_key,
                model=self.settings.llm_model,
                base_url=self.settings.llm_base_url or "https://api.openai.com/v1",
                timeout_seconds=self.settings.llm_timeout_seconds,
            )

        detectors.append(
            LLMAdvisoryDetector(
                enabled=self.settings.enable_llm_detector,
                provider=llm_provider,
            )
        )
        return detectors

    def build_pipeline(self) -> AuditPipeline:
        policy_manager = self.repository.load_policy_manager()
        return AuditPipeline(
            policy_manager=policy_manager,
            detectors=self.build_detectors(),
            detector_timeout_seconds=self.settings.detector_timeout_seconds,
        )

    def build_batch_processor(self) -> BatchAuditProcessor:
        return BatchAuditProcessor(
            pipeline=self.build_pipeline(),
            repository=self.repository,
            batch_size=self.settings.batch_size,
            max_workers=self.settings.max_workers,
            max_retries=self.settings.max_retries,
        )
