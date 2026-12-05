"""Application settings loaded from environment variables or .env."""

from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Central configuration for the safety verification framework."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Yubi Voice Agent Safety Auditor"
    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = f"sqlite:///{(BASE_DIR / 'data' / 'safety_audit.db').as_posix()}"
    policies_file: str = str(BASE_DIR / "data" / "policies" / "default_policies.json")

    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_base_url: str = "http://localhost:8000"
    dashboard_port: int = 8501

    batch_size: int = Field(default=50, ge=1, le=5000)
    max_workers: int = Field(default=4, ge=1, le=32)
    detector_timeout_seconds: float = Field(default=10.0, gt=0.1, le=120.0)
    max_retries: int = Field(default=2, ge=0, le=5)

    enable_nlp_detector: bool = True
    nlp_similarity_threshold: float = Field(default=0.38, ge=0.0, le=1.0)

    enable_llm_detector: bool = False
    llm_provider: str = "none"
    llm_api_key: str = ""
    llm_model: str = ""
    llm_base_url: str = ""
    llm_timeout_seconds: float = Field(default=15.0, gt=0.5, le=120.0)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
