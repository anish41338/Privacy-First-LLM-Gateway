"""
Centralized configuration using pydantic-settings.
Loads from .env file and environment variables.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class EnsembleMethod(str, Enum):
    MAJORITY_VOTE = "majority_vote"
    WEIGHTED_VOTE = "weighted_vote"
    ANY = "any"


class LLMProvider(str, Enum):
    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class Settings(BaseSettings):
    """Application settings loaded from environment variables / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # --- Server ---
    gateway_host: str = "0.0.0.0"
    gateway_port: int = 8000
    log_level: str = "INFO"

    # --- LLM Providers ---
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    default_provider: LLMProvider = LLMProvider.OPENAI
    openai_base_url: str = "https://api.openai.com/v1"
    anthropic_base_url: str = "https://api.anthropic.com/v1"

    # --- Token Vault ---
    token_ttl_seconds: int = 3600

    # --- Detection ---
    default_confidence_threshold: float = 0.7
    ensemble_method: EnsembleMethod = EnsembleMethod.WEIGHTED_VOTE

    # --- Audit ---
    audit_db_path: str = "./data/audit.db"

    # --- Policy ---
    policy_config_path: str = "./configs/default_policy.yaml"

    @property
    def audit_db_dir(self) -> Path:
        path = Path(self.audit_db_path).parent
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    """Cached singleton for app settings."""
    return Settings()
