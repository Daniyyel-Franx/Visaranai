"""Central configuration for the Visaranai cyber-range prototype.

All values can be overridden through environment variables (`VISARANAI_*`
preferred, with backward-compatible support for unprefixed and legacy
`RAKSHAK_*` variables; see README.md). Nothing here reaches outside the
local machine except OLLAMA_BASE_URL, which must always point at a locally
running Ollama instance.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent          # backend/app
BACKEND_DIR = BASE_DIR.parent                        # backend
REPO_DIR = BACKEND_DIR.parent                        # repo root
DATA_DIR = BASE_DIR / "data"
POLICY_DIR = BASE_DIR / "policy"
KNOWLEDGE_DIR = REPO_DIR / "knowledge"


def _env_aliases(field_name: str) -> AliasChoices:
    """Resolve `VISARANAI_*` first, then unprefixed, then legacy `RAKSHAK_*`."""
    upper = field_name.upper()
    return AliasChoices(
        f"VISARANAI_{upper}",
        upper,
        f"RAKSHAK_{upper}",
        field_name,
    )


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(REPO_DIR / ".env", BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- App ---
    app_name: str = Field(
        default="Visaranai: Mission-Aware Cyber Defence SOC",
        validation_alias=_env_aliases("app_name"),
    )
    app_env: str = Field(default="development", validation_alias=_env_aliases("app_env"))
    ocsf_schema_version: str = Field(
        default="1.3.0",  # documented target, OCSF-compatible (not certified)
        validation_alias=_env_aliases("ocsf_schema_version"),
    )

    # --- Database ---
    database_url: str = Field(
        default=f"sqlite:///{BACKEND_DIR / 'visaranai.db'}",
        validation_alias=_env_aliases("database_url"),
    )

    # --- Ollama (local only) ---
    enable_llm_analysis: bool = Field(
        default=False,   # Part 1 defaults to False (deterministic only)
        validation_alias=_env_aliases("enable_llm_analysis"),
    )
    ollama_base_url: str = Field(
        default="http://127.0.0.1:11434",
        validation_alias=_env_aliases("ollama_base_url"),
    )
    ollama_model: str = Field(
        default="qwen2.5:7b-instruct",
        validation_alias=_env_aliases("ollama_model"),
    )
    ollama_timeout_seconds: int = Field(
        default=60,
        validation_alias=_env_aliases("ollama_timeout_seconds"),
    )

    # --- Vector search / RAG ---
    embedding_model_path: str = Field(
        default="",      # empty => keyword fallback
        validation_alias=_env_aliases("embedding_model_path"),
    )
    faiss_index_path: str = Field(
        default=str(BACKEND_DIR / "faiss.index"),
        validation_alias=_env_aliases("faiss_index_path"),
    )

    # --- Analytics ---
    use_isolation_forest: bool = Field(
        default=False,  # deterministic feature score is the default
        validation_alias=_env_aliases("use_isolation_forest"),
    )
    anomaly_incident_threshold: float = Field(
        default=0.55,
        validation_alias=_env_aliases("anomaly_incident_threshold"),
    )

    # --- Server ---
    cors_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        validation_alias=_env_aliases("cors_origins"),
    )

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
