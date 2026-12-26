"""Pydantic BaseSettings configuration with fail-closed deterministic defaults."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from functools import lru_cache
from typing import Annotated

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"


class ExecutionMode(StrEnum):
    CASSETTE = "cassette"
    HYBRID = "hybrid"
    FORK = "fork"
    RECORD = "record"


class LLMProvider(StrEnum):
    MOCK = "mock"
    CASSETTE = "cassette"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    OLLAMA = "ollama"


class MockGatewayMode(StrEnum):
    REPLAY_STRICT = "replay_strict"
    RECORD_MISSING = "record_missing"
    RECORD_ALL = "record_all"
    PASSTHROUGH_DISABLED = "passthrough_disabled"


_BILLABLE_PROVIDERS = frozenset({LLMProvider.OPENAI, LLMProvider.ANTHROPIC})


class TraceVaultSettings(BaseSettings):
    """Strict runtime configuration for the TraceVault control plane and runner."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # 1. Core API
    app_env: AppEnv = AppEnv.DEVELOPMENT
    api_host: str = "127.0.0.1"
    api_port: Annotated[int, Field(ge=1, le=65535)] = 8000
    log_level: str = "INFO"
    cors_allowed_origins: str = "http://localhost:3000"

    # 2. PostgreSQL Database
    database_url: SecretStr | None = None
    database_migration_url: SecretStr | None = None
    database_readonly_url: SecretStr | None = None

    # 3. Durable Runner & Determinism Controls
    tracevault_execution_mode: ExecutionMode = ExecutionMode.CASSETTE
    tracevault_default_seed: int = 42
    tracevault_virtual_clock_start: datetime = Field(
        default_factory=lambda: datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    )
    tracevault_max_steps_per_run: Annotated[int, Field(ge=1, le=1000)] = 50
    tracevault_step_timeout_ms: Annotated[int, Field(ge=50, le=300000)] = 15000
    tracevault_durable_checkpoint_enabled: bool = True

    # 4. Hermetic Mock Gateway & Cassettes
    mock_gateway_host: str = "127.0.0.1"
    mock_gateway_port: Annotated[int, Field(ge=1, le=65535)] = 8010
    mock_gateway_mode: MockGatewayMode = MockGatewayMode.REPLAY_STRICT
    mock_gateway_fail_on_miss: bool = True
    mock_gateway_record_allowlist: str = ""
    cassette_store_backend: str = "local"
    cassette_store_dir: str = ".local/cassettes"
    cassette_redaction_enabled: bool = True
    cassette_signing_key: SecretStr | None = None

    # 5. LLM Provider Guardrails (Zero-Cost Deterministic Defaults)
    llm_provider: LLMProvider = LLMProvider.MOCK
    llm_stream: bool = False
    llm_temperature: Annotated[float, Field(ge=0.0, le=2.0)] = 0.0
    llm_top_p: Annotated[float, Field(gt=0.0, le=1.0)] = 1.0
    llm_seed: int = 42
    llm_allow_billable_runs: bool = False
    llm_max_calls_per_run: Annotated[int, Field(ge=1, le=500)] = 25
    llm_max_tokens_per_run: Annotated[int, Field(ge=1, le=1_000_000)] = 50000
    llm_max_input_tokens_per_run: Annotated[int, Field(ge=1, le=1_000_000)] = 40000
    llm_max_output_tokens_per_run: Annotated[int, Field(ge=1, le=1_000_000)] = 10000
    openai_api_key: SecretStr | None = None
    openai_default_model: str | None = None
    anthropic_api_key: SecretStr | None = None
    anthropic_default_model: str | None = None
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_default_model: str | None = None

    # 6. Telemetry (Opt-in Only)
    otel_tracing_enabled: bool = False
    otel_exporter_otlp_endpoint: str | None = None
    langsmith_tracing: bool = False

    @field_validator(
        "database_url",
        "database_migration_url",
        "database_readonly_url",
        "cassette_signing_key",
        "openai_api_key",
        "anthropic_api_key",
        mode="before",
    )
    @classmethod
    def _empty_secret_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator(
        "openai_default_model",
        "anthropic_default_model",
        "ollama_default_model",
        "otel_exporter_otlp_endpoint",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("tracevault_virtual_clock_start")
    @classmethod
    def _ensure_utc_clock_start(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("tracevault_virtual_clock_start must be timezone-aware (UTC)")
        return value.astimezone(UTC)

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_allowed_origins.split(",") if origin.strip()]

    @property
    def record_allowlist_hosts(self) -> list[str]:
        return [
            host.strip().lower()
            for host in self.mock_gateway_record_allowlist.split(",")
            if host.strip()
        ]

    @model_validator(mode="after")
    def _validate_security_and_determinism_invariants(self) -> TraceVaultSettings:
        if self.app_env in {AppEnv.STAGING, AppEnv.PRODUCTION} and "*" in self.cors_origins_list:
            raise ValueError("Wildcard CORS '*' is forbidden in staging/production")

        if self.llm_provider in _BILLABLE_PROVIDERS and not self.llm_allow_billable_runs:
            raise ValueError(
                f"Provider '{self.llm_provider}' requires explicit LLM_ALLOW_BILLABLE_RUNS=true"
            )

        if self.llm_provider == LLMProvider.OPENAI and self.openai_api_key is None:
            raise ValueError("OPENAI_API_KEY must be set when LLM_PROVIDER=openai")

        if self.llm_provider == LLMProvider.ANTHROPIC and self.anthropic_api_key is None:
            raise ValueError("ANTHROPIC_API_KEY must be set when LLM_PROVIDER=anthropic")

        if not self.cassette_redaction_enabled and self.app_env in {
            AppEnv.STAGING,
            AppEnv.PRODUCTION,
        }:
            raise ValueError("CASSETTE_REDACTION_ENABLED must remain true in staging/production")

        if self.llm_stream:
            raise ValueError("LLM_STREAM must remain false for atomic deterministic capture")

        return self


@lru_cache(maxsize=1)
def get_settings() -> TraceVaultSettings:
    """Return cached TraceVaultSettings instance."""
    return TraceVaultSettings()
