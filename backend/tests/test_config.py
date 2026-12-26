"""Unit tests for fail-closed TraceVaultSettings validation."""

from __future__ import annotations

from datetime import datetime

import pytest
from pydantic import SecretStr, ValidationError

from tracevault.config.settings import (
    AppEnv,
    ExecutionMode,
    LLMProvider,
    MockGatewayMode,
    TraceVaultSettings,
)


def test_default_settings_are_hermetic_and_zero_spend() -> None:
    settings = TraceVaultSettings(_env_file=None)
    assert settings.tracevault_execution_mode == ExecutionMode.CASSETTE
    assert settings.llm_provider == LLMProvider.MOCK
    assert settings.llm_allow_billable_runs is False
    assert settings.llm_stream is False
    assert settings.llm_temperature == 0.0
    assert settings.mock_gateway_mode == MockGatewayMode.REPLAY_STRICT
    assert settings.mock_gateway_fail_on_miss is True
    assert settings.cassette_redaction_enabled is True
    assert settings.otel_tracing_enabled is False
    assert settings.langsmith_tracing is False


def test_billable_provider_blocked_without_explicit_opt_in() -> None:
    with pytest.raises(ValidationError, match="LLM_ALLOW_BILLABLE_RUNS=true"):
        TraceVaultSettings(
            _env_file=None,
            llm_provider=LLMProvider.OPENAI,
            openai_api_key=SecretStr("sk-test-placeholder-12345678901234567890"),
        )


def test_billable_provider_requires_api_key_even_when_opted_in() -> None:
    with pytest.raises(ValidationError, match="OPENAI_API_KEY"):
        TraceVaultSettings(
            _env_file=None,
            llm_provider=LLMProvider.OPENAI,
            llm_allow_billable_runs=True,
            openai_api_key=None,
        )


def test_stream_true_rejected() -> None:
    with pytest.raises(ValidationError, match="LLM_STREAM"):
        TraceVaultSettings(
            _env_file=None,
            llm_stream=True,
        )


def test_production_forbids_wildcard_cors_and_disabled_redaction() -> None:
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        TraceVaultSettings(
            _env_file=None,
            app_env=AppEnv.PRODUCTION,
            cors_allowed_origins="*",
        )
    with pytest.raises(ValidationError, match="CASSETTE_REDACTION_ENABLED"):
        TraceVaultSettings(
            _env_file=None,
            app_env=AppEnv.PRODUCTION,
            cassette_redaction_enabled=False,
        )


def test_naive_virtual_clock_start_rejected() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        TraceVaultSettings(
            _env_file=None,
            tracevault_virtual_clock_start=datetime(2026, 1, 1, 0, 0, 0),  # noqa: DTZ001
        )


def test_empty_strings_normalize_to_none_and_secrets_are_masked() -> None:
    settings = TraceVaultSettings.model_validate(
        {
            "database_url": "postgresql+asyncpg://user:supersecret@127.0.0.1:5432/tracevault",
            "openai_api_key": "   ",
            "openai_default_model": "",
        }
    )
    assert settings.openai_api_key is None
    assert settings.openai_default_model is None
    assert "supersecret" not in repr(settings)
