"""Configuration defaults and safety-gate tests."""

from pathlib import Path

import pytest

from sas_ram_mcp.config import Settings

ENV_KEYS = (
    "SAS_RAM_BASE_URL",
    "SAS_RAM_VERIFY_SSL",
    "SAS_RAM_CA_BUNDLE",
    "SAS_RAM_REQUEST_TIMEOUT",
    "SAS_RAM_QUERY_TIMEOUT",
    "SAS_RAM_ACCESS_TOKEN",
    "SAS_RAM_MCP_ENABLE_WRITE",
    "SAS_RAM_MCP_ENABLE_DESTRUCTIVE",
)


def _clear_ram_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_configuration_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default settings are read-only, non-destructive, and verify TLS."""
    _clear_ram_env(monkeypatch)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]

    assert settings.base_url is None
    assert settings.verify_ssl is True
    assert settings.ca_bundle is None
    assert settings.request_timeout == 30.0
    assert settings.query_timeout == 120.0
    assert settings.access_token is None
    assert settings.ssl_verify_target() is True


def test_write_and_destructive_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Write and destructive capabilities must default to False."""
    _clear_ram_env(monkeypatch)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]

    assert settings.enable_write is False
    assert settings.enable_destructive is False


def test_env_var_loading_and_normalization(monkeypatch: pytest.MonkeyPatch) -> None:
    """Environment variables populate Settings and normalize trailing slashes."""
    _clear_ram_env(monkeypatch)
    monkeypatch.setenv(
        "SAS_RAM_BASE_URL", "https://ram.example.com/SASRetrievalAgentManager/api/v1/"
    )
    monkeypatch.setenv("SAS_RAM_CA_BUNDLE", "/etc/ssl/certs/ca.pem")
    monkeypatch.setenv("SAS_RAM_REQUEST_TIMEOUT", "45.5")
    monkeypatch.setenv("SAS_RAM_QUERY_TIMEOUT", "180.0")
    monkeypatch.setenv("SAS_RAM_ACCESS_TOKEN", "ephemeral-token-value")
    monkeypatch.setenv("SAS_RAM_MCP_ENABLE_WRITE", "false")
    monkeypatch.setenv("SAS_RAM_MCP_ENABLE_DESTRUCTIVE", "false")

    settings = Settings(_env_file=None)  # type: ignore[call-arg]

    assert settings.base_url == "https://ram.example.com/SASRetrievalAgentManager/api/v1"
    assert settings.ca_bundle == Path("/etc/ssl/certs/ca.pem")
    assert settings.ssl_verify_target() == "/etc/ssl/certs/ca.pem"
    assert settings.request_timeout == 45.5
    assert settings.query_timeout == 180.0
    assert settings.enable_write is False
    assert settings.enable_destructive is False
    assert "ephemeral-token-value" not in repr(settings)
