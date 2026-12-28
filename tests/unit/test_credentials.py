"""Unit tests for local credential providers, caches, endpoint matching, and chain."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import SecretStr

from sas_ram_mcp.credentials import (
    ChainedCredentialProvider,
    EnvironmentCredentialProvider,
    McpRamCacheCredentialProvider,
    SasCliCacheCredentialProvider,
    normalize_https_endpoint,
)

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
FIXED_NOW = datetime(2026, 11, 25, 15, 0, 0, tzinfo=UTC)


def _write_private_json(path: Path, payload: object, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(mode)
    return path


def _now() -> datetime:
    return FIXED_NOW


def test_environment_provider_states_and_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    """EnvironmentCredentialProvider handles set, missing, whitespace, and safe repr."""
    secret = "env-secret-token-12345"
    monkeypatch.setenv("SAS_RAM_ACCESS_TOKEN", secret)
    provider = EnvironmentCredentialProvider()
    res = provider.resolve(base_url=BASE_URL)
    assert res.credential is not None
    assert res.credential.access_token.get_secret_value() == secret
    assert res.diagnostic.state == "configured"
    assert secret not in repr(provider)
    assert secret not in repr(res.credential)

    monkeypatch.setenv("SAS_RAM_ACCESS_TOKEN", "   \t\n ")
    ws_res = provider.resolve(base_url=BASE_URL)
    assert ws_res.credential is None
    assert ws_res.diagnostic.state == "missing"

    monkeypatch.delenv("SAS_RAM_ACCESS_TOKEN", raising=False)
    missing_res = provider.resolve(base_url=BASE_URL)
    assert missing_res.credential is None
    assert missing_res.diagnostic.state == "missing"


def test_mcpram_cache_valid_unexpired_and_endpoint_normalization(tmp_path: Path) -> None:
    """Valid MCPRAM v1 cache resolves token and normalizes case, port 443, and slashes."""
    token = "mcpram-cache-token-xyz"
    cache_path = _write_private_json(
        tmp_path / ".sas-ram-mcp" / "credentials.json",
        {
            "version": 1,
            "endpoint": "HTTPS://RAM.Example.COM:443///",
            "access_token": token,
            "token_type": "Bearer",
            "expires_at": (FIXED_NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        },
    )
    provider = McpRamCacheCredentialProvider(cache_path, now_fn=_now)
    res = provider.resolve(base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1/")

    assert res.credential is not None
    assert res.credential.provider_name == "mcpram_cache"
    assert res.credential.access_token.get_secret_value() == token
    assert res.diagnostic.state == "present"
    assert res.diagnostic.endpoint_compatible is True
    assert token not in repr(provider)
    assert token not in repr(res.credential)


def test_mcpram_cache_timezone_conversion(tmp_path: Path) -> None:
    """Non-UTC offset timestamps convert cleanly to UTC; naive timestamps are rejected."""
    token = "tz-token-abc"
    # 16:30+02:00 == 14:30Z -> already expired relative to FIXED_NOW (15:00Z)
    expired_tz_path = _write_private_json(
        tmp_path / "expired_tz.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": token,
            "expires_at": "2026-11-25T16:30:00+02:00",
        },
    )
    res_exp = McpRamCacheCredentialProvider(expired_tz_path, now_fn=_now).resolve(base_url=BASE_URL)
    assert res_exp.credential is None
    assert res_exp.diagnostic.state == "expired"
    assert token not in res_exp.diagnostic.detail

    # 17:30+02:00 == 15:30Z -> valid relative to FIXED_NOW (15:00Z)
    valid_tz_path = _write_private_json(
        tmp_path / "valid_tz.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": token,
            "expires_at": "2026-11-25T17:30:00+02:00",
        },
    )
    res_ok = McpRamCacheCredentialProvider(valid_tz_path, now_fn=_now).resolve(base_url=BASE_URL)
    assert res_ok.credential is not None
    assert res_ok.credential.expires_at == datetime(2026, 11, 25, 15, 30, 0, tzinfo=UTC)

    naive_path = _write_private_json(
        tmp_path / "naive_tz.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": token,
            "expires_at": "2026-11-25T18:00:00",
        },
    )
    res_naive = McpRamCacheCredentialProvider(naive_path, now_fn=_now).resolve(base_url=BASE_URL)
    assert res_naive.credential is None
    assert res_naive.diagnostic.state == "invalid"
    assert token not in res_naive.diagnostic.detail


def test_mcpram_cache_expiration_and_safety_skew(tmp_path: Path) -> None:
    """Expired tokens and tokens inside the 60s safety skew window are rejected."""
    token = "skew-token-123"
    # 30 seconds left < 60s skew -> rejected
    within_skew = _write_private_json(
        tmp_path / "within_skew.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": token,
            "expires_at": (FIXED_NOW + timedelta(seconds=30)).isoformat(),
        },
    )
    res = McpRamCacheCredentialProvider(within_skew, expiry_skew_seconds=60, now_fn=_now).resolve(
        base_url=BASE_URL
    )
    assert res.credential is None
    assert res.diagnostic.state == "expired"
    assert "authenticate again" in res.diagnostic.detail
    assert token not in res.diagnostic.detail


@pytest.mark.parametrize(
    ("payload", "expected_state"),
    [
        ({"version": 2, "access_token": "tok"}, "unsupported"),
        ({"access_token": "tok"}, "invalid"),
        ({"version": 1, "access_token": ""}, "invalid"),
        ({"version": 1, "access_token": "   "}, "invalid"),
        ({"version": 1}, "invalid"),
        ({"version": 1, "access_token": "tok", "endpoint": "http://ram.example.com"}, "invalid"),
        (["not", "a", "dict"], "unsupported"),
    ],
)
def test_mcpram_cache_rejects_invalid_or_unsupported_schemas(
    tmp_path: Path,
    payload: object,
    expected_state: str,
) -> None:
    """MCPRAM cache rejects unsupported versions, empty tokens, HTTP URLs, and bad schemas."""
    cache_path = _write_private_json(tmp_path / "creds.json", payload)
    res = McpRamCacheCredentialProvider(cache_path, now_fn=_now).resolve(base_url=BASE_URL)
    assert res.credential is None
    assert res.diagnostic.state == expected_state


def test_mcpram_cache_missing_malformed_endpoint_mismatch_and_permissions(tmp_path: Path) -> None:
    """Tests missing, malformed JSON, endpoint mismatch, unsafe permissions, and symlinks."""
    missing = McpRamCacheCredentialProvider(tmp_path / "missing.json", now_fn=_now).resolve(
        base_url=BASE_URL
    )
    assert missing.credential is None
    assert missing.diagnostic.state == "missing"

    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text("{not valid json", encoding="utf-8")
    malformed_path.chmod(0o600)
    malformed = McpRamCacheCredentialProvider(malformed_path, now_fn=_now).resolve(
        base_url=BASE_URL
    )
    assert malformed.credential is None
    assert malformed.diagnostic.state == "invalid"

    mismatch_path = _write_private_json(
        tmp_path / "mismatch.json",
        {
            "version": 1,
            "endpoint": "https://other-viya.example.com",
            "access_token": "tok-other-host",
        },
    )
    mismatch = McpRamCacheCredentialProvider(mismatch_path, now_fn=_now).resolve(base_url=BASE_URL)
    assert mismatch.credential is None
    assert mismatch.diagnostic.state == "endpoint_mismatch"
    assert mismatch.diagnostic.endpoint_compatible is False
    assert "tok-other-host" not in mismatch.diagnostic.detail

    unsafe_perm_path = _write_private_json(
        tmp_path / "unsafe_perm.json",
        {"version": 1, "endpoint": "https://ram.example.com", "access_token": "tok-perm"},
        mode=0o644,
    )
    unsafe_perm = McpRamCacheCredentialProvider(unsafe_perm_path, now_fn=_now).resolve(
        base_url=BASE_URL
    )
    assert unsafe_perm.credential is None
    assert unsafe_perm.diagnostic.state == "unsafe_permissions"
    assert "tok-perm" not in unsafe_perm.diagnostic.detail

    target = _write_private_json(
        tmp_path / "real.json",
        {"version": 1, "endpoint": "https://ram.example.com", "access_token": "tok-link"},
        mode=0o600,
    )
    link = tmp_path / "link.json"
    link.symlink_to(target)
    symlink_res = McpRamCacheCredentialProvider(link, now_fn=_now).resolve(base_url=BASE_URL)
    assert symlink_res.credential is None
    assert symlink_res.diagnostic.state == "unsafe_symlink"


def test_sas_cli_cache_valid_profiles_endpoint_and_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SasCliCacheCredentialProvider supports verified schema, profiles, config endpoint, expiry."""
    token_default = "sas-cli-default-token-111"
    token_work = "sas-cli-work-token-222"
    creds_path = _write_private_json(
        tmp_path / ".sas" / "credentials.json",
        {
            "Default": {
                "access-token": token_default,
                "expiry": (FIXED_NOW + timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
                "refresh-token": "refresh-token-111",
            },
            "Work": {
                "access-token": token_work,
                "expiry": (FIXED_NOW + timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            },
        },
    )
    cfg_path = _write_private_json(
        tmp_path / ".sas" / "config.json",
        {
            "Default": {"sas-endpoint": "https://ram.example.com"},
            "Work": {"sas-endpoint": "https://other-viya.example.invalid"},
        },
    )

    # Default profile matches ram.example.com
    res_default = SasCliCacheCredentialProvider(
        creds_path, config_path=cfg_path, now_fn=_now
    ).resolve(base_url=BASE_URL)
    assert res_default.credential is not None
    assert res_default.credential.access_token.get_secret_value() == token_default
    assert res_default.credential.profile == "Default"
    assert res_default.diagnostic.state == "present"

    # Selected profile via SAS_CLI_PROFILE mismatches ram.example.com
    monkeypatch.setenv("SAS_CLI_PROFILE", "Work")
    res_work_mismatch = SasCliCacheCredentialProvider(
        creds_path, config_path=cfg_path, now_fn=_now
    ).resolve(base_url=BASE_URL)
    assert res_work_mismatch.credential is None
    assert res_work_mismatch.diagnostic.state == "endpoint_mismatch"
    assert token_work not in res_work_mismatch.diagnostic.detail

    # Missing active profile
    monkeypatch.setenv("SAS_CLI_PROFILE", "NonExistent")
    res_missing_profile = SasCliCacheCredentialProvider(
        creds_path, config_path=cfg_path, now_fn=_now
    ).resolve(base_url=BASE_URL)
    assert res_missing_profile.credential is None
    assert res_missing_profile.diagnostic.state == "missing"


def test_sas_cli_cache_missing_malformed_unsupported_and_expired(tmp_path: Path) -> None:
    """SasCliCacheCredentialProvider fails safely on missing, malformed, unsupported, expired."""
    assert (
        SasCliCacheCredentialProvider(tmp_path / "missing.json", now_fn=_now)
        .resolve(base_url=BASE_URL)
        .diagnostic.state
        == "missing"
    )

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{bad", encoding="utf-8")
    bad_json.chmod(0o600)
    assert (
        SasCliCacheCredentialProvider(bad_json, now_fn=_now)
        .resolve(base_url=BASE_URL)
        .diagnostic.state
        == "invalid"
    )

    # Arbitrary nested JSON must not be searched recursively
    unsupported = _write_private_json(
        tmp_path / "unsupported.json",
        {"Default": {"nested": {"token": "do-not-extract-this"}}},
    )
    res_unsup = SasCliCacheCredentialProvider(unsupported, now_fn=_now).resolve(base_url=BASE_URL)
    assert res_unsup.credential is None
    assert res_unsup.diagnostic.state == "unsupported"
    assert "do-not-extract-this" not in res_unsup.diagnostic.detail

    expired = _write_private_json(
        tmp_path / "expired.json",
        {
            "Default": {
                "access-token": "expired-cli-tok",
                "expiry": (FIXED_NOW - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            }
        },
    )
    res_exp = SasCliCacheCredentialProvider(expired, now_fn=_now).resolve(base_url=BASE_URL)
    assert res_exp.credential is None
    assert res_exp.diagnostic.state == "expired"
    assert "expired-cli-tok" not in res_exp.diagnostic.detail


def test_precedence_chain_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Precedence is env -> mcpram_cache -> sas_cli_cache, and first usable wins."""
    env_tok = "tok-env-1"
    mcpram_tok = "tok-mcpram-2"
    cli_tok = "tok-cli-3"

    mcpram_path = _write_private_json(
        tmp_path / "mcpram.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": mcpram_tok,
            "expires_at": (FIXED_NOW + timedelta(hours=1)).isoformat(),
        },
    )
    cli_path = _write_private_json(
        tmp_path / "sas_creds.json",
        {
            "Default": {
                "access-token": cli_tok,
                "expiry": (FIXED_NOW + timedelta(hours=1)).isoformat(),
            }
        },
    )

    monkeypatch.setenv("SAS_RAM_ACCESS_TOKEN", env_tok)
    chain = ChainedCredentialProvider(
        providers=(
            EnvironmentCredentialProvider(),
            McpRamCacheCredentialProvider(mcpram_path, now_fn=_now),
            SasCliCacheCredentialProvider(cli_path, now_fn=_now),
        )
    )

    # 1. Env wins over both caches
    res1 = chain.resolve_all(base_url=BASE_URL)
    assert res1.selected_provider == "environment"
    assert res1.credential is not None
    assert res1.credential.access_token.get_secret_value() == env_tok

    # 2. Without env, MCPRAM cache wins over SAS CLI cache
    monkeypatch.delenv("SAS_RAM_ACCESS_TOKEN", raising=False)
    res2 = chain.resolve_all(base_url=BASE_URL)
    assert res2.selected_provider == "mcpram_cache"
    assert res2.credential is not None
    assert res2.credential.access_token.get_secret_value() == mcpram_tok

    # 3. If MCPRAM cache is expired, chain falls through to valid SAS CLI cache
    _write_private_json(
        mcpram_path,
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": mcpram_tok,
            "expires_at": (FIXED_NOW - timedelta(minutes=5)).isoformat(),
        },
    )
    res3 = chain.resolve_all(base_url=BASE_URL)
    assert res3.selected_provider == "sas_cli_cache"
    assert res3.credential is not None
    assert res3.credential.access_token.get_secret_value() == cli_tok
    assert res3.diagnostics[1].state == "expired"

    # 4. If all providers are absent, returns None safely
    empty_chain = ChainedCredentialProvider(
        providers=(
            EnvironmentCredentialProvider(SecretStr("   ")),
            McpRamCacheCredentialProvider(tmp_path / "no1.json", now_fn=_now),
            SasCliCacheCredentialProvider(tmp_path / "no2.json", now_fn=_now),
        )
    )
    res4 = empty_chain.resolve_all(base_url=BASE_URL)
    assert res4.selected_provider is None
    assert res4.credential is None


def test_normalize_https_endpoint_rejects_http_and_normalizes_https() -> None:
    """Only HTTPS endpoints are accepted for cached credentials."""
    norm = normalize_https_endpoint("HTTPS://Viya.Example.INVALID:443/SASRetrievalAgentManager/")
    assert norm.scheme == "https"
    assert norm.host == "viya.example.invalid"
    assert norm.port == 443

    with pytest.raises(ValueError):
        normalize_https_endpoint("http://localhost:8080")
