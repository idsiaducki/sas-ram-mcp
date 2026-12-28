"""Offline unit tests for Stage 10B.1 bounded DCR client registration TTL."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any

import fastmcp
import pytest
from fastmcp.server.auth import RemoteAuthProvider
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.oauth_proxy.models import ClientCode
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl, SecretStr

import sas_ram_mcp.config as config_mod
import sas_ram_mcp.remote_auth as remote_auth_mod
from sas_ram_mcp.config import (
    DEFAULT_CLIENT_REGISTRATION_TTL_SECONDS,
    MAX_CLIENT_REGISTRATION_TTL_SECONDS,
    MIN_CLIENT_REGISTRATION_TTL_SECONDS,
    Settings,
)
from sas_ram_mcp.errors import ConfigurationError
from sas_ram_mcp.remote_auth import FASTMCP_HOME_ENV_VAR, build_remote_auth
from sas_ram_mcp.server import create_server

VIYA_ORIGIN = "https://viya.example.invalid"
RAM_BASE_URL = f"{VIYA_ORIGIN}/SASRetrievalAgentManager/api/v1"
MCP_BASE_URL = f"{VIYA_ORIGIN}/sas-ram-mcp"
ISSUER = f"{VIYA_ORIGIN}/SASLogon"
JWKS_URI = f"{VIYA_ORIGIN}/SASLogon/token_keys"
CLIENT_ID = "sas-ram-mcp"
SYNTHETIC_SIGNING_KEY = "unit-test-only-signing-key-" + ("a" * 16)
SYNTHETIC_REFRESH_TOKEN = "unit-test-only-refresh-token-" + ("b" * 12)
SYNTHETIC_CLIENT_SECRET = "unit-test-only-client-secret-" + ("c" * 12)


@pytest.fixture(scope="module")
def keypair() -> RSAKeyPair:
    return RSAKeyPair.generate()


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "base_url": RAM_BASE_URL,
        "mcp_base_url": MCP_BASE_URL,
        "mcp_http_path": "/sas-ram-mcp",
        "mcp_auth_mode": "oauth-proxy",
        "mcp_oauth_client_id": CLIENT_ID,
        "mcp_token_issuer": ISSUER,
        "mcp_jwks_uri": JWKS_URI,
        "mcp_jwt_signing_key": SecretStr(SYNTHETIC_SIGNING_KEY),
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[call-arg]


def _inner_verifier(keypair: RSAKeyPair) -> JWTVerifier:
    return JWTVerifier(public_key=keypair.public_key, issuer=ISSUER, algorithm="RS256")


def _mint_upstream_jwt(keypair: RSAKeyPair, *, subject: str = "unit-test-user") -> str:
    return keypair.create_token(
        subject=subject,
        issuer=ISSUER,
        expires_in_seconds=3600,
        additional_claims={"client_id": CLIENT_ID, "scope": "openid"},
    )


def _bind_persistent_home(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setenv(FASTMCP_HOME_ENV_VAR, str(root))
    monkeypatch.setattr(fastmcp.settings, "home", root)


def _find_client_files(proxy: OAuthProxy) -> list[Path]:
    assert proxy._default_file_store is not None
    data_dir = Path(proxy._default_file_store._data_directory)
    return sorted(p for p in data_dir.rglob("*.json") if p.is_file() and "clients" in p.parent.name)


async def _exchange_synthetic_code(
    proxy: OAuthProxy,
    dcr_client: OAuthClientInformationFull,
    *,
    upstream_access_token: str,
    code_str: str,
) -> None:
    now = time.time()
    assert dcr_client.client_id is not None
    await proxy._code_store.put(
        key=code_str,
        value=ClientCode(
            code=code_str,
            client_id=dcr_client.client_id,
            redirect_uri="http://localhost:51234/callback",
            code_challenge="unit-test-challenge",
            code_challenge_method="S256",
            scopes=["openid"],
            idp_tokens={
                "access_token": upstream_access_token,
                "refresh_token": SYNTHETIC_REFRESH_TOKEN,
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "openid",
            },
            expires_at=now + 300,
            created_at=now,
        ),
        ttl=300,
    )
    loaded = await proxy.load_authorization_code(dcr_client, code_str)
    assert isinstance(loaded, AuthorizationCode)
    issued = await proxy.exchange_authorization_code(dcr_client, loaded)
    assert issued.access_token


def test_client_registration_ttl_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default client registration TTL is 2592000 seconds (30 days)."""
    monkeypatch.delenv("SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS", raising=False)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.mcp_client_registration_ttl_seconds == DEFAULT_CLIENT_REGISTRATION_TTL_SECONDS
    assert settings.mcp_client_registration_ttl_seconds == 2_592_000


def test_client_registration_ttl_valid_bounds_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid min/max integers and numeric env strings are accepted."""
    min_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        mcp_client_registration_ttl_seconds=MIN_CLIENT_REGISTRATION_TTL_SECONDS,
    )
    assert min_settings.mcp_client_registration_ttl_seconds == 3_600

    max_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        mcp_client_registration_ttl_seconds=MAX_CLIENT_REGISTRATION_TTL_SECONDS,
    )
    assert max_settings.mcp_client_registration_ttl_seconds == 31_536_000

    monkeypatch.setenv("SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS", " 86400 ")
    env_settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert env_settings.mcp_client_registration_ttl_seconds == 86_400


@pytest.mark.parametrize(
    "invalid_value",
    [
        True,
        False,
        "true",
        "false",
        "True",
        0,
        "0",
        -1,
        -3600,
        "-60",
        1,
        3_599,
        "3599",
        31_536_001,
        "31536001",
        3600.5,
        "3600.5",
        "not-an-integer",
        "",
        "   ",
        None,
        "1e5",
    ],
)
def test_client_registration_ttl_rejects_invalid_values(invalid_value: object) -> None:
    """Booleans, zero, negatives, out-of-range, and non-integers raise ConfigurationError."""
    with pytest.raises(ConfigurationError) as exc_info:
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            mcp_client_registration_ttl_seconds=invalid_value,  # type: ignore[arg-type]
        )
    assert "SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS" in str(exc_info.value)


def test_client_registration_ttl_error_is_sanitized() -> None:
    """Validation errors never echo raw invalid values (e.g. an accidentally pasted secret)."""
    with pytest.raises(ConfigurationError) as exc_info:
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            mcp_client_registration_ttl_seconds=SYNTHETIC_CLIENT_SECRET,  # type: ignore[arg-type]
        )
    assert SYNTHETIC_CLIENT_SECRET not in str(exc_info.value)


def test_oauth_proxy_passes_configured_ttl_and_keeps_client_storage_none(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """oauth-proxy passes client_registration_ttl_seconds and keeps client_storage=None."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)

    captured_kwargs: dict[str, Any] = {}
    real_oauth_proxy = OAuthProxy

    def _spy_oauth_proxy(*args: Any, **kwargs: Any) -> OAuthProxy:
        captured_kwargs.clear()
        captured_kwargs.update(kwargs)
        return real_oauth_proxy(*args, **kwargs)

    monkeypatch.setattr(remote_auth_mod, "OAuthProxy", _spy_oauth_proxy)

    default_proxy = build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))
    assert isinstance(default_proxy, OAuthProxy)
    assert captured_kwargs["client_registration_ttl_seconds"] == 2_592_000
    assert "client_storage" not in captured_kwargs
    assert default_proxy._client_registration_ttl_seconds == 2_592_000

    custom_proxy = build_remote_auth(
        _settings(mcp_client_registration_ttl_seconds=7_200),
        inner_verifier=_inner_verifier(keypair),
    )
    assert isinstance(custom_proxy, OAuthProxy)
    assert captured_kwargs["client_registration_ttl_seconds"] == 7_200
    assert "client_storage" not in captured_kwargs
    assert custom_proxy._client_registration_ttl_seconds == 7_200


def test_stdio_and_resource_server_do_not_use_client_registration_ttl(
    keypair: RSAKeyPair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """stdio and resource-server modes ignore the TTL setting and do not pass it anywhere."""
    # stdio mode: even a model_construct instance with an invalid TTL is never validated or used
    stdio_settings = Settings(_env_file=None).model_copy(  # type: ignore[call-arg]
        update={"mcp_client_registration_ttl_seconds": 0}
    )
    server = create_server(stdio_settings, remote=False)
    assert server is not None

    # resource-server mode: never passes client_registration_ttl_seconds to RemoteAuthProvider
    captured_remote_kwargs: dict[str, Any] = {}
    real_remote_auth_provider = RemoteAuthProvider

    def _spy_remote_auth_provider(*args: Any, **kwargs: Any) -> RemoteAuthProvider:
        captured_remote_kwargs.update(kwargs)
        return real_remote_auth_provider(*args, **kwargs)

    monkeypatch.setattr(remote_auth_mod, "RemoteAuthProvider", _spy_remote_auth_provider)

    rs_settings = _settings(
        mcp_auth_mode="resource-server",
        mcp_jwt_signing_key=None,
    ).model_copy(update={"mcp_client_registration_ttl_seconds": 0})
    provider = build_remote_auth(rs_settings, inner_verifier=_inner_verifier(keypair))
    assert isinstance(provider, RemoteAuthProvider)
    assert "client_registration_ttl_seconds" not in captured_remote_kwargs


async def test_short_ttl_dcr_client_expires_and_is_culled(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With a short TTL on a temp FASTMCP_HOME, an unrenewed DCR client expires and is culled."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)
    monkeypatch.setattr(config_mod, "MIN_CLIENT_REGISTRATION_TTL_SECONDS", 1)

    proxy = build_remote_auth(
        _settings(mcp_client_registration_ttl_seconds=1),
        inner_verifier=_inner_verifier(keypair),
    )
    assert isinstance(proxy, OAuthProxy)
    proxy.get_routes("/sas-ram-mcp")

    dcr_client = OAuthClientInformationFull(
        client_id="unit-test-dcr-expire-001",
        redirect_uris=[AnyUrl("http://localhost:51234/callback")],
        grant_types=["authorization_code", "refresh_token"],
        token_endpoint_auth_method="none",
        scope="openid",
    )
    await proxy.register_client(dcr_client)
    assert await proxy.get_client("unit-test-dcr-expire-001") is not None
    assert len(_find_client_files(proxy)) == 1

    await asyncio.sleep(1.25)

    assert await proxy.get_client("unit-test-dcr-expire-001") is None
    assert proxy._default_file_store is not None
    await proxy._default_file_store.cull()
    assert _find_client_files(proxy) == []


async def test_token_exchange_renews_client_registration_past_original_expiry(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A successful token exchange within the TTL extends the stored registration expiry."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)
    monkeypatch.setattr(config_mod, "MIN_CLIENT_REGISTRATION_TTL_SECONDS", 1)

    proxy = build_remote_auth(
        _settings(mcp_client_registration_ttl_seconds=2),
        inner_verifier=_inner_verifier(keypair),
    )
    assert isinstance(proxy, OAuthProxy)
    proxy.get_routes("/sas-ram-mcp")

    dcr_client = OAuthClientInformationFull(
        client_id="unit-test-dcr-renew-001",
        redirect_uris=[AnyUrl("http://localhost:51234/callback")],
        grant_types=["authorization_code", "refresh_token"],
        token_endpoint_auth_method="none",
        scope="openid",
    )
    await proxy.register_client(dcr_client)
    files_before = _find_client_files(proxy)
    assert len(files_before) == 1
    initial_expires_at = json.loads(files_before[0].read_text(encoding="utf-8"))["expires_at"]
    assert initial_expires_at is not None

    await asyncio.sleep(1.1)
    await _exchange_synthetic_code(
        proxy,
        dcr_client,
        upstream_access_token=_mint_upstream_jwt(keypair),
        code_str="unit-test-auth-code-renew",
    )

    renewed_expires_at = json.loads(files_before[0].read_text(encoding="utf-8"))["expires_at"]
    assert renewed_expires_at is not None
    assert renewed_expires_at > initial_expires_at

    # Sleep past the original 2s expiry (total ~2.3s), still within renewed window
    await asyncio.sleep(1.2)
    surviving = await proxy.get_client("unit-test-dcr-renew-001")
    assert surviving is not None
    assert surviving.client_id == "unit-test-dcr-renew-001"


async def test_legacy_client_without_ttl_persists_until_renewed_then_expires(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Clients persisted before TTL was enabled stay without expiry until next token exchange."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)

    # Simulate pre-Stage 10B.1 OAuthProxy (client_registration_ttl_seconds=None)
    legacy_proxy = OAuthProxy(
        upstream_authorization_endpoint=f"{ISSUER}/oauth/authorize",
        upstream_token_endpoint=f"{ISSUER}/oauth/token",
        upstream_client_id=CLIENT_ID,
        upstream_client_secret=None,
        token_verifier=_inner_verifier(keypair),
        base_url=MCP_BASE_URL,
        resource_base_url=VIYA_ORIGIN,
        redirect_path="/auth/callback",
        forward_pkce=True,
        forward_resource=False,
        valid_scopes=["openid"],
        extra_authorize_params={"scope": "openid"},
        jwt_signing_key=SYNTHETIC_SIGNING_KEY,
        token_endpoint_auth_method="none",
        client_registration_ttl_seconds=None,
    )
    legacy_proxy.get_routes("/sas-ram-mcp")

    dcr_client = OAuthClientInformationFull(
        client_id="unit-test-dcr-legacy-001",
        redirect_uris=[AnyUrl("http://localhost:51234/callback")],
        grant_types=["authorization_code", "refresh_token"],
        token_endpoint_auth_method="none",
        scope="openid",
    )
    await legacy_proxy.register_client(dcr_client)
    legacy_files = _find_client_files(legacy_proxy)
    assert len(legacy_files) == 1
    assert json.loads(legacy_files[0].read_text(encoding="utf-8")).get("expires_at") is None
    del legacy_proxy

    # Restart with bounded TTL enabled (1s for fast test)
    monkeypatch.setattr(config_mod, "MIN_CLIENT_REGISTRATION_TTL_SECONDS", 1)
    ttl_proxy = build_remote_auth(
        _settings(mcp_client_registration_ttl_seconds=1),
        inner_verifier=_inner_verifier(keypair),
    )
    assert isinstance(ttl_proxy, OAuthProxy)
    ttl_proxy.get_routes("/sas-ram-mcp")

    # Without token exchange/refresh, the legacy client stays without expiry and survives cull
    await asyncio.sleep(1.2)
    assert ttl_proxy._default_file_store is not None
    await ttl_proxy._default_file_store.cull()
    assert await ttl_proxy.get_client("unit-test-dcr-legacy-001") is not None

    # Next token exchange migrates the legacy client onto the bounded TTL
    await _exchange_synthetic_code(
        ttl_proxy,
        dcr_client,
        upstream_access_token=_mint_upstream_jwt(keypair),
        code_str="unit-test-auth-code-legacy",
    )
    migrated_entry = json.loads(legacy_files[0].read_text(encoding="utf-8"))
    assert migrated_entry.get("expires_at") is not None

    # Now it expires once the bounded TTL elapses without further renewal
    await asyncio.sleep(1.25)
    assert await ttl_proxy.get_client("unit-test-dcr-legacy-001") is None


async def test_no_secrets_or_tokens_in_logs_or_errors(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No access token, refresh token, signing key, or client secret leaks to logs or errors."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)
    monkeypatch.setattr(config_mod, "MIN_CLIENT_REGISTRATION_TTL_SECONDS", 1)

    upstream_access_token = _mint_upstream_jwt(keypair)
    with caplog.at_level(logging.DEBUG):
        proxy = build_remote_auth(
            _settings(mcp_client_registration_ttl_seconds=1),
            inner_verifier=_inner_verifier(keypair),
        )
        assert isinstance(proxy, OAuthProxy)
        proxy.get_routes("/sas-ram-mcp")

        dcr_client = OAuthClientInformationFull(
            client_id="unit-test-dcr-logs-001",
            client_secret=SYNTHETIC_CLIENT_SECRET,
            redirect_uris=[AnyUrl("http://localhost:51234/callback")],
            grant_types=["authorization_code", "refresh_token"],
            token_endpoint_auth_method="none",
            scope="openid",
        )
        await proxy.register_client(dcr_client)
        await _exchange_synthetic_code(
            proxy,
            dcr_client,
            upstream_access_token=upstream_access_token,
            code_str="unit-test-auth-code-logs",
        )

    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert upstream_access_token not in combined_logs
    assert SYNTHETIC_REFRESH_TOKEN not in combined_logs
    assert SYNTHETIC_SIGNING_KEY not in combined_logs
    assert SYNTHETIC_CLIENT_SECRET not in combined_logs
