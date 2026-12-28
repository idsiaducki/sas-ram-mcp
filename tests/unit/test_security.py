"""Security and safety-control tests for auth, logging, repr, and defaults."""

import logging

import httpx
import pytest
import respx
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.auth import BearerTokenAuthProvider, NullAuthProvider
from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import RamApiError, RamTimeoutError, RamTransportError
from sas_ram_mcp.ram_client import RAMClient

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"


async def test_authorization_sent_when_auth_provider_returns_token() -> None:
    """Authorization header is sent when AuthProvider supplies a bearer token."""
    token = "super-secret-bearer-token-98765"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
    )
    provider = BearerTokenAuthProvider(SecretStr(token))

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"links": [], "version": "1"})
        )
        async with RAMClient(settings, auth_provider=provider) as client:
            await client.get_root()

    assert route.calls[0].request.headers["authorization"] == f"Bearer {token}"


async def test_authorization_absent_with_null_auth_provider() -> None:
    """Authorization header is omitted when NullAuthProvider is used."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
    )

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"links": [], "version": "1"})
        )
        async with RAMClient(settings, auth_provider=NullAuthProvider()) as client:
            await client.get_root()

    assert "authorization" not in route.calls[0].request.headers


async def test_error_strings_and_logs_do_not_leak_token_or_query_content(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Errors and logs must never expose bearer tokens or full query prompts."""
    secret_token = "tok_sensitive_do_not_leak_123"
    secret_prompt = "CONFIDENTIAL_CUSTOMER_PORTFOLIO_PROMPT_XYZ"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(secret_token),
    )

    with caplog.at_level(logging.DEBUG, logger="sas_ram_mcp"):
        # 1. Local validation failure on another field must not expose prompt content
        async with RAMClient(settings) as client:
            with pytest.raises(ValidationError) as val_exc:
                await client.query_agent(agent_id="", content=secret_prompt)
            assert secret_token not in str(val_exc.value)
            assert secret_prompt not in str(val_exc.value)

        # 2. HTTP 500 HTML error must not expose token, prompt, or raw HTML
        with respx.mock(assert_all_called=True) as router:
            router.post(f"{BASE_URL}/query").mock(
                return_value=httpx.Response(500, text="<html>Internal error</html>")
            )
            async with RAMClient(settings) as client:
                with pytest.raises(RamApiError) as api_exc:
                    await client.query_agent(agent_id="agent-1", content=secret_prompt)
            assert secret_token not in str(api_exc.value)
            assert secret_prompt not in str(api_exc.value)

        # 3. Timeout and transport errors must not expose token or prompt
        with respx.mock(assert_all_called=True) as router:
            router.post(f"{BASE_URL}/query").mock(side_effect=httpx.ReadTimeout("timed out"))
            async with RAMClient(settings) as client:
                with pytest.raises(RamTimeoutError) as timeout_exc:
                    await client.query_agent(agent_id="agent-1", content=secret_prompt)
            assert secret_token not in str(timeout_exc.value)
            assert secret_prompt not in str(timeout_exc.value)

        with respx.mock(assert_all_called=True) as router:
            router.post(f"{BASE_URL}/query").mock(side_effect=httpx.ConnectError("refused"))
            async with RAMClient(settings) as client:
                with pytest.raises(RamTransportError) as transport_exc:
                    await client.query_agent(agent_id="agent-1", content=secret_prompt)
            assert secret_token not in str(transport_exc.value)
            assert secret_prompt not in str(transport_exc.value)

    assert secret_token not in caplog.text
    assert secret_prompt not in caplog.text


async def test_repr_never_exposes_bearer_token() -> None:
    """repr() of Settings, AuthProviders, and RAMClient must not expose tokens."""
    secret_token = "tok_repr_secret_999"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(secret_token),
    )
    provider = BearerTokenAuthProvider(SecretStr(secret_token))
    null_provider = NullAuthProvider()

    async with RAMClient(settings, auth_provider=provider) as client:
        assert secret_token not in repr(settings)
        assert secret_token not in repr(provider)
        assert secret_token not in repr(null_provider)
        assert secret_token not in repr(client)


def test_security_defaults_verify_ssl_and_gates(monkeypatch: pytest.MonkeyPatch) -> None:
    """verify_ssl defaults to True; write and destructive gates default to False."""
    for key in (
        "SAS_RAM_BASE_URL",
        "SAS_RAM_VERIFY_SSL",
        "SAS_RAM_CA_BUNDLE",
        "SAS_RAM_REQUEST_TIMEOUT",
        "SAS_RAM_ACCESS_TOKEN",
        "SAS_RAM_MCP_ENABLE_WRITE",
        "SAS_RAM_MCP_ENABLE_DESTRUCTIVE",
    ):
        monkeypatch.delenv(key, raising=False)

    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.verify_ssl is True
    assert settings.ssl_verify_target() is True
    assert settings.enable_write is False
    assert settings.enable_destructive is False
