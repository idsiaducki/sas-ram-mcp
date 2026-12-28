"""MCP-level error-handling and sanitization tests covering all required error classes."""

from __future__ import annotations

import ssl
from collections.abc import AsyncIterator

import httpx
import pytest
import respx
from fastmcp import Client
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.limits import MIN_MAX_RESPONSE_BYTES
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
SYNTHETIC_TOKEN = "synthetic-bearer-token-never-leak-9911"
SYNTHETIC_COOKIE = "session_id=synthetic-cookie-secret-4422"
SYNTHETIC_EMAIL = "synthetic.user@example.invalid"
SYNTHETIC_BODY_LEAK = "INTERNAL_RAW_BODY_SECRET_PAYLOAD_7788"


def _make_settings(*, max_response_bytes: int = MIN_MAX_RESPONSE_BYTES) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(SYNTHETIC_TOKEN),
        mcp_max_response_bytes=max_response_bytes,
    )


def _assert_sanitized(text: str) -> None:
    assert SYNTHETIC_TOKEN not in text
    assert SYNTHETIC_COOKIE not in text
    assert SYNTHETIC_EMAIL not in text
    assert SYNTHETIC_BODY_LEAK not in text
    assert "Authorization:" not in text
    assert "Set-Cookie:" not in text
    assert "Cookie:" not in text
    assert "<html>" not in text


@pytest.mark.parametrize("status_code", [403, 404, 409, 422, 429, 500, 502, 503])
async def test_mcp_http_error_statuses_are_sanitized(status_code: int) -> None:
    """403, 404, 409, 422, 429, and 5xx responses return sanitized MCP ToolErrors."""
    non_json_body = (
        f"<html><body>{SYNTHETIC_BODY_LEAK} Bearer {SYNTHETIC_TOKEN} "
        f"Cookie: {SYNTHETIC_COOKIE} {SYNTHETIC_EMAIL}</body></html>"
    )
    json_error_body = {
        "errorCode": status_code,
        "message": (
            f"Denied for {SYNTHETIC_EMAIL} with Authorization: Bearer {SYNTHETIC_TOKEN} "
            f"and Set-Cookie: {SYNTHETIC_COOKIE}"
        ),
        "details": [f"user_email={SYNTHETIC_EMAIL}", f"Bearer {SYNTHETIC_TOKEN}"],
    }

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/agents").mock(
            side_effect=[
                httpx.Response(
                    status_code,
                    text=non_json_body,
                    headers={
                        "content-type": "text/html",
                        "x-request-id": f"req-html-{status_code}",
                    },
                ),
                httpx.Response(
                    status_code,
                    json=json_error_body,
                    headers={"x-request-id": f"req-json-{status_code}"},
                ),
            ]
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_html = await client.call_tool("ram_list_agents", {}, raise_on_error=False)
                res_json = await client.call_tool("ram_list_agents", {}, raise_on_error=False)

    for res in (res_html, res_json):
        assert res.is_error is True
        text = res.content[0].text  # type: ignore[union-attr]
        assert "ram_list_agents" in text
        assert "api_error" in text
        assert f"status={status_code}" in text
        assert "operation=getAgents" in text
        _assert_sanitized(text)


async def test_mcp_timeout_and_tls_network_failures_are_sanitized() -> None:
    """Timeout and TLS/network failures return sanitized ToolErrors without internals."""
    tls_exc = httpx.ConnectError(
        f"TLS handshake failed for {SYNTHETIC_EMAIL} Bearer {SYNTHETIC_TOKEN}"
    )
    tls_exc.__cause__ = ssl.SSLCertVerificationError(1, "certificate verify failed")

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            side_effect=[
                httpx.ReadTimeout(f"timeout with Bearer {SYNTHETIC_TOKEN}"),
                tls_exc,
                httpx.NetworkError(f"reset {SYNTHETIC_BODY_LEAK}"),
            ]
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_timeout = await client.call_tool("ram_status", {}, raise_on_error=False)
                res_tls = await client.call_tool("ram_status", {}, raise_on_error=False)
                res_net = await client.call_tool("ram_status", {}, raise_on_error=False)

    assert res_timeout.is_error is True
    t_text = res_timeout.content[0].text  # type: ignore[union-attr]
    assert "timeout_error" in t_text
    assert "operation=root" in t_text
    _assert_sanitized(t_text)

    for res in (res_tls, res_net):
        assert res.is_error is True
        txt = res.content[0].text  # type: ignore[union-attr]
        assert "transport_error" in txt
        assert "operation=root" in txt
        _assert_sanitized(txt)


async def test_mcp_malformed_json_with_2xx_status_and_schema_mismatch_are_sanitized() -> None:
    """Malformed JSON or unexpected payload on HTTP 200 returns sanitized ToolError."""
    raw_bad = f"NOT-JSON {SYNTHETIC_BODY_LEAK} Bearer {SYNTHETIC_TOKEN} {SYNTHETIC_EMAIL}"

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/agents").mock(
            side_effect=[
                httpx.Response(200, text=raw_bad, headers={"x-request-id": "req-bad-json"}),
                httpx.Response(
                    200,
                    json={"count": "not-an-integer", "items": SYNTHETIC_BODY_LEAK},
                ),
            ]
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_bad_json = await client.call_tool("ram_list_agents", {}, raise_on_error=False)
                res_bad_schema = await client.call_tool("ram_list_agents", {}, raise_on_error=False)

    for res in (res_bad_json, res_bad_schema):
        assert res.is_error is True
        txt = res.content[0].text  # type: ignore[union-attr]
        assert "api_error" in txt
        assert "status=200" in txt
        assert "operation=getAgents" in txt
        _assert_sanitized(txt)


async def test_mcp_oversized_response_returns_sanitized_error_with_operation_and_status() -> None:
    """Oversized responses (Content-Length or streamed) return sanitized ToolError without body."""
    chunk = (f"{SYNTHETIC_BODY_LEAK}:{SYNTHETIC_TOKEN}:{SYNTHETIC_EMAIL}:" + ("z" * 8000)).encode(
        "utf-8"
    )

    class _OversizedStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            for _ in range(12):
                yield chunk

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/agents").mock(
            side_effect=[
                httpx.Response(
                    200,
                    headers={
                        "content-length": str(MIN_MAX_RESPONSE_BYTES + 100),
                        "x-request-id": "req-cl-big",
                    },
                    stream=_OversizedStream(),
                ),
                httpx.Response(
                    200,
                    headers={"x-request-id": "req-stream-big"},
                    stream=_OversizedStream(),
                ),
            ]
        )

        async with RAMClient(_make_settings(max_response_bytes=MIN_MAX_RESPONSE_BYTES)) as rc:
            server = create_server(ram_client=rc)
            async with Client(server) as client:
                res_cl = await client.call_tool("ram_list_agents", {}, raise_on_error=False)
                res_stream = await client.call_tool("ram_list_agents", {}, raise_on_error=False)

    for res in (res_cl, res_stream):
        assert res.is_error is True
        txt = res.content[0].text  # type: ignore[union-attr]
        assert "response_too_large" in txt
        assert "status=200" in txt
        assert "operation=getAgents" in txt
        _assert_sanitized(txt)
