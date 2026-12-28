"""MCP-level security regression tests for output and error sanitization."""

import asyncio

import httpx
import pytest
import respx
from fastmcp import Client
from mcp.shared.exceptions import MCPError
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
FAKE_TOKEN = "SECRET_TOKEN_DO_NOT_LEAK_987654"
FAKE_PROMPT = "SECRET_CLIENT_PROMPT_MUST_NOT_LEAK_ABCDE"
FAKE_COOKIE = "session_cookie=supersecretcookie123"
RAW_HTML = "<html><body><h1>502 Proxy Error</h1><p>internal stack</p></body></html>"


def _make_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(FAKE_TOKEN),
    )


def _assert_no_secrets(text: str) -> None:
    assert FAKE_TOKEN not in text
    assert FAKE_PROMPT not in text
    assert FAKE_COOKIE not in text
    assert "SecretStr" not in text
    assert "Authorization:" not in text
    assert "<html>" not in text
    assert "502 Proxy Error" not in text


async def test_mcp_error_outputs_never_leak_secrets_cookies_html_or_prompt() -> None:
    """MCP-visible error responses redact tokens, cookies, HTML, and full prompts."""
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(
                401,
                json={
                    "errorCode": 401,
                    "message": (
                        f"Rejected Authorization: Bearer {FAKE_TOKEN} and Cookie: {FAKE_COOKIE}"
                    ),
                    "details": [f"Bearer {FAKE_TOKEN}"],
                },
            )
        )
        router.post(f"{BASE_URL}/query").mock(
            side_effect=[
                httpx.Response(
                    422,
                    json={
                        "errorCode": 422,
                        "message": f"Invalid prompt: {FAKE_PROMPT}",
                        "details": [f"prompt={FAKE_PROMPT}"],
                    },
                ),
                httpx.Response(502, text=RAW_HTML, headers={"content-type": "text/html"}),
                httpx.ReadTimeout("timeout"),
            ]
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                err_auth = await client.call_tool("ram_status", {}, raise_on_error=False)
                err_validation = await client.call_tool(
                    "ram_query_agent",
                    {"agent_id": "", "content": FAKE_PROMPT},
                    raise_on_error=False,
                )
                err_422 = await client.call_tool(
                    "ram_query_agent",
                    {"agent_id": "agent-1", "content": FAKE_PROMPT},
                    raise_on_error=False,
                )
                err_html = await client.call_tool(
                    "ram_query_collections",
                    {"collection_ids": ["col-1"], "content": FAKE_PROMPT},
                    raise_on_error=False,
                )
                err_timeout = await client.call_tool(
                    "ram_query_collections",
                    {"collection_ids": ["col-1"], "content": FAKE_PROMPT},
                    raise_on_error=False,
                )

    for res in (err_auth, err_validation, err_422, err_html, err_timeout):
        assert res.is_error is True
        text = res.content[0].text  # type: ignore[union-attr]
        _assert_no_secrets(text)


async def test_mcp_success_results_do_not_expose_auth_headers_or_secrets() -> None:
    """Successful MCP tool outputs never include Authorization, tokens, or SecretStr."""
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"version": "1", "links": []})
        )
        router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(
                201,
                json={
                    "id": "q-1",
                    "content": FAKE_PROMPT,
                    "userEmail": "user@example.com",
                    "errorCode": 0,
                    "origin": "user",
                    "querySessionId": "s-1",
                    "target": "agent",
                    "targetId": {"agentId": "agent-1"},
                    "response": {"answer": "Safe answer", "context": [], "toolCalls": []},
                },
            )
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                status_res = await client.call_tool("ram_status", {})
                query_res = await client.call_tool(
                    "ram_query_agent",
                    {"agent_id": "agent-1", "content": FAKE_PROMPT},
                )

    for res in (status_res, query_res):
        serialized = repr(res.structured_content) + res.content[0].text  # type: ignore[union-attr]
        assert FAKE_TOKEN not in serialized
        assert "Authorization" not in serialized
        assert "Bearer" not in serialized
        assert "SecretStr" not in serialized
        assert FAKE_COOKIE not in serialized


async def test_cancelled_error_is_not_swallowed_by_tool_error_translation() -> None:
    """asyncio.CancelledError propagates instead of being converted to a ToolError."""

    class _CancellingClient(RAMClient):
        async def get_root(self) -> object:  # type: ignore[override]
            raise asyncio.CancelledError()

    settings = _make_settings()
    async with _CancellingClient(settings) as client_stub:
        server = create_server(settings, ram_client=client_stub)
        with pytest.raises(MCPError):
            async with Client(server) as client:
                await client.call_tool("ram_status", {}, raise_on_error=False)
