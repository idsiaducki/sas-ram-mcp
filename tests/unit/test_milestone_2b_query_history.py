"""End-to-end tests for Milestone 2B read-only query history (`ram_list_queries`)."""

from __future__ import annotations

from pathlib import Path

import httpx
import respx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.limits import (
    CONTENT_OMITTED_MARKER,
    DEFAULT_MAX_FIELD_CHARS,
    MIN_MAX_RESPONSE_BYTES,
    TRUNCATION_MARKER,
)
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools import MILESTONE_1_TOOLS
from sas_ram_mcp.tools.registry import ToolRiskClass, get_registered_tool_specs

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
REPO_ROOT = Path(__file__).resolve().parents[2]
LOCAL_FALLBACK_TOKEN = "local-fallback-placeholder-2b"
USER_A_TOKEN = "upstream-user-a-placeholder-2b"
USER_B_TOKEN = "upstream-user-b-placeholder-2b"

SAMPLE_PROMPT = "sample prompt question text"
SAMPLE_ANSWER = "sample answer narrative text"
SAMPLE_CONTEXT_TEXT = "sample retrieved context excerpt"
SAMPLE_TOOL_CALL_TEXT = "sample tool call argument text"


class _StaticBearerVerifier(TokenVerifier):
    def __init__(self, tokens: dict[str, str]) -> None:
        super().__init__()
        self._tokens = tokens

    async def verify_token(self, token: str) -> AccessToken | None:
        sub = self._tokens.get(token)
        if sub is None:
            return None
        return AccessToken(
            token=token,
            client_id="test-client",
            scopes=["openid"],
            claims={"sub": sub, "client_id": "test-client"},
        )


def _sample_minimized_query(
    query_id: str = "q-001",
    *,
    content: str = SAMPLE_PROMPT,
    answer: str = SAMPLE_ANSWER,
    context: list[object] | None = None,
    tool_calls: list[object] | None = None,
) -> dict[str, object]:
    return {
        "id": query_id,
        "content": content,
        "errorCode": 0,
        "errorText": None,
        "origin": "user",
        "parentQueryId": "parent-001",
        "querySessionId": "sess-001",
        "target": "agent",
        "targetId": {"agentId": "agent-1"},
        "userEmail": "ignored.user@example.invalid",
        "response": {
            "answer": answer,
            "context": [{"source": "doc-1", "text": SAMPLE_CONTEXT_TEXT}]
            if context is None
            else context,
            "toolCalls": [{"name": "lookup", "arg": SAMPLE_TOOL_CALL_TEXT}]
            if tool_calls is None
            else tool_calls,
            "usageMetadata": {
                "llmCompletionCost": 0.0002,
                "llmCompletionTokens": 10,
                "llmPromptCost": 0.0001,
                "llmPromptTokens": 5,
                "llmTotalCost": 0.0003,
                "llmTotalTokens": 15,
            },
        },
    }


def _local_settings(
    *,
    max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
    max_response_bytes: int = 1_048_576,
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr("local-placeholder-2b"),
        mcp_max_field_chars=max_field_chars,
        mcp_max_response_bytes=max_response_bytes,
    )


async def test_ram_list_queries_registration_schema_and_milestone_1_unchanged() -> None:
    """ram_list_queries registers as READ_ONLY with include_content=false; M1 tools unchanged."""
    server = create_server(_local_settings())
    specs = get_registered_tool_specs(server)
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}

    assert "ram_list_queries" in tools
    assert "ram_get_query_result" not in tools
    spec = specs["ram_list_queries"]
    assert spec.risk_class is ToolRiskClass.READ_ONLY
    assert spec.operation_id == "getQueries"
    assert spec.method == "GET"
    assert spec.path == "/query"
    assert spec.milestone == "2B"

    ann = tools["ram_list_queries"].annotations
    assert ann is not None
    assert ann.read_only_hint is True
    assert ann.destructive_hint is False
    assert ann.idempotent_hint is True

    props = tools["ram_list_queries"].input_schema["properties"]
    assert props["include_content"]["type"] == "boolean"
    assert props["include_content"]["default"] is False

    # Verify the 5 Milestone 1 tools are present and unchanged (no include_content added).
    for m1_name in MILESTONE_1_TOOLS:
        assert m1_name in tools
        assert "include_content" not in tools[m1_name].input_schema.get("properties", {})

    coverage = (REPO_ROOT / "docs" / "openapi-coverage.md").read_text(encoding="utf-8")
    assert "ram_get_query_result" in coverage
    assert "BLOCKED_PENDING_LIVE_VALIDATION" in coverage


async def test_ram_list_queries_default_omits_content_and_opt_in_truncates() -> None:
    """Default call omits content/answer/context/tool_calls; include_content=true truncates."""
    raw_filter = "raw-unmodified-filter-expression"
    long_prompt = f"{SAMPLE_PROMPT} " + ("p" * 400)
    long_answer = f"{SAMPLE_ANSWER} " + ("a" * 400)
    long_ctx = f"{SAMPLE_CONTEXT_TEXT} " + ("c" * 400)
    long_tc = f"{SAMPLE_TOOL_CALL_TEXT} " + ("t" * 400)

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/query").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "count": 3,
                        "items": [_sample_minimized_query("q-1")],
                        "limit": 1,
                        "name": "queries",
                        "start": 0,
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "count": 1,
                        "items": [
                            _sample_minimized_query(
                                "q-2",
                                content=long_prompt,
                                answer=long_answer,
                                context=[{"source": "doc-1", "text": long_ctx}],
                                tool_calls=[{"name": "lookup", "arg": long_tc}],
                            )
                        ],
                        "limit": 100,
                        "name": "queries",
                        "start": 5,
                    },
                ),
            ]
        )

        async with RAMClient(_local_settings(max_field_chars=200)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_default = await client.call_tool("ram_list_queries", {})
                res_with_content = await client.call_tool(
                    "ram_list_queries",
                    {
                        "filter": raw_filter,
                        "limit": 100,
                        "start": 5,
                        "include_content": True,
                    },
                )
                res_over_max = await client.call_tool(
                    "ram_list_queries", {"limit": 101}, raise_on_error=False
                )
                res_zero = await client.call_tool(
                    "ram_list_queries", {"limit": 0}, raise_on_error=False
                )
                res_neg = await client.call_tool(
                    "ram_list_queries", {"start": -1}, raise_on_error=False
                )

    assert route.call_count == 2
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": raw_filter,
        "limit": "100",
        "start": "5",
    }

    # Default call: free-text content fields replaced with omission marker; metadata kept.
    default_serialized = str(res_default.structured_content) + res_default.content[0].text  # type: ignore[union-attr]
    for omitted in (SAMPLE_PROMPT, SAMPLE_ANSWER, SAMPLE_CONTEXT_TEXT, SAMPLE_TOOL_CALL_TEXT):
        assert omitted not in default_serialized
    assert "userEmail" not in default_serialized
    assert "ignored.user@example.invalid" not in default_serialized

    assert res_default.structured_content is not None
    assert res_default.structured_content["include_content"] is False
    assert res_default.structured_content["has_more"] is True
    assert res_default.structured_content["count"] == 3
    item_default = res_default.structured_content["items"][0]
    assert item_default["id"] == "q-1"
    assert item_default["query_session_id"] == "sess-001"
    assert item_default["parent_query_id"] == "parent-001"
    assert item_default["origin"] == "user"
    assert item_default["target"] == "agent"
    assert item_default["target_id"] == {"agentId": "agent-1"}
    assert item_default["error_code"] == 0
    assert item_default["error_text"] is None
    assert item_default["usage_metadata"]["llm_total_tokens"] == 15
    assert item_default["content"] == CONTENT_OMITTED_MARKER
    assert item_default["answer"] == CONTENT_OMITTED_MARKER
    assert item_default["context"] == CONTENT_OMITTED_MARKER
    assert item_default["tool_calls"] == CONTENT_OMITTED_MARKER

    # Opt-in include_content=true: truncated to SAS_RAM_MCP_MAX_FIELD_CHARS (200) with marker.
    assert res_with_content.structured_content is not None
    assert res_with_content.structured_content["include_content"] is True
    assert res_with_content.structured_content["has_more"] is False
    assert res_with_content.structured_content["limit"] == 100
    assert res_with_content.structured_content["start"] == 5
    item_full = res_with_content.structured_content["items"][0]
    assert item_full["id"] == "q-2"
    assert len(item_full["content"]) == 200
    assert item_full["content"].endswith(TRUNCATION_MARKER)
    assert len(item_full["answer"]) == 200
    assert item_full["answer"].endswith(TRUNCATION_MARKER)
    assert len(item_full["context"][0]["text"]) == 200
    assert item_full["context"][0]["text"].endswith(TRUNCATION_MARKER)
    assert len(item_full["tool_calls"][0]["arg"]) == 200
    assert item_full["tool_calls"][0]["arg"].endswith(TRUNCATION_MARKER)
    assert item_full["usage_metadata"]["llm_total_tokens"] == 15

    for bad in (res_over_max, res_zero, res_neg):
        assert bad.is_error is True
        assert "validation_error" in bad.content[0].text  # type: ignore[union-attr]


async def test_ram_list_queries_remote_security_invariants_and_bounds() -> None:
    """ram_list_queries enforces remote token isolation, no cookies/redirects, and byte cap."""
    seen_requests: list[httpx.Request] = []
    call_idx = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        call_idx += 1
        seen_requests.append(request)
        if call_idx == 1:
            return httpx.Response(
                200,
                json={"count": 0, "items": [], "limit": 50, "start": 0},
                headers={"Set-Cookie": "ram_session=do_not_persist; Path=/"},
            )
        if call_idx == 2:
            return httpx.Response(200, json={"count": 0, "items": [], "limit": 50, "start": 0})
        if call_idx == 3:
            return httpx.Response(302, headers={"Location": "https://evil.example.invalid/"})
        if call_idx == 4:
            return httpx.Response(
                403,
                text=f"<html>denied {USER_A_TOKEN}</html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(
            200,
            headers={"content-length": str(MIN_MAX_RESPONSE_BYTES + 1)},
            content=b"x" * (MIN_MAX_RESPONSE_BYTES + 1),
        )

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(LOCAL_FALLBACK_TOKEN),
        mcp_max_response_bytes=MIN_MAX_RESPONSE_BYTES,
        mcp_landing_page_enabled=False,
    )
    verifier = _StaticBearerVerifier({USER_A_TOKEN: "user-a", USER_B_TOKEN: "user-b"})
    server = create_server(
        settings,
        remote=True,
        auth=verifier,
        http_transport=httpx.MockTransport(_handler),
    )
    app = server.http_app(path="/mcp", transport="streamable-http")

    def _make_client(token: str) -> Client[StreamableHttpTransport]:
        def _factory(**kwargs: object) -> httpx.AsyncClient:
            headers = dict(kwargs.pop("headers", None) or {})  # type: ignore[call-overload]
            headers["Authorization"] = f"Bearer {token}"
            return httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                headers=headers,
            )

        return Client(
            StreamableHttpTransport(
                "https://mcp.example.com/mcp",
                httpx_client_factory=_factory,
            )
        )

    async with (
        app.router.lifespan_context(app),
        _make_client(USER_A_TOKEN) as client_a,
        _make_client(USER_B_TOKEN) as client_b,
    ):
        assert (await client_a.call_tool("ram_list_queries", {})).is_error is False
        assert (await client_b.call_tool("ram_list_queries", {})).is_error is False
        res_redir = await client_a.call_tool("ram_list_queries", {}, raise_on_error=False)
        res_403 = await client_a.call_tool("ram_list_queries", {}, raise_on_error=False)
        res_big = await client_a.call_tool("ram_list_queries", {}, raise_on_error=False)

    assert len(seen_requests) == 5
    for req in seen_requests:
        assert req.method == "GET"
        assert req.url.path == "/SASRetrievalAgentManager/api/v1/query"
        assert LOCAL_FALLBACK_TOKEN not in req.headers.get("authorization", "")
        assert "cookie" not in req.headers

    assert seen_requests[0].headers["authorization"] == f"Bearer {USER_A_TOKEN}"
    assert seen_requests[1].headers["authorization"] == f"Bearer {USER_B_TOKEN}"
    assert res_redir.is_error is True
    assert res_403.is_error is True
    err_403 = res_403.content[0].text  # type: ignore[union-attr]
    assert "status=403" in err_403
    assert "operation=getQueries" in err_403
    assert USER_A_TOKEN not in err_403
    assert "<html>" not in err_403
    assert res_big.is_error is True
    err_big = res_big.content[0].text  # type: ignore[union-attr]
    assert "response_too_large" in err_big
    assert "operation=getQueries" in err_big
