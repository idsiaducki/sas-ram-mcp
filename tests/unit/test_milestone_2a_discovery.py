"""End-to-end tests for Milestone 2A low-sensitivity discovery tools.

Covers ``ram_list_llms`` (``getLlms``), ``ram_list_query_sessions`` (``getQuerySessions``),
and ``ram_list_tags`` (``getTags``) across local and remote Streamable HTTP modes.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.limits import MIN_MAX_RESPONSE_BYTES
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools.registry import ToolRiskClass, get_registered_tool_specs

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
LOCAL_FALLBACK_TOKEN = "LOCAL_FALLBACK_TOKEN_MUST_NOT_BE_USED_2A"
USER_A_TOKEN = "upstream-user-a-token-2a"
USER_B_TOKEN = "upstream-user-b-token-2a"


class _StaticBearerVerifier(TokenVerifier):
    """Test-only TokenVerifier accepting fixed synthetic bearer tokens."""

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


def _local_settings(
    *,
    token: str = "local-test-token-2a",
    max_response_bytes: int = 1_048_576,
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(token),
        mcp_max_response_bytes=max_response_bytes,
    )


def _remote_settings(*, max_response_bytes: int = 1_048_576) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(LOCAL_FALLBACK_TOKEN),
        mcp_max_response_bytes=max_response_bytes,
        mcp_landing_page_enabled=False,
    )


async def test_milestone_2a_registration_annotations_and_risk_class() -> None:
    """Milestone 2A tools register as READ_ONLY with exact operationIds and safe annotations."""
    cfg = _local_settings()
    assert cfg.enable_write is False
    assert cfg.enable_destructive is False

    server = create_server(cfg)
    specs = get_registered_tool_specs(server)
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}

    expected = {
        "ram_list_llms": ("getLlms", "GET", "/llms"),
        "ram_list_query_sessions": ("getQuerySessions", "GET", "/querySessions"),
        "ram_list_tags": ("getTags", "GET", "/tags"),
    }
    for name, (op_id, method, path) in expected.items():
        assert name in tools
        spec = specs[name]
        assert spec.risk_class is ToolRiskClass.READ_ONLY
        assert spec.operation_id == op_id
        assert spec.method == method
        assert spec.path == path
        assert spec.milestone == "2A"

        ann = tools[name].annotations
        assert ann is not None
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False
        assert ann.idempotent_hint is True


async def test_ram_list_llms_happy_path_params_limits_and_pagination() -> None:
    """ram_list_llms supports defaults, optional params, max limit 100, and single-page metadata."""
    full_page_items = [
        {"id": f"llm-{i}", "name": f"model-{i}", "description": "LLM", "type": "azure_openai"}
        for i in range(2)
    ]
    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/llms").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "count": 5,
                        "items": full_page_items,
                        "limit": 2,
                        "name": "llms",
                        "start": 0,
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "count": 1,
                        "items": [
                            {
                                "id": "llm-1",
                                "name": "gpt-4o",
                                "description": "Primary LLM",
                                "type": "azure_openai",
                                "extraField": "ignored",
                            }
                        ],
                        "limit": 100,
                        "name": "llms",
                        "start": 10,
                    },
                ),
            ]
        )

        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_min = await client.call_tool("ram_list_llms", {})
                res_opt = await client.call_tool(
                    "ram_list_llms",
                    {"filter": "name:gpt-4o", "limit": 100, "start": 10},
                )
                res_over_max = await client.call_tool(
                    "ram_list_llms", {"limit": 101}, raise_on_error=False
                )
                res_zero = await client.call_tool(
                    "ram_list_llms", {"limit": 0}, raise_on_error=False
                )
                res_neg_start = await client.call_tool(
                    "ram_list_llms", {"start": -1}, raise_on_error=False
                )

    assert route.call_count == 2
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": "name:gpt-4o",
        "limit": "100",
        "start": "10",
    }
    assert res_min.structured_content is not None
    assert res_min.structured_content["has_more"] is True
    assert res_min.structured_content["count"] == 5
    assert res_opt.structured_content == {
        "items": [
            {
                "id": "llm-1",
                "name": "gpt-4o",
                "description": "Primary LLM",
                "type": "azure_openai",
            }
        ],
        "count": 1,
        "limit": 100,
        "start": 10,
        "has_more": False,
        "name": "llms",
    }
    for bad in (res_over_max, res_zero, res_neg_start):
        assert bad.is_error is True
        assert "validation_error" in bad.content[0].text  # type: ignore[union-attr]


async def test_ram_list_query_sessions_happy_path_sort_by_and_validation() -> None:
    """ram_list_query_sessions passes filter, sort_by->sortBy, limit, start and validates bounds."""
    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/querySessions").mock(
            side_effect=[
                httpx.Response(200, json={"count": 0, "items": [], "limit": 50, "start": 0}),
                httpx.Response(
                    200,
                    json={
                        "count": 1,
                        "items": [
                            {
                                "id": "sess-1",
                                "title": "Weather inquiry",
                                "insertTimestamp": "2026-01-01T00:00:00Z",
                                "updateTimestamp": "2026-01-01T01:00:00Z",
                            }
                        ],
                        "limit": 100,
                        "name": "querySessions",
                        "start": 5,
                    },
                ),
            ]
        )

        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_min = await client.call_tool("ram_list_query_sessions", {})
                res_opt = await client.call_tool(
                    "ram_list_query_sessions",
                    {
                        "filter": "title:Weather",
                        "sort_by": "updateTimestamp:descending",
                        "limit": 100,
                        "start": 5,
                    },
                )
                res_bad_limit = await client.call_tool(
                    "ram_list_query_sessions", {"limit": 101}, raise_on_error=False
                )
                res_bad_start = await client.call_tool(
                    "ram_list_query_sessions", {"start": -2}, raise_on_error=False
                )

    assert route.call_count == 2
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": "title:Weather",
        "sortBy": "updateTimestamp:descending",
        "limit": "100",
        "start": "5",
    }
    assert res_min.structured_content is not None
    assert res_min.structured_content["has_more"] is False
    assert res_opt.structured_content == {
        "items": [
            {
                "id": "sess-1",
                "title": "Weather inquiry",
                "insert_timestamp": "2026-01-01T00:00:00Z",
                "update_timestamp": "2026-01-01T01:00:00Z",
            }
        ],
        "count": 1,
        "limit": 100,
        "start": 5,
        "has_more": False,
        "name": "querySessions",
    }
    for bad in (res_bad_limit, res_bad_start):
        assert bad.is_error is True
        assert "validation_error" in bad.content[0].text  # type: ignore[union-attr]


async def test_ram_list_tags_happy_path_params_limits_and_pagination() -> None:
    """ram_list_tags maps GET /tags, supports global and source-scoped tags, validates bounds."""
    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/tags").mock(
            side_effect=[
                httpx.Response(200, json={"count": 0, "items": [], "limit": 50, "start": 0}),
                httpx.Response(
                    200,
                    json={
                        "count": 2,
                        "items": [
                            {
                                "id": "tag-1",
                                "name": "public",
                                "description": "Global tag",
                            },
                            {
                                "id": "tag-2",
                                "name": "alpha",
                                "description": "Source tag",
                                "sourceId": "src-1",
                            },
                        ],
                        "limit": 2,
                        "name": "sourceFileTags",
                        "start": 0,
                    },
                ),
            ]
        )

        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_min = await client.call_tool("ram_list_tags", {})
                res_opt = await client.call_tool(
                    "ram_list_tags",
                    {"filter": "sourceId:src-1", "limit": 2, "start": 0},
                )
                res_bad_limit = await client.call_tool(
                    "ram_list_tags", {"limit": 101}, raise_on_error=False
                )
                res_bad_start = await client.call_tool(
                    "ram_list_tags", {"start": -1}, raise_on_error=False
                )

    assert route.call_count == 2
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": "sourceId:src-1",
        "limit": "2",
        "start": "0",
    }
    assert res_min.structured_content is not None
    assert res_min.structured_content["has_more"] is False
    assert res_opt.structured_content == {
        "items": [
            {"id": "tag-1", "name": "public", "description": "Global tag", "source_id": None},
            {"id": "tag-2", "name": "alpha", "description": "Source tag", "source_id": "src-1"},
        ],
        "count": 2,
        "limit": 2,
        "start": 0,
        "has_more": True,
        "name": "sourceFileTags",
    }
    for bad in (res_bad_limit, res_bad_start):
        assert bad.is_error is True
        assert "validation_error" in bad.content[0].text  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("tool_name", "expected_path", "expected_op"),
    [
        ("ram_list_llms", "/SASRetrievalAgentManager/api/v1/llms", "getLlms"),
        (
            "ram_list_query_sessions",
            "/SASRetrievalAgentManager/api/v1/querySessions",
            "getQuerySessions",
        ),
        ("ram_list_tags", "/SASRetrievalAgentManager/api/v1/tags", "getTags"),
    ],
)
async def test_milestone_2a_remote_security_invariants_and_bounds(
    tool_name: str,
    expected_path: str,
    expected_op: str,
) -> None:
    """Every 2A tool enforces request-scoped auth, no fallback/cookies/redirects, and byte cap."""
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
            return httpx.Response(
                302,
                headers={"Location": "https://attacker.example.invalid/steal"},
            )
        if call_idx == 4:
            return httpx.Response(
                500,
                text=f"<html>leak {USER_A_TOKEN}</html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(
            200,
            headers={"content-length": str(MIN_MAX_RESPONSE_BYTES + 10)},
            content=b"x" * (MIN_MAX_RESPONSE_BYTES + 10),
        )

    transport = httpx.MockTransport(_handler)
    verifier = _StaticBearerVerifier({USER_A_TOKEN: "user-a", USER_B_TOKEN: "user-b"})
    server = create_server(
        _remote_settings(max_response_bytes=MIN_MAX_RESPONSE_BYTES),
        remote=True,
        auth=verifier,
        http_transport=transport,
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
        res_a = await client_a.call_tool(tool_name, {})
        assert res_a.is_error is False
        res_b = await client_b.call_tool(tool_name, {})
        assert res_b.is_error is False
        res_redir = await client_a.call_tool(tool_name, {}, raise_on_error=False)
        res_500 = await client_a.call_tool(tool_name, {}, raise_on_error=False)
        res_big = await client_a.call_tool(tool_name, {}, raise_on_error=False)

    assert len(seen_requests) == 5
    for req in seen_requests:
        assert req.method == "GET"
        assert req.url.path == expected_path
        assert LOCAL_FALLBACK_TOKEN not in req.headers.get("authorization", "")
        assert "cookie" not in req.headers

    assert seen_requests[0].headers["authorization"] == f"Bearer {USER_A_TOKEN}"
    assert seen_requests[1].headers["authorization"] == f"Bearer {USER_B_TOKEN}"

    # 302 was NOT followed (only 1 request for call 3; non-JSON redirect body fails safely)
    assert res_redir.is_error is True
    assert expected_op in res_redir.content[0].text  # type: ignore[union-attr]

    # 500 HTML error is sanitized
    assert res_500.is_error is True
    err_500 = res_500.content[0].text  # type: ignore[union-attr]
    assert "api_error" in err_500
    assert f"operation={expected_op}" in err_500
    assert USER_A_TOKEN not in err_500
    assert "<html>" not in err_500

    # Oversized response is rejected before JSON parsing
    assert res_big.is_error is True
    err_big = res_big.content[0].text  # type: ignore[union-attr]
    assert "response_too_large" in err_big
    assert f"operation={expected_op}" in err_big
    assert "status=200" in err_big
