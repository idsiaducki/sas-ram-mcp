"""End-to-end tests for Milestone 2C sensitive observability tools.

Covers ``ram_list_llm_calls`` (``getLlmCalls``), ``ram_list_retrieval_calls``
(``getRetrievalCalls``), and ``ram_list_tool_calls`` (``getToolCalls``), including
default content omission (``include_content=false``), field truncation
(``SAS_RAM_MCP_MAX_FIELD_CHARS``), response byte caps, and remote security invariants.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.limits import (
    CONTENT_OMITTED_MARKER,
    DEFAULT_MAX_FIELD_CHARS,
    MAX_MAX_FIELD_CHARS,
    MIN_MAX_FIELD_CHARS,
    MIN_MAX_RESPONSE_BYTES,
    TRUNCATION_MARKER,
)
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools.registry import ToolRiskClass, get_registered_tool_specs

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
LOCAL_FALLBACK_TOKEN = "LOCAL_FALLBACK_TOKEN_MUST_NOT_BE_USED_2C"
USER_A_TOKEN = "upstream-user-a-token-2c"
USER_B_TOKEN = "upstream-user-b-token-2c"

SENSITIVE_PROMPT = "SENSITIVE_PROMPT_TEXT_NEVER_BY_DEFAULT_1111"
SENSITIVE_ANSWER = "SENSITIVE_LLM_OUTPUT_NEVER_BY_DEFAULT_2222"
SENSITIVE_TOOL_ARG = "SENSITIVE_TOOL_ARG_NEVER_BY_DEFAULT_3333"
SENSITIVE_PAGE_CONTENT = "SENSITIVE_RETRIEVED_PAGE_CONTENT_4444"
SENSITIVE_TOOL_RESULT = "SENSITIVE_TOOL_RESULT_TEXT_5555"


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


def _local_settings(
    *,
    max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
    max_response_bytes: int = 1_048_576,
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr("local-token-2c"),
        mcp_max_field_chars=max_field_chars,
        mcp_max_response_bytes=max_response_bytes,
    )


def test_max_field_chars_setting_defaults_and_range() -> None:
    """SAS_RAM_MCP_MAX_FIELD_CHARS defaults to 2000 and enforces 200..20000 (no bools)."""
    default_cfg = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_cfg.mcp_max_field_chars == 2_000 == DEFAULT_MAX_FIELD_CHARS

    assert (
        Settings(_env_file=None, mcp_max_field_chars=MIN_MAX_FIELD_CHARS).mcp_max_field_chars  # type: ignore[call-arg]
        == 200
    )
    assert (
        Settings(_env_file=None, mcp_max_field_chars=MAX_MAX_FIELD_CHARS).mcp_max_field_chars  # type: ignore[call-arg]
        == 20_000
    )

    for invalid in (0, -5, 199, 20_001, True, False):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, mcp_max_field_chars=invalid)  # type: ignore[call-arg]


async def test_milestone_2c_registration_annotations_and_schema_defaults() -> None:
    """All 2C tools register as READ_ONLY with include_content defaulting to false."""
    server = create_server(_local_settings())
    specs = get_registered_tool_specs(server)
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}

    expected = {
        "ram_list_llm_calls": ("getLlmCalls", "GET", "/llmCalls"),
        "ram_list_retrieval_calls": ("getRetrievalCalls", "GET", "/retrievalCalls"),
        "ram_list_tool_calls": ("getToolCalls", "GET", "/toolCalls"),
    }
    for name, (op_id, method, path) in expected.items():
        assert name in tools
        spec = specs[name]
        assert spec.risk_class is ToolRiskClass.READ_ONLY
        assert spec.operation_id == op_id
        assert spec.method == method
        assert spec.path == path
        assert spec.milestone == "2C"

        ann = tools[name].annotations
        assert ann is not None
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False
        assert ann.idempotent_hint is True

        props = tools[name].input_schema["properties"]
        assert props["include_content"]["type"] == "boolean"
        assert props["include_content"]["default"] is False


async def test_ram_list_llm_calls_default_omission_truncation_and_validation() -> None:
    """ram_list_llm_calls omits content by default, truncates when opted in, validates bounds."""
    long_prompt = f"{SENSITIVE_PROMPT}:" + ("P" * 500)
    long_answer = f"{SENSITIVE_ANSWER}:" + ("A" * 500)
    long_tool_arg = f"{SENSITIVE_TOOL_ARG}:" + ("T" * 500)
    payload = {
        "count": 2,
        "items": [
            {
                "id": "llm-call-1",
                "llmId": "llm-1",
                "parentQueryId": "q-1",
                "promptTokens": 15,
                "completionTokens": 25,
                "promptCost": 0.0003,
                "completionCost": 0.0005,
                "input": {
                    "content": long_prompt,
                    "modelName": "gpt-4o",
                    "modelProvider": "azure",
                    "temperature": 0.7,
                },
                "output": {
                    "response": long_answer,
                    "toolCalls": [{"name": "search", "args": {"q": long_tool_arg}}],
                },
            }
        ],
        "limit": 1,
        "name": "llmCalls",
        "start": 0,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/llmCalls").mock(
            return_value=httpx.Response(200, json=payload)
        )
        async with RAMClient(_local_settings(max_field_chars=200)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_default = await client.call_tool("ram_list_llm_calls", {})
                res_with_content = await client.call_tool(
                    "ram_list_llm_calls",
                    {
                        "filter": "parentQueryId:q-1",
                        "limit": 100,
                        "start": 0,
                        "include_content": True,
                    },
                )
                res_bad_limit = await client.call_tool(
                    "ram_list_llm_calls", {"limit": 101}, raise_on_error=False
                )

    assert route.call_count == 2
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": "parentQueryId:q-1",
        "limit": "100",
        "start": "0",
    }

    # Default call: ZERO free-text content returned, metadata preserved.
    default_serialized = str(res_default.structured_content) + res_default.content[0].text  # type: ignore[union-attr]
    for secret in (SENSITIVE_PROMPT, SENSITIVE_ANSWER, SENSITIVE_TOOL_ARG):
        assert secret not in default_serialized
    assert res_default.structured_content is not None
    assert res_default.structured_content["include_content"] is False
    assert res_default.structured_content["has_more"] is True
    item_default = res_default.structured_content["items"][0]
    assert item_default["id"] == "llm-call-1"
    assert item_default["llm_id"] == "llm-1"
    assert item_default["parent_query_id"] == "q-1"
    assert item_default["model_name"] == "gpt-4o"
    assert item_default["model_provider"] == "azure"
    assert item_default["prompt_tokens"] == 15
    assert item_default["completion_tokens"] == 25
    assert item_default["prompt_cost"] == 0.0003
    assert item_default["completion_cost"] == 0.0005
    assert item_default["input_content"] == CONTENT_OMITTED_MARKER
    assert item_default["output_response"] == CONTENT_OMITTED_MARKER
    assert item_default["output_tool_calls"] == CONTENT_OMITTED_MARKER

    # include_content=true: truncated to max_field_chars (200) with explicit marker.
    assert res_with_content.structured_content is not None
    assert res_with_content.structured_content["include_content"] is True
    item_full = res_with_content.structured_content["items"][0]
    assert len(item_full["input_content"]) == 200
    assert item_full["input_content"].endswith(TRUNCATION_MARKER)
    assert len(item_full["output_response"]) == 200
    assert item_full["output_response"].endswith(TRUNCATION_MARKER)
    nested_q = item_full["output_tool_calls"][0]["args"]["q"]
    assert len(nested_q) == 200
    assert nested_q.endswith(TRUNCATION_MARKER)

    assert res_bad_limit.is_error is True
    assert "validation_error" in res_bad_limit.content[0].text  # type: ignore[union-attr]


async def test_ram_list_retrieval_calls_default_omission_truncation_and_validation() -> None:
    """ram_list_retrieval_calls omits prompts and pageContent by default and truncates on opt-in."""
    long_prompt = f"{SENSITIVE_PROMPT}:" + ("Q" * 400)
    long_page = f"{SENSITIVE_PAGE_CONTENT}:" + ("D" * 400)
    payload = {
        "count": 1,
        "items": [
            {
                "id": "ret-call-1",
                "parentQueryId": "q-1",
                "completionTokens": 25,
                "completionCost": 0.0005,
                "input": {"content": long_prompt},
                "output": {
                    "documents": [
                        {
                            "id": "doc-1",
                            "metadata": {"source": "handbook"},
                            "pageContent": long_page,
                            "type": "Document",
                        }
                    ]
                },
            }
        ],
        "limit": 50,
        "name": "retrievalCalls",
        "start": 0,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/retrievalCalls").mock(
            return_value=httpx.Response(200, json=payload)
        )
        async with RAMClient(_local_settings(max_field_chars=200)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_default = await client.call_tool("ram_list_retrieval_calls", {})
                res_content = await client.call_tool(
                    "ram_list_retrieval_calls",
                    {
                        "filter": "parentQueryId:q-1",
                        "limit": 10,
                        "start": 0,
                        "include_content": True,
                    },
                )
                res_bad = await client.call_tool(
                    "ram_list_retrieval_calls", {"limit": 0}, raise_on_error=False
                )

    assert route.call_count == 2
    default_serialized = str(res_default.structured_content) + res_default.content[0].text  # type: ignore[union-attr]
    assert SENSITIVE_PROMPT not in default_serialized
    assert SENSITIVE_PAGE_CONTENT not in default_serialized
    assert res_default.structured_content is not None
    item_def = res_default.structured_content["items"][0]
    assert item_def["id"] == "ret-call-1"
    assert item_def["parent_query_id"] == "q-1"
    assert item_def["completion_tokens"] == 25
    assert item_def["completion_cost"] == 0.0005
    assert item_def["input"] == CONTENT_OMITTED_MARKER
    assert item_def["output"] == CONTENT_OMITTED_MARKER
    assert res_default.structured_content["has_more"] is False

    assert res_content.structured_content is not None
    item_full = res_content.structured_content["items"][0]
    assert len(item_full["input"]["content"]) == 200
    assert item_full["input"]["content"].endswith(TRUNCATION_MARKER)
    doc_page = item_full["output"]["documents"][0]["pageContent"]
    assert len(doc_page) == 200
    assert doc_page.endswith(TRUNCATION_MARKER)

    assert res_bad.is_error is True
    assert "validation_error" in res_bad.content[0].text  # type: ignore[union-attr]


async def test_ram_list_tool_calls_default_omission_truncation_and_validation() -> None:
    """ram_list_tool_calls omits inputs/outputs by default while keeping status and metadata."""
    long_arg = f"{SENSITIVE_TOOL_ARG}:" + ("I" * 400)
    long_out = f"{SENSITIVE_TOOL_RESULT}:" + ("O" * 400)
    payload = {
        "count": 1,
        "items": [
            {
                "id": "tool-call-1",
                "parentQueryId": "q-1",
                "toolServerId": "srv-1",
                "toolName": "ask_question",
                "cost": 0.0001,
                "input": {"question": long_arg},
                "output": {
                    "isError": False,
                    "content": [{"type": "text", "text": long_out}],
                    "structuredContent": {"result": long_out},
                },
            }
        ],
        "limit": 50,
        "name": "toolCalls",
        "start": 0,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/toolCalls").mock(
            return_value=httpx.Response(200, json=payload)
        )
        async with RAMClient(_local_settings(max_field_chars=200)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_default = await client.call_tool("ram_list_tool_calls", {})
                res_content = await client.call_tool(
                    "ram_list_tool_calls",
                    {
                        "filter": "toolName:ask_question",
                        "limit": 100,
                        "start": 0,
                        "include_content": True,
                    },
                )
                res_bad = await client.call_tool(
                    "ram_list_tool_calls", {"start": -1}, raise_on_error=False
                )

    assert route.call_count == 2
    default_serialized = str(res_default.structured_content) + res_default.content[0].text  # type: ignore[union-attr]
    assert SENSITIVE_TOOL_ARG not in default_serialized
    assert SENSITIVE_TOOL_RESULT not in default_serialized
    assert res_default.structured_content is not None
    item_def = res_default.structured_content["items"][0]
    assert item_def["id"] == "tool-call-1"
    assert item_def["tool_server_id"] == "srv-1"
    assert item_def["tool_name"] == "ask_question"
    assert item_def["cost"] == 0.0001
    assert item_def["output_is_error"] is False
    assert item_def["input"] == CONTENT_OMITTED_MARKER
    assert item_def["output_content"] == CONTENT_OMITTED_MARKER
    assert item_def["output_structured_content"] == CONTENT_OMITTED_MARKER

    assert res_content.structured_content is not None
    item_full = res_content.structured_content["items"][0]
    assert len(item_full["input"]["question"]) == 200
    assert item_full["input"]["question"].endswith(TRUNCATION_MARKER)
    assert len(item_full["output_content"][0]["text"]) == 200
    assert item_full["output_content"][0]["text"].endswith(TRUNCATION_MARKER)
    assert len(item_full["output_structured_content"]["result"]) == 200
    assert item_full["output_structured_content"]["result"].endswith(TRUNCATION_MARKER)

    assert res_bad.is_error is True
    assert "validation_error" in res_bad.content[0].text  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("tool_name", "expected_path", "expected_op"),
    [
        ("ram_list_llm_calls", "/SASRetrievalAgentManager/api/v1/llmCalls", "getLlmCalls"),
        (
            "ram_list_retrieval_calls",
            "/SASRetrievalAgentManager/api/v1/retrievalCalls",
            "getRetrievalCalls",
        ),
        ("ram_list_tool_calls", "/SASRetrievalAgentManager/api/v1/toolCalls", "getToolCalls"),
    ],
)
async def test_milestone_2c_remote_security_invariants_and_response_byte_limit(
    tool_name: str,
    expected_path: str,
    expected_op: str,
) -> None:
    """Every 2C tool enforces request-scoped auth, no fallback/cookies/redirects, and byte cap."""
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
                502,
                text=f"<html>leak {USER_A_TOKEN}</html>",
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
        assert (await client_a.call_tool(tool_name, {})).is_error is False
        assert (await client_b.call_tool(tool_name, {})).is_error is False
        res_redir = await client_a.call_tool(tool_name, {}, raise_on_error=False)
        res_502 = await client_a.call_tool(tool_name, {}, raise_on_error=False)
        res_big = await client_a.call_tool(tool_name, {}, raise_on_error=False)

    assert len(seen_requests) == 5
    for req in seen_requests:
        assert req.method == "GET"
        assert req.url.path == expected_path
        assert LOCAL_FALLBACK_TOKEN not in req.headers.get("authorization", "")
        assert "cookie" not in req.headers

    assert seen_requests[0].headers["authorization"] == f"Bearer {USER_A_TOKEN}"
    assert seen_requests[1].headers["authorization"] == f"Bearer {USER_B_TOKEN}"
    assert res_redir.is_error is True
    assert res_502.is_error is True
    err_502 = res_502.content[0].text  # type: ignore[union-attr]
    assert f"operation={expected_op}" in err_502
    assert USER_A_TOKEN not in err_502
    assert "<html>" not in err_502
    assert res_big.is_error is True
    err_big = res_big.content[0].text  # type: ignore[union-attr]
    assert "response_too_large" in err_big
    assert f"operation={expected_op}" in err_big
