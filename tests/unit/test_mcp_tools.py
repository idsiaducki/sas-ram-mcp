"""End-to-end FastMCP Client tests for the five Milestone 1 tools."""

import json

import httpx
import pytest
import respx
from fastmcp import Client
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"


def _make_settings(
    *,
    base_url: str | None = BASE_URL,
    token: str | None = "mcp-test-bearer-token",
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=base_url,
        access_token=SecretStr(token) if token is not None else None,
        request_timeout=10.0,
    )


def _sample_query_response(target: str, target_id: dict[str, object]) -> dict[str, object]:
    return {
        "id": "6fd000e3-5945-40cf-83ef-0c7fc19fcde1",
        "content": "What is a business result?",
        "userEmail": "appadmin@example.com",
        "errorCode": 0,
        "errorText": None,
        "origin": "user",
        "parentQueryId": "parent-001",
        "querySessionId": "21647604-55c0-4283-b5df-7e1c273d86aa",
        "target": target,
        "targetId": target_id,
        "response": {
            "answer": "A business result is a measurable outcome.",
            "context": [{"source": "doc-1"}],
            "toolCalls": [],
            "usageMetadata": {
                "llmCompletionCost": 0.00056,
                "llmCompletionTokens": 28,
                "llmPromptCost": 0.00016,
                "llmPromptTokens": 8,
                "llmTotalCost": 0.00072,
                "llmTotalTokens": 36,
            },
        },
    }


async def test_ram_status_success_and_safe_links() -> None:
    """ram_status returns structured status, version, and snake_case links."""
    root_payload = {
        "version": "1",
        "links": [
            {
                "href": "/",
                "method": "GET",
                "rel": "self",
                "responseType": "application/json",
                "type": "application/json",
                "uri": "/",
            }
        ],
    }

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(return_value=httpx.Response(200, json=root_payload))
        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                result = await client.call_tool("ram_status", {})

    assert result.is_error is False
    assert result.structured_content == {
        "status": "ok",
        "version": "1",
        "links": [
            {
                "rel": "self",
                "method": "GET",
                "href": "/",
                "uri": "/",
                "type": "application/json",
                "response_type": "application/json",
            }
        ],
    }


@pytest.mark.parametrize(
    ("mock_kwargs", "expected_category"),
    [
        (
            {
                "return_value": httpx.Response(
                    401,
                    json={"errorCode": 401, "message": "Invalid credentials."},
                    headers={"x-request-id": "req-401"},
                )
            },
            "authentication_error",
        ),
        ({"side_effect": httpx.ReadTimeout("timed out")}, "timeout_error"),
        ({"side_effect": httpx.ConnectError("refused")}, "transport_error"),
    ],
)
async def test_ram_status_error_translations(
    mock_kwargs: dict[str, object],
    expected_category: str,
) -> None:
    """ram_status translates auth, timeout, and transport errors cleanly."""
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(**mock_kwargs)  # type: ignore[arg-type]
        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                result = await client.call_tool("ram_status", {}, raise_on_error=False)

    assert result.is_error is True
    text = result.content[0].text  # type: ignore[union-attr]
    assert "ram_status" in text
    assert expected_category in text


async def test_ram_status_missing_base_url_translation() -> None:
    """ram_status fails with configuration_error when SAS_RAM_BASE_URL is unset."""
    server = create_server(_make_settings(base_url=None))
    async with Client(server) as client:
        result = await client.call_tool("ram_status", {}, raise_on_error=False)

    assert result.is_error is True
    text = result.content[0].text  # type: ignore[union-attr]
    assert "configuration_error" in text
    assert "SAS_RAM_BASE_URL" in text


async def test_ram_list_agents_pagination_and_errors() -> None:
    """ram_list_agents handles defaults, explicit params, validation, and API errors."""
    payload = {
        "count": 1,
        "items": [
            {
                "id": "agent-1",
                "name": "Weather Agent",
                "description": "Weather assistant",
                "extraApiField": "ignored",
            }
        ],
        "limit": 10,
        "name": "agents",
        "start": 20,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/agents").mock(
            side_effect=[
                httpx.Response(200, json={"count": 0, "items": []}),
                httpx.Response(200, json=payload),
                httpx.Response(
                    400,
                    json={"errorCode": 400, "message": "Invalid filter expression."},
                    headers={"sas-correlator": "corr-agents-400"},
                ),
            ]
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_default = await client.call_tool("ram_list_agents", {})
                res_explicit = await client.call_tool(
                    "ram_list_agents",
                    {"filter": "eq(name,'Weather Agent')", "limit": 10, "start": 20},
                )
                res_bad_limit = await client.call_tool(
                    "ram_list_agents",
                    {"limit": 101},
                    raise_on_error=False,
                )
                res_bad_start = await client.call_tool(
                    "ram_list_agents",
                    {"start": -1},
                    raise_on_error=False,
                )
                res_api_err = await client.call_tool(
                    "ram_list_agents",
                    {"filter": "bad"},
                    raise_on_error=False,
                )

    assert route.call_count == 3
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": "eq(name,'Weather Agent')",
        "limit": "10",
        "start": "20",
    }
    assert dict(route.calls[2].request.url.params) == {
        "filter": "bad",
        "limit": "50",
        "start": "0",
    }
    assert res_default.structured_content == {
        "items": [],
        "count": 0,
        "limit": None,
        "start": None,
        "has_more": False,
        "name": None,
    }
    assert res_explicit.structured_content == {
        "items": [
            {
                "id": "agent-1",
                "name": "Weather Agent",
                "description": "Weather assistant",
            }
        ],
        "count": 1,
        "limit": 10,
        "start": 20,
        "has_more": False,
        "name": "agents",
    }
    assert res_bad_limit.is_error is True
    assert "validation_error" in res_bad_limit.content[0].text  # type: ignore[union-attr]
    assert res_bad_start.is_error is True
    assert "validation_error" in res_bad_start.content[0].text  # type: ignore[union-attr]
    assert res_api_err.is_error is True
    err_text = res_api_err.content[0].text  # type: ignore[union-attr]
    assert "api_error" in err_text
    assert "corr-agents-400" in err_text


async def test_ram_list_collections_pagination_and_errors() -> None:
    """ram_list_collections handles defaults, explicit params, validation, and API errors."""
    payload = {
        "count": 1,
        "items": [
            {
                "id": "col-1",
                "name": "Policies",
                "description": "Internal policy docs",
            }
        ],
        "limit": 25,
        "name": "collections",
        "start": 5,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/collections").mock(
            side_effect=[
                httpx.Response(200, json={"count": 0, "items": []}),
                httpx.Response(200, json=payload),
                httpx.Response(422, json={"errorCode": 422, "message": "Bad query."}),
            ]
        )

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_default = await client.call_tool("ram_list_collections", {})
                res_explicit = await client.call_tool(
                    "ram_list_collections",
                    {"filter": "eq(id,'col-1')", "limit": 25, "start": 5},
                )
                res_bad_limit = await client.call_tool(
                    "ram_list_collections",
                    {"limit": 0},
                    raise_on_error=False,
                )
                res_bad_start = await client.call_tool(
                    "ram_list_collections",
                    {"start": -2},
                    raise_on_error=False,
                )
                res_api_err = await client.call_tool(
                    "ram_list_collections",
                    {"filter": "bad"},
                    raise_on_error=False,
                )

    assert route.call_count == 3
    assert dict(route.calls[0].request.url.params) == {"limit": "50", "start": "0"}
    assert dict(route.calls[1].request.url.params) == {
        "filter": "eq(id,'col-1')",
        "limit": "25",
        "start": "5",
    }

    assert res_default.is_error is False
    assert res_explicit.structured_content == {
        "items": [
            {
                "id": "col-1",
                "name": "Policies",
                "description": "Internal policy docs",
            }
        ],
        "count": 1,
        "limit": 25,
        "start": 5,
        "has_more": False,
        "name": "collections",
    }
    assert res_bad_limit.is_error is True
    assert "validation_error" in res_bad_limit.content[0].text  # type: ignore[union-attr]
    assert res_bad_start.is_error is True
    assert "validation_error" in res_bad_start.content[0].text  # type: ignore[union-attr]
    assert res_api_err.is_error is True
    assert "api_error" in res_api_err.content[0].text  # type: ignore[union-attr]


async def test_ram_query_agent_sync_async_defaults_and_validation() -> None:
    """ram_query_agent defaults to persistent=false, supports explicit persistent=true, no retry."""
    sync_transient = _sample_query_response("agent", {"agentId": "agent-1"})
    sync_transient["querySessionId"] = ""
    sync_persistent = _sample_query_response("agent", {"agentId": "agent-1"})
    async_payload = {"queryId": "async-q-1", "querySessionId": "sess-99"}

    with respx.mock(assert_all_called=True) as router:
        route_default = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "true", "persistent": "false"},
        ).mock(return_value=httpx.Response(201, json=sync_transient))
        route_persistent = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "true", "persistent": "true"},
        ).mock(return_value=httpx.Response(201, json=sync_persistent))
        route_custom = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "false", "persistent": "true"},
        ).mock(return_value=httpx.Response(201, json=async_payload))

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                sync_res = await client.call_tool(
                    "ram_query_agent",
                    {"agent_id": "agent-1", "content": "What is a business result?"},
                )
                pers_res = await client.call_tool(
                    "ram_query_agent",
                    {
                        "agent_id": "agent-1",
                        "content": "Persist this agent query",
                        "persistent": True,
                    },
                )
                async_res = await client.call_tool(
                    "ram_query_agent",
                    {
                        "agent_id": "agent-1",
                        "content": "Run async",
                        "query_session_id": "sess-99",
                        "persistent": True,
                        "synchronous": False,
                    },
                )
                bad_res = await client.call_tool(
                    "ram_query_agent",
                    {"agent_id": "   ", "content": "Prompt"},
                    raise_on_error=False,
                )

    assert route_default.call_count == 1
    assert json.loads(route_default.calls[0].request.content) == {
        "agentId": "agent-1",
        "content": "What is a business result?",
    }
    assert route_persistent.call_count == 1
    assert json.loads(route_persistent.calls[0].request.content) == {
        "agentId": "agent-1",
        "content": "Persist this agent query",
    }
    assert route_custom.call_count == 1
    assert json.loads(route_custom.calls[0].request.content) == {
        "agentId": "agent-1",
        "content": "Run async",
        "querySessionId": "sess-99",
    }

    assert sync_res.structured_content is not None
    sync_obj = sync_res.structured_content["result"]
    assert sync_obj["mode"] == "synchronous"
    assert sync_obj["query_session_id"] == ""
    assert sync_obj["answer"] == "A business result is a measurable outcome."
    assert sync_obj["usage_metadata"]["llm_total_tokens"] == 36

    assert pers_res.structured_content is not None
    assert (
        pers_res.structured_content["result"]["query_session_id"]
        == (sync_persistent["querySessionId"])
    )

    assert async_res.structured_content is not None
    assert async_res.structured_content["result"] == {
        "mode": "asynchronous",
        "query_id": "async-q-1",
        "query_session_id": "sess-99",
    }
    assert bad_res.is_error is True
    assert "validation_error" in bad_res.content[0].text  # type: ignore[union-attr]


async def test_ram_query_agent_no_retry_on_failure() -> None:
    """ram_query_agent does not automatically retry on server error or timeout."""
    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(500, text="<html>boom</html>")
        )
        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(
                    "ram_query_agent",
                    {"agent_id": "agent-1", "content": "Hello"},
                    raise_on_error=False,
                )

    assert route.call_count == 1
    assert res.is_error is True


async def test_ram_query_collections_single_multiple_async_and_validation() -> None:
    """ram_query_collections defaults to persistent=false, supports persistent=true, no retry."""
    sync_one = _sample_query_response("collection", {"configurationIds": ["col-1"]})
    sync_one["querySessionId"] = ""
    sync_many = _sample_query_response("collection", {"configurationIds": ["col-1", "col-2"]})
    sync_persistent = _sample_query_response("collection", {"configurationIds": ["col-1"]})
    async_payload = {"queryId": "async-col-1", "querySessionId": "sess-col"}

    with respx.mock(assert_all_called=True) as router:
        r_one = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "true", "persistent": "false"},
        ).mock(
            side_effect=[
                httpx.Response(201, json=sync_one),
                httpx.Response(201, json=sync_many),
            ]
        )
        r_persistent = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "true", "persistent": "true"},
        ).mock(return_value=httpx.Response(201, json=sync_persistent))
        r_async = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "false", "persistent": "true"},
        ).mock(return_value=httpx.Response(201, json=async_payload))

        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_one = await client.call_tool(
                    "ram_query_collections",
                    {"collection_ids": ["col-1"], "content": "One col"},
                )
                res_many = await client.call_tool(
                    "ram_query_collections",
                    {
                        "collection_ids": ["col-1", "col-2"],
                        "content": "Two cols",
                        "query_session_id": "sess-col",
                    },
                )
                res_pers = await client.call_tool(
                    "ram_query_collections",
                    {
                        "collection_ids": ["col-1"],
                        "content": "Persist col query",
                        "persistent": True,
                    },
                )
                res_async = await client.call_tool(
                    "ram_query_collections",
                    {
                        "collection_ids": ["col-1"],
                        "content": "Async col",
                        "query_session_id": "sess-col",
                        "persistent": True,
                        "synchronous": False,
                    },
                )
                res_empty_list = await client.call_tool(
                    "ram_query_collections",
                    {"collection_ids": [], "content": "Empty list"},
                    raise_on_error=False,
                )
                res_blank_id = await client.call_tool(
                    "ram_query_collections",
                    {"collection_ids": ["col-1", "   "], "content": "Blank id"},
                    raise_on_error=False,
                )

    assert r_one.call_count == 2
    assert json.loads(r_one.calls[0].request.content) == {
        "collectionIds": ["col-1"],
        "content": "One col",
    }
    assert json.loads(r_one.calls[1].request.content) == {
        "collectionIds": ["col-1", "col-2"],
        "content": "Two cols",
        "querySessionId": "sess-col",
    }
    assert r_persistent.call_count == 1
    assert r_async.call_count == 1
    assert res_one.structured_content is not None
    assert res_one.structured_content["result"]["mode"] == "synchronous"
    assert res_one.structured_content["result"]["query_session_id"] == ""
    assert res_many.structured_content is not None
    assert res_many.structured_content["result"]["target_id"] == {
        "configurationIds": ["col-1", "col-2"]
    }
    assert res_pers.structured_content is not None
    assert (
        res_pers.structured_content["result"]["query_session_id"]
        == (sync_persistent["querySessionId"])
    )
    assert res_async.structured_content == {
        "result": {
            "mode": "asynchronous",
            "query_id": "async-col-1",
            "query_session_id": "sess-col",
        }
    }
    assert res_empty_list.is_error is True
    assert "validation_error" in res_empty_list.content[0].text  # type: ignore[union-attr]
    assert res_blank_id.is_error is True
    assert "validation_error" in res_blank_id.content[0].text  # type: ignore[union-attr]


async def test_ram_query_collections_no_retry_on_error() -> None:
    """ram_query_collections does not retry automatically on HTTP error."""
    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(422, json={"errorCode": 422, "message": "Invalid input."})
        )
        async with RAMClient(_make_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(
                    "ram_query_collections",
                    {"collection_ids": ["col-1"], "content": "Test"},
                    raise_on_error=False,
                )

    assert route.call_count == 1
    assert res.is_error is True


async def test_query_tool_schemas_descriptions_and_safety_defaults() -> None:
    """Query tools expose persistent=false schema default, clear caveat, and unchanged gates."""
    async with RAMClient(_make_settings()) as ram_client:
        server = create_server(ram_client=ram_client)
        async with Client(server) as client:
            tools = {tool.name: tool for tool in await client.list_tools()}

    for name in ("ram_query_agent", "ram_query_collections"):
        tool = tools[name]
        props = tool.input_schema["properties"]
        assert props["persistent"]["type"] == "boolean"
        assert props["persistent"]["default"] is False
        assert props["synchronous"]["type"] == "boolean"
        assert props["synchronous"]["default"] is True

        desc = (tool.description or "").lower()
        assert "persistent=false" in desc
        assert "persistent=true" in desc
        assert "transient by default" in desc
        assert "platform, security audit, or observability logs" in desc
        assert "zero logging" not in desc
        assert "no logging" not in desc

    defaults = Settings(_env_file=None)  # type: ignore[call-arg]
    assert defaults.enable_write is False
    assert defaults.enable_destructive is False
    assert defaults.mcp_allow_raw_bearer is False
    assert defaults.verify_ssl is True
