"""RAMClient POST /query tests for agent and collection queries."""

import json

import httpx
import pytest
import respx
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import RamApiError, RamAuthenticationError, RamTimeoutError
from sas_ram_mcp.ram_client import AsyncQueryResponse, QueryResponse, RAMClient

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"


def _make_settings(token: str = "query-token") -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(token),
        request_timeout=10.0,
    )


def _sample_query_response(target: str, target_id: dict[str, object]) -> dict[str, object]:
    return {
        "id": "6fd000e3-5945-40cf-83ef-0c7fc19fcde1",
        "content": "What is a business result?",
        "userEmail": "appadmin@example.com",
        "errorCode": 0,
        "querySessionId": "21647604-55c0-4283-b5df-7e1c273d86aa",
        "origin": "user",
        "parentQueryId": None,
        "target": target,
        "targetId": target_id,
        "response": {
            "answer": "A business result is a measurable outcome.",
            "context": [],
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


async def test_query_agent_exact_request_and_optional_session_omission() -> None:
    """POST /query for agent sends exact URL, query params, and omits None session."""
    response_payload = _sample_query_response(
        "agent",
        {"agentId": "6fd000e3-5945-40cf-83ef-0c7fc19fcde1"},
    )

    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(201, json=response_payload)
        )
        async with RAMClient(_make_settings()) as client:
            result = await client.query_agent(
                agent_id="6fd000e3-5945-40cf-83ef-0c7fc19fcde1",
                content="What is the weather like today?",
            )

    assert route.call_count == 1
    req = route.calls[0].request
    assert str(req.url) == f"{BASE_URL}/query?synchronous=true&persistent=false"
    assert req.headers["content-type"] == "application/json"
    assert json.loads(req.content) == {
        "agentId": "6fd000e3-5945-40cf-83ef-0c7fc19fcde1",
        "content": "What is the weather like today?",
    }
    assert isinstance(result, QueryResponse)
    assert result.response is not None
    assert result.response.answer == "A business result is a measurable outcome."
    assert result.response.usage_metadata is not None
    assert result.response.usage_metadata.llm_total_tokens == 36


async def test_query_agent_includes_session_id_and_persistent_override() -> None:
    """POST /query for agent includes querySessionId and supports explicit persistent=True."""
    response_payload = _sample_query_response(
        "agent",
        {"agentId": "agent-1"},
    )

    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(200, json=response_payload)
        )
        async with RAMClient(_make_settings()) as client:
            await client.query_agent(
                agent_id="agent-1",
                content="Follow-up question",
                query_session_id="4fd000e3-5945-40cf-83ef-0c7fc19fcde1",
                persistent=True,
            )

    req = route.calls[0].request
    assert dict(req.url.params) == {"synchronous": "true", "persistent": "true"}
    assert json.loads(req.content) == {
        "agentId": "agent-1",
        "content": "Follow-up question",
        "querySessionId": "4fd000e3-5945-40cf-83ef-0c7fc19fcde1",
    }


async def test_query_agent_async_response_parsing() -> None:
    """POST /query parses AsyncQueryResponse when synchronous=False."""
    async_payload = {
        "queryId": "6fd000e3-5945-40cf-83ef-0c7fc19fcde1",
        "querySessionId": "4fd000e3-5945-40cf-83ef-0c7fc19fcde1",
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(201, json=async_payload)
        )
        async with RAMClient(_make_settings()) as client:
            result = await client.query_agent(
                agent_id="agent-1",
                content="Run async",
                synchronous=False,
            )

    assert dict(route.calls[0].request.url.params) == {
        "synchronous": "false",
        "persistent": "false",
    }
    assert isinstance(result, AsyncQueryResponse)
    assert result.query_id == "6fd000e3-5945-40cf-83ef-0c7fc19fcde1"


@pytest.mark.parametrize("bad_agent_id", ["", "   ", "\t\n"])
async def test_query_agent_rejects_empty_agent_id(bad_agent_id: str) -> None:
    """Empty or whitespace-only agent_id is rejected locally without HTTP calls."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(ValidationError):
                await client.query_agent(agent_id=bad_agent_id, content="Hello")
        assert router.calls.call_count == 0


@pytest.mark.parametrize("bad_content", ["", "   ", "\n"])
async def test_query_agent_rejects_empty_content(bad_content: str) -> None:
    """Empty or whitespace-only content is rejected locally without HTTP calls."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(ValidationError):
                await client.query_agent(agent_id="agent-1", content=bad_content)
        assert router.calls.call_count == 0


@pytest.mark.parametrize(
    ("status_code", "expected_exc"),
    [
        (400, RamApiError),
        (401, RamAuthenticationError),
        (422, RamApiError),
    ],
)
async def test_query_agent_error_mappings_and_no_retry(
    status_code: int,
    expected_exc: type[RamApiError],
) -> None:
    """POST /query for agent maps 400, 401, and 422 without automatic retry."""
    error_payload = {
        "details": ["correlator: 123e4567-e89b-12d3-a456-426614174000"],
        "errorCode": status_code,
        "httpStatusCode": status_code,
        "message": f"Error {status_code}",
        "version": 2,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(status_code, json=error_payload)
        )
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(expected_exc) as exc_info:
                await client.query_agent(agent_id="agent-1", content="Hello")

    assert route.call_count == 1
    assert exc_info.value.status_code == status_code
    assert exc_info.value.error_code == status_code
    assert exc_info.value.operation == "createQuery"


async def test_query_agent_timeout_does_not_retry() -> None:
    """POST /query timeout raises RamTimeoutError and does not retry."""
    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(side_effect=httpx.ReadTimeout("timeout"))
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(RamTimeoutError):
                await client.query_agent(agent_id="agent-1", content="Hello")

    assert route.call_count == 1


@pytest.mark.parametrize(
    "collection_ids",
    [
        ["079b46b9-fbc4-44ce-8cb1-163330e4d812"],
        ["079b46b9-fbc4-44ce-8cb1-163330e4d812", "86cc0aae-04ed-4e0f-97d2-53e8b7dc9881"],
    ],
)
async def test_query_collections_single_and_multiple(collection_ids: list[str]) -> None:
    """POST /query for collections sends exact URL, params, and camelCase JSON body."""
    response_payload = _sample_query_response(
        "collection",
        {"configurationIds": collection_ids},
    )

    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(201, json=response_payload)
        )
        async with RAMClient(_make_settings()) as client:
            result = await client.query_collections(
                collection_ids=collection_ids,
                content="What is the weather like today?",
                query_session_id="4fd000e3-5945-40cf-83ef-0c7fc19fcde1",
            )

    assert route.call_count == 1
    req = route.calls[0].request
    assert str(req.url) == f"{BASE_URL}/query?synchronous=true&persistent=false"
    assert req.headers["content-type"] == "application/json"
    assert json.loads(req.content) == {
        "collectionIds": collection_ids,
        "content": "What is the weather like today?",
        "querySessionId": "4fd000e3-5945-40cf-83ef-0c7fc19fcde1",
    }
    assert isinstance(result, QueryResponse)
    assert result.target == "collection"


async def test_query_collections_explicit_persistent_true_and_empty_session_response() -> None:
    """POST /query supports explicit persistent=True and handles empty querySessionId."""
    transient_payload = _sample_query_response("collection", {"configurationIds": ["col-1"]})
    transient_payload["querySessionId"] = ""
    persistent_payload = _sample_query_response("collection", {"configurationIds": ["col-1"]})

    with respx.mock(assert_all_called=True) as router:
        r_transient = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "true", "persistent": "false"},
        ).mock(return_value=httpx.Response(201, json=transient_payload))
        r_persistent = router.post(
            f"{BASE_URL}/query",
            params={"synchronous": "true", "persistent": "true"},
        ).mock(return_value=httpx.Response(201, json=persistent_payload))

        async with RAMClient(_make_settings()) as client:
            transient_res = await client.query_collections(
                collection_ids=["col-1"],
                content="Transient collection query",
            )
            persistent_res = await client.query_collections(
                collection_ids=["col-1"],
                content="Persistent collection query",
                persistent=True,
            )

    assert r_transient.call_count == 1
    assert r_persistent.call_count == 1
    assert isinstance(transient_res, QueryResponse)
    assert transient_res.query_session_id == ""
    assert isinstance(persistent_res, QueryResponse)
    assert persistent_res.query_session_id == persistent_payload["querySessionId"]


@pytest.mark.parametrize(
    "bad_collection_ids",
    [
        [],
        [""],
        ["   "],
        ["valid-id", ""],
        ["valid-id", "  \t "],
    ],
)
async def test_query_collections_rejects_empty_or_blank_ids(
    bad_collection_ids: list[str],
) -> None:
    """Empty collection lists and blank collection IDs are rejected locally."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(ValidationError):
                await client.query_collections(
                    collection_ids=bad_collection_ids,
                    content="Valid question",
                )
        assert router.calls.call_count == 0


async def test_query_collections_rejects_empty_content() -> None:
    """Empty content for collection query is rejected locally without HTTP calls."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(ValidationError):
                await client.query_collections(collection_ids=["col-1"], content="   ")
        assert router.calls.call_count == 0


@pytest.mark.parametrize("status_code", [400, 422])
async def test_query_collections_error_mappings_and_no_retry(status_code: int) -> None:
    """POST /query for collections maps 400 and 422 without automatic retry."""
    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/query").mock(
            return_value=httpx.Response(
                status_code,
                json={
                    "details": ["correlator: abc"],
                    "errorCode": status_code,
                    "httpStatusCode": status_code,
                    "message": "Invalid collection query.",
                    "version": 2,
                },
            )
        )
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(RamApiError) as exc_info:
                await client.query_collections(
                    collection_ids=["col-1"],
                    content="Hello collections",
                )

    assert route.call_count == 1
    assert exc_info.value.status_code == status_code
    assert exc_info.value.operation == "createQuery"


async def test_get_uses_request_timeout_and_post_query_uses_query_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET ops use SAS_RAM_REQUEST_TIMEOUT while POST /query ops use SAS_RAM_QUERY_TIMEOUT."""
    monkeypatch.setenv("SAS_RAM_REQUEST_TIMEOUT", "22.0")
    monkeypatch.setenv("SAS_RAM_QUERY_TIMEOUT", "185.0")
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr("timeout-test-token"),
    )
    assert settings.request_timeout == 22.0
    assert settings.query_timeout == 185.0

    agent_resp = _sample_query_response("agent", {"agentId": "agent-1"})
    col_resp = _sample_query_response("collection", {"configurationIds": ["col-1"]})

    with respx.mock(assert_all_called=True) as router:
        r_root = router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"version": "1", "links": []})
        )
        r_agents = router.get(f"{BASE_URL}/agents").mock(
            return_value=httpx.Response(200, json={"count": 0, "items": []})
        )
        r_cols = router.get(f"{BASE_URL}/collections").mock(
            return_value=httpx.Response(200, json={"count": 0, "items": []})
        )
        r_query = router.post(f"{BASE_URL}/query").mock(
            side_effect=[
                httpx.Response(201, json=agent_resp),
                httpx.Response(201, json=col_resp),
            ]
        )

        async with RAMClient(settings) as client:
            http_client = client._http
            await client.get_root()
            await client.list_agents()
            await client.list_collections()
            await client.query_agent(agent_id="agent-1", content="Hello agent")
            await client.query_collections(collection_ids=["col-1"], content="Hello cols")
            assert client._http is http_client

    for route in (r_root, r_agents, r_cols):
        timeout_ext = route.calls[0].request.extensions["timeout"]
        assert timeout_ext["read"] == 22.0

    assert r_query.call_count == 2
    for call in r_query.calls:
        timeout_ext = call.request.extensions["timeout"]
        assert timeout_ext["read"] == 185.0
