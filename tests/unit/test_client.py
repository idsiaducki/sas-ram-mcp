"""RAMClient construction, URL contract, root, discovery, and error-mapping tests."""

import httpx
import pytest
import respx
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.auth import BearerTokenAuthProvider, NullAuthProvider
from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import (
    ConfigurationError,
    RamApiError,
    RamAuthenticationError,
    RamTimeoutError,
    RamTransportError,
)
from sas_ram_mcp.ram_client import (
    AgentCollectionResponse,
    CollectionCollectionResponse,
    RAMClient,
    RootResponse,
)

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"


def _make_settings(
    *,
    base_url: str | None = BASE_URL,
    token: str | None = "test-bearer-token",
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=base_url,
        access_token=SecretStr(token) if token is not None else None,
        request_timeout=15.0,
    )


async def test_ram_client_construction_makes_no_network_calls() -> None:
    """Constructing and closing RAMClient must not perform any HTTP requests."""
    settings = _make_settings()

    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(settings) as client:
            assert client.base_url == BASE_URL
            assert client.require_base_url() == BASE_URL
            assert client.is_closed is False

        assert client.is_closed is True
        assert router.calls.call_count == 0


async def test_ram_client_requires_base_url_before_requests() -> None:
    """RAMClient fails fast with ConfigurationError if base_url is missing or invalid."""
    async with RAMClient(_make_settings(base_url=None)) as client:
        assert client.base_url == ""
        with pytest.raises(ConfigurationError):
            client.require_base_url()
        with pytest.raises(ConfigurationError):
            await client.get_root()

    async with RAMClient(_make_settings(base_url="not-a-valid-url")) as invalid_client:
        with pytest.raises(ConfigurationError):
            invalid_client.require_base_url()


async def test_base_url_does_not_silently_append_api_path() -> None:
    """Trailing slashes are normalized, and the API path is never silently appended."""
    settings = _make_settings(base_url="https://ram.example.com///", token="tok-1")

    with respx.mock(assert_all_called=True) as router:
        route = router.get("https://ram.example.com/").mock(
            return_value=httpx.Response(200, json={"links": [], "version": "1"})
        )
        async with RAMClient(settings) as client:
            assert client.base_url == "https://ram.example.com"
            result = await client.get_root()

    assert route.called
    assert result.version == "1"


async def test_get_root_success_and_headers() -> None:
    """GET / returns RootResponse, injects Accept + Authorization, and omits Content-Type."""
    settings = _make_settings(token="secret-root-token")
    payload = {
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
        "version": "1",
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(return_value=httpx.Response(200, json=payload))
        async with RAMClient(settings) as client:
            root = await client.get_root()

    assert route.call_count == 1
    sent_headers = route.calls[0].request.headers
    assert sent_headers["authorization"] == "Bearer secret-root-token"
    assert sent_headers["accept"] == "application/json"
    assert "content-type" not in sent_headers
    assert isinstance(root, RootResponse)
    assert root.version == "1"
    assert len(root.links) == 1
    assert root.links[0].response_type == "application/json"


async def test_get_root_401_sas_api_exception_mapping() -> None:
    """GET / maps 401 sasApiException into RamAuthenticationError with safe metadata."""
    settings = _make_settings(token="bad-token")
    error_body = {
        "details": ["correlator: 123e4567-e89b-12d3-a456-426614174000"],
        "errorCode": 401,
        "httpStatusCode": 401,
        "message": "The credentials could not be validated.",
        "version": 2,
    }

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(
                401,
                json=error_body,
                headers={"x-request-id": "req-401-abc"},
            )
        )
        async with RAMClient(settings) as client:
            with pytest.raises(RamAuthenticationError) as exc_info:
                await client.get_root()

    err = exc_info.value
    assert isinstance(err, RamApiError)
    assert err.status_code == 401
    assert err.error_code == 401
    assert err.api_message == "The credentials could not be validated."
    assert err.details == ["correlator: 123e4567-e89b-12d3-a456-426614174000"]
    assert err.request_id == "req-401-abc"
    assert err.operation == "root"


async def test_get_root_non_json_error_body_does_not_leak_html() -> None:
    """Non-JSON HTML error bodies map to a safe generic message without raw HTML."""
    settings = _make_settings()
    html = "<html><body><h1>502 Bad Gateway</h1><p>Internal upstream details</p></body></html>"

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(
                502,
                text=html,
                headers={"content-type": "text/html", "sas-correlator": "corr-502"},
            )
        )
        async with RAMClient(settings) as client:
            with pytest.raises(RamApiError) as exc_info:
                await client.get_root()

    err = exc_info.value
    assert err.status_code == 502
    assert err.request_id == "corr-502"
    assert err.operation == "root"
    assert "<html>" not in str(err)
    assert "Bad Gateway" not in str(err)
    assert err.api_message == "SAS RAM API server error."


@pytest.mark.parametrize(
    ("status_code", "expected_fragment"),
    [
        (403, "Access forbidden"),
        (404, "not found"),
        (409, "conflicted"),
        (429, "rate limit"),
        (500, "server error"),
    ],
)
async def test_status_code_mappings_for_non_json_responses(
    status_code: int,
    expected_fragment: str,
) -> None:
    """Client maps 403, 404, 409, 429, and 500 responses safely."""
    settings = _make_settings()

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(return_value=httpx.Response(status_code, text="plain"))
        async with RAMClient(settings) as client:
            with pytest.raises(RamApiError) as exc_info:
                await client.get_root()

    assert exc_info.value.status_code == status_code
    assert expected_fragment in exc_info.value.api_message


async def test_list_agents_default_pagination_and_metadata() -> None:
    """GET /agents uses default limit=50, start=0, omits None filter, and preserves metadata."""
    payload = {
        "count": 1,
        "items": [
            {
                "id": "079b46b9-fbc4-44ce-8cb1-163330e4d812",
                "name": "Weather Agent",
                "description": "An agent providing weather data.",
                "futureExtraField": "ignored-safely",
            }
        ],
        "limit": 50,
        "name": "agents",
        "start": 0,
    }

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/agents").mock(
            return_value=httpx.Response(200, json=payload)
        )
        async with RAMClient(_make_settings()) as client:
            result = await client.list_agents()

    assert route.call_count == 1
    params = dict(route.calls[0].request.url.params)
    assert params == {"limit": "50", "start": "0"}
    assert "filter" not in params
    assert isinstance(result, AgentCollectionResponse)
    assert result.count == 1
    assert result.limit == 50
    assert result.start == 0
    assert result.name == "agents"
    assert result.items is not None and len(result.items) == 1
    assert result.items[0].id == "079b46b9-fbc4-44ce-8cb1-163330e4d812"
    assert result.items[0].name == "Weather Agent"


async def test_list_agents_explicit_params_and_omission_of_none() -> None:
    """GET /agents forwards explicit filter/limit/start and omits None parameters."""
    with respx.mock(assert_all_called=True) as router:
        explicit_route = router.get(
            f"{BASE_URL}/agents",
            params={"filter": "eq(name,'Weather')", "limit": "10", "start": "20"},
        ).mock(return_value=httpx.Response(200, json={"count": 0, "items": []}))

        async with RAMClient(_make_settings()) as client:
            await client.list_agents(filter="eq(name,'Weather')", limit=10, start=20)

    assert explicit_route.called

    with respx.mock(assert_all_called=True) as router:
        none_route = router.get(f"{BASE_URL}/agents").mock(
            return_value=httpx.Response(200, json={"count": 0, "items": []})
        )
        async with RAMClient(_make_settings()) as client:
            await client.list_agents(filter=None, limit=None, start=None)

    assert dict(none_route.calls[0].request.url.params) == {}


@pytest.mark.parametrize(
    ("limit", "start"),
    [
        (0, 0),
        (-5, 0),
        (101, 0),
        (50, -1),
        (True, 0),
        (50, False),
    ],
)
async def test_list_agents_rejects_invalid_pagination(limit: int, start: int) -> None:
    """GET /agents rejects out-of-range or boolean limit/start before making HTTP calls."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(ValidationError):
                await client.list_agents(limit=limit, start=start)
        assert router.calls.call_count == 0


async def test_list_collections_pagination_and_metadata() -> None:
    """GET /collections supports defaults, explicit params, and preserves pagination metadata."""
    payload = {
        "count": 2,
        "items": [
            {
                "id": "col-1",
                "name": "Weather Collection",
                "description": "A collection containing weather data.",
            },
            {
                "id": "col-2",
                "name": "Finance Collection",
                "description": None,
            },
        ],
        "limit": 25,
        "name": "collections",
        "start": 5,
    }

    with respx.mock(assert_all_called=True) as router:
        default_route = router.get(f"{BASE_URL}/collections").mock(
            return_value=httpx.Response(200, json={"count": 0, "items": []})
        )
        async with RAMClient(_make_settings()) as client:
            await client.list_collections()
        assert dict(default_route.calls[0].request.url.params) == {"limit": "50", "start": "0"}

    with respx.mock(assert_all_called=True) as router:
        explicit_route = router.get(
            f"{BASE_URL}/collections",
            params={"filter": "eq(id,'col-1')", "limit": "25", "start": "5"},
        ).mock(return_value=httpx.Response(200, json=payload))
        async with RAMClient(_make_settings()) as client:
            result = await client.list_collections(
                filter="eq(id,'col-1')",
                limit=25,
                start=5,
            )

    assert explicit_route.called
    assert isinstance(result, CollectionCollectionResponse)
    assert result.count == 2
    assert result.limit == 25
    assert result.start == 5
    assert result.name == "collections"
    assert result.items is not None and [c.id for c in result.items] == ["col-1", "col-2"]


async def test_client_timeout_and_transport_errors_are_distinct_and_not_retried() -> None:
    """Timeouts and transport errors map separately from RamApiError without retries."""
    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(side_effect=httpx.ReadTimeout("timed out"))
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(RamTimeoutError) as exc_info:
                await client.get_root()
        assert route.call_count == 1
        assert not isinstance(exc_info.value, RamApiError)
        assert exc_info.value.operation == "root"

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(side_effect=httpx.ConnectError("refused"))
        async with RAMClient(_make_settings()) as client:
            with pytest.raises(RamTransportError) as transport_exc:
                await client.get_root()
        assert route.call_count == 1
        assert not isinstance(transport_exc.value, RamApiError)
        assert transport_exc.value.operation == "root"


async def test_bearer_token_auth_provider_headers() -> None:
    """BearerTokenAuthProvider formats Authorization header and NullAuthProvider omits it."""
    provider = BearerTokenAuthProvider(SecretStr("test-token"))
    assert await provider.get_headers() == {"Authorization": "Bearer test-token"}

    empty_provider = BearerTokenAuthProvider(None)
    assert await empty_provider.get_headers() == {}

    null_provider = NullAuthProvider()
    assert await null_provider.get_headers() == {}


async def test_ram_client_reuses_single_async_client() -> None:
    """RAMClient reuses a single httpx.AsyncClient across multiple requests."""
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"links": [], "version": "1"})
        )
        router.get(f"{BASE_URL}/agents").mock(
            return_value=httpx.Response(200, json={"count": 0, "items": []})
        )
        async with RAMClient(_make_settings()) as client:
            http_client = client._http
            await client.get_root()
            await client.list_agents()
            assert client._http is http_client
