"""Tests for SAS_RAM_MCP_MAX_RESPONSE_BYTES enforcement and per-operation pagination."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
import respx
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import RamResponseTooLargeError
from sas_ram_mcp.limits import (
    DEFAULT_MAX_RESPONSE_BYTES,
    MAX_MAX_RESPONSE_BYTES,
    MIN_MAX_RESPONSE_BYTES,
)
from sas_ram_mcp.ram_client import (
    MCPRAM_POLICY_MAX_LIMIT,
    OPERATION_PAGINATION,
    RAMClient,
    compute_has_more,
    get_pagination_spec,
    validate_pagination_params,
)

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"


def _make_settings(*, max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr("synthetic-token-resp-limit"),
        mcp_max_response_bytes=max_response_bytes,
    )


def test_max_response_bytes_setting_defaults_and_range() -> None:
    """SAS_RAM_MCP_MAX_RESPONSE_BYTES defaults to 1 MiB and enforces 65536..16777216."""
    default_cfg = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_cfg.mcp_max_response_bytes == 1_048_576
    assert default_cfg.mcp_max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES

    min_cfg = Settings(_env_file=None, mcp_max_response_bytes=MIN_MAX_RESPONSE_BYTES)  # type: ignore[call-arg]
    assert min_cfg.mcp_max_response_bytes == 65_536

    max_cfg = Settings(_env_file=None, mcp_max_response_bytes=MAX_MAX_RESPONSE_BYTES)  # type: ignore[call-arg]
    assert max_cfg.mcp_max_response_bytes == 16_777_216

    for invalid in (0, -1, 65_535, 16_777_217, True, False):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, mcp_max_response_bytes=invalid)  # type: ignore[call-arg]


async def test_response_limit_rejects_oversized_content_length_before_reading_body() -> None:
    """Content-Length above max_response_bytes fails immediately without reading the body."""
    body_read = False

    class _TrackingStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal body_read
            body_read = True
            yield b'{"version": "1", "links": []}'

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(
                200,
                headers={"content-length": str(MIN_MAX_RESPONSE_BYTES + 1)},
                stream=_TrackingStream(),
            )
        )
        async with RAMClient(_make_settings(max_response_bytes=MIN_MAX_RESPONSE_BYTES)) as client:
            with pytest.raises(RamResponseTooLargeError) as exc_info:
                await client.get_root()

    assert body_read is False
    err = exc_info.value
    assert err.status_code == 200
    assert err.operation == "root"
    assert err.max_bytes == MIN_MAX_RESPONSE_BYTES


async def test_response_limit_enforced_while_streaming_without_or_wrong_cl() -> None:
    """Streaming body read enforces max_response_bytes even without or with wrong Content-Length."""
    secret_body_marker = "SENSITIVE_BODY_DATA_MUST_NOT_APPEAR"
    chunk_data = (secret_body_marker + "x" * 8000).encode("utf-8")

    class _LargeChunkedStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            for _ in range(12):
                yield chunk_data

    # 1. Absent Content-Length
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, stream=_LargeChunkedStream())
        )
        async with RAMClient(_make_settings(max_response_bytes=MIN_MAX_RESPONSE_BYTES)) as client:
            with pytest.raises(RamResponseTooLargeError) as exc_info:
                await client.get_root()

    assert exc_info.value.status_code == 200
    assert exc_info.value.operation == "root"
    assert secret_body_marker not in str(exc_info.value)

    # 2. Lying small Content-Length (claims 10 bytes, streams > 65536 bytes)
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(
                200,
                headers={"content-length": "10"},
                stream=_LargeChunkedStream(),
            )
        )
        async with RAMClient(_make_settings(max_response_bytes=MIN_MAX_RESPONSE_BYTES)) as client:
            with pytest.raises(RamResponseTooLargeError) as exc_info2:
                await client.get_root()

    assert exc_info2.value.status_code == 200
    assert exc_info2.value.operation == "root"
    assert secret_body_marker not in str(exc_info2.value)


async def test_response_at_exact_byte_limit_succeeds() -> None:
    """A valid JSON response whose byte length equals mcp_max_response_bytes succeeds."""
    prefix = '{"version":"1","links":[],"pad":"'
    suffix = '"}'
    pad_len = MIN_MAX_RESPONSE_BYTES - len(prefix) - len(suffix)
    raw = (prefix + ("a" * pad_len) + suffix).encode("utf-8")
    assert len(raw) == MIN_MAX_RESPONSE_BYTES

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/").mock(return_value=httpx.Response(200, content=raw))
        async with RAMClient(_make_settings(max_response_bytes=MIN_MAX_RESPONSE_BYTES)) as client:
            root = await client.get_root()

    assert root.version == "1"


def test_per_operation_pagination_specs_match_openapi_and_local_policy() -> None:
    """Each paginated operation carries its OpenAPI defaults and OpenAPI or MCPRAM policy max."""
    openapi_bounded = (
        "getAgents",
        "getCollections",
        "getLlms",
        "getQuerySessions",
        "getTags",
        "getQueries",
        "getLlmCalls",
        "getRetrievalCalls",
        "getToolCalls",
    )
    for op_id in openapi_bounded:
        spec = get_pagination_spec(op_id)
        assert spec.default_limit == 50
        assert spec.min_limit == 1
        assert spec.max_limit == 100
        assert spec.max_limit_source == "openapi"
        assert spec.supports_filter is True
        assert spec.supports_sort_by is (op_id == "getQuerySessions")

    for op_id in ("getSources", "getSourceFiles"):
        spec = get_pagination_spec(op_id)
        assert spec.default_limit == 10
        assert spec.min_limit == 1
        assert spec.max_limit == MCPRAM_POLICY_MAX_LIMIT == 50
        assert spec.max_limit_source == "mcpram_policy"
        assert spec.supports_filter is False
        assert spec.supports_sort_by is True

    assert set(OPERATION_PAGINATION.keys()) == {*openapi_bounded, "getSources", "getSourceFiles"}

    # Validate boundaries and unsupported parameters.
    assert validate_pagination_params("getSources", limit=50, start=0, sort_by="name") == {
        "limit": 50,
        "start": 0,
        "sortBy": "name",
    }
    with pytest.raises(ValidationError):
        validate_pagination_params("getSources", limit=51)
    with pytest.raises(ValidationError):
        validate_pagination_params("getSources", filter="anything")
    with pytest.raises(ValidationError):
        validate_pagination_params("getAgents", sort_by="name")
    with pytest.raises(ValidationError):
        validate_pagination_params("getQuerySessions", limit=True)


@pytest.mark.parametrize(
    ("item_count", "count", "start", "limit", "expected"),
    [
        (0, 0, None, None, False),
        (1, 1, 20, 10, False),
        (10, 10, 0, 10, True),
        (10, 25, 0, 10, True),
        (5, 25, 20, 10, False),
        (10, 25, 10, None, True),
        (5, None, None, None, None),
        (5, 5, 0, None, None),
    ],
)
def test_compute_has_more_uses_response_fields_only(
    item_count: int,
    count: int | None,
    start: int | None,
    limit: int | None,
    expected: bool | None,
) -> None:
    """compute_has_more reports True/False/None strictly from response fields."""
    assert (
        compute_has_more(item_count=item_count, count=count, start=start, limit=limit) is expected
    )
