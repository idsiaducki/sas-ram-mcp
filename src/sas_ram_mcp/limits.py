"""Application-level query size and concurrency bounds (TM-04)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sas_ram_mcp.errors import QueryInputTooLargeError, QueryOverloadError

DEFAULT_MAX_QUERY_CHARS = 16_000
DEFAULT_MAX_CONCURRENT_QUERIES = 4
DEFAULT_MAX_RESPONSE_BYTES = 1_048_576
MIN_MAX_RESPONSE_BYTES = 65_536
MAX_MAX_RESPONSE_BYTES = 16_777_216
DEFAULT_MAX_FIELD_CHARS = 2_000
MIN_MAX_FIELD_CHARS = 200
MAX_MAX_FIELD_CHARS = 20_000
DEFAULT_MAX_UPLOAD_BYTES = 1_048_576
MIN_MAX_UPLOAD_BYTES = 1_024
MAX_MAX_UPLOAD_BYTES = 1_048_576
MAX_RESOURCE_NAME_LENGTH = 256
MAX_DESCRIPTION_LENGTH = 2_000
MAX_UPLOAD_FILENAME_LENGTH = 255

CONTENT_OMITTED_MARKER = "[OMITTED: set include_content=true]"
TRUNCATION_MARKER = "...[TRUNCATED]"


def truncate_text(value: str, *, max_chars: int) -> str:
    """Truncate ``value`` to at most ``max_chars`` Unicode characters with an explicit marker."""
    if len(value) <= max_chars:
        return value
    keep = max(0, max_chars - len(TRUNCATION_MARKER))
    return f"{value[:keep]}{TRUNCATION_MARKER}"


def truncate_nested_strings(value: Any, *, max_chars: int) -> Any:
    """Recursively truncate all string values inside a JSON-compatible structure."""
    if isinstance(value, str):
        return truncate_text(value, max_chars=max_chars)
    if isinstance(value, list):
        return [truncate_nested_strings(item, max_chars=max_chars) for item in value]
    if isinstance(value, dict):
        return {
            key: truncate_nested_strings(val, max_chars=max_chars) for key, val in value.items()
        }
    return value


def validate_query_content_length(content: str, *, max_chars: int) -> None:
    """Reject query content exceeding ``max_chars`` Unicode characters before network calls.

    Raises :class:`QueryInputTooLargeError` without echoing any part of ``content``.
    """
    actual_chars = len(content)
    if actual_chars > max_chars:
        raise QueryInputTooLargeError(actual_chars=actual_chars, max_chars=max_chars)


class QueryConcurrencyLimiter:
    """Fail-fast, cancellation-safe async concurrency guard for expensive ``POST /query`` calls.

    Uses a non-blocking in-flight counter rather than an unbounded wait queue so
    excess load during long-running (up to 120s) SAS RAM queries fails fast instead
    of amplifying memory and timeout cascades. Stores no user identity or token state.
    """

    def __init__(self, max_concurrent: int) -> None:
        if isinstance(max_concurrent, bool) or max_concurrent < 1:
            raise ValueError("max_concurrent must be a positive integer.")
        self._max_concurrent = max_concurrent
        self._in_flight = 0

    @property
    def max_concurrent(self) -> int:
        """Configured maximum concurrent in-flight query operations."""
        return self._max_concurrent

    @property
    def in_flight(self) -> int:
        """Current number of in-flight query operations (for local diagnostics/tests)."""
        return self._in_flight

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[None]:
        """Acquire a query slot immediately or fail fast with :class:`QueryOverloadError`."""
        if self._in_flight >= self._max_concurrent:
            raise QueryOverloadError(
                "Server is temporarily at maximum concurrent query capacity. "
                "Retry after in-flight queries complete."
            )
        self._in_flight += 1
        try:
            yield
        finally:
            self._in_flight -= 1
