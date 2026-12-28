"""Per-operation pagination definitions derived from the SAS RAM OpenAPI specification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationInfo, field_validator, model_validator

MCPRAM_POLICY_MAX_LIMIT = 50


@dataclass(frozen=True)
class OperationPaginationSpec:
    """Pagination defaults and constraints for a single SAS RAM OpenAPI operation."""

    operation_id: str
    default_limit: int
    min_limit: int
    max_limit: int
    max_limit_source: Literal["openapi", "mcpram_policy"]
    default_start: int = 0
    min_start: int = 0
    supports_filter: bool = False
    supports_sort_by: bool = False


OPERATION_PAGINATION: dict[str, OperationPaginationSpec] = {
    "getAgents": OperationPaginationSpec(
        operation_id="getAgents",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getCollections": OperationPaginationSpec(
        operation_id="getCollections",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getLlms": OperationPaginationSpec(
        operation_id="getLlms",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getQuerySessions": OperationPaginationSpec(
        operation_id="getQuerySessions",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=True,
    ),
    "getTags": OperationPaginationSpec(
        operation_id="getTags",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getQueries": OperationPaginationSpec(
        operation_id="getQueries",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getLlmCalls": OperationPaginationSpec(
        operation_id="getLlmCalls",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getRetrievalCalls": OperationPaginationSpec(
        operation_id="getRetrievalCalls",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    "getToolCalls": OperationPaginationSpec(
        operation_id="getToolCalls",
        default_limit=50,
        min_limit=1,
        max_limit=100,
        max_limit_source="openapi",
        supports_filter=True,
        supports_sort_by=False,
    ),
    # OpenAPI GET /sources documents limit default=10 with no upper bound;
    # MCPRAM enforces a conservative local policy maximum of 50.
    "getSources": OperationPaginationSpec(
        operation_id="getSources",
        default_limit=10,
        min_limit=1,
        max_limit=MCPRAM_POLICY_MAX_LIMIT,
        max_limit_source="mcpram_policy",
        supports_filter=False,
        supports_sort_by=True,
    ),
    # OpenAPI GET /sources/{sourceId}/files documents limit default=10 with no upper bound;
    # MCPRAM enforces a conservative local policy maximum of 50.
    "getSourceFiles": OperationPaginationSpec(
        operation_id="getSourceFiles",
        default_limit=10,
        min_limit=1,
        max_limit=MCPRAM_POLICY_MAX_LIMIT,
        max_limit_source="mcpram_policy",
        supports_filter=False,
        supports_sort_by=True,
    ),
}


def get_pagination_spec(operation_id: str) -> OperationPaginationSpec:
    """Return the :class:`OperationPaginationSpec` for ``operation_id``."""
    try:
        return OPERATION_PAGINATION[operation_id]
    except KeyError as exc:
        raise ValueError(f"Unknown paginated operation: {operation_id!r}") from exc


class PaginatedQueryParams(BaseModel):
    """Per-operation validated query parameters for paginated list endpoints."""

    model_config = ConfigDict(extra="forbid")

    filter: str | None = None
    limit: int | None = None
    start: int | None = None
    sort_by: str | None = None

    @field_validator("limit", "start", mode="before")
    @classmethod
    def _reject_bool_for_int(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Pagination parameters must be integers, not booleans.")
        return value

    @model_validator(mode="after")
    def _validate_against_operation_spec(self, info: ValidationInfo) -> PaginatedQueryParams:
        ctx = info.context if isinstance(info.context, dict) else {}
        spec = ctx.get("pagination_spec")
        if not isinstance(spec, OperationPaginationSpec):
            raise ValueError("Pagination validation requires an OperationPaginationSpec context.")

        if self.filter is not None and not spec.supports_filter:
            raise ValueError(f"Operation '{spec.operation_id}' does not support 'filter'.")
        if self.sort_by is not None and not spec.supports_sort_by:
            raise ValueError(f"Operation '{spec.operation_id}' does not support 'sortBy'.")
        if self.limit is not None:
            if self.limit < spec.min_limit:
                raise ValueError(f"limit must be >= {spec.min_limit} for '{spec.operation_id}'.")
            if self.limit > spec.max_limit:
                source_note = (
                    "MCPRAM policy maximum"
                    if spec.max_limit_source == "mcpram_policy"
                    else "OpenAPI maximum"
                )
                raise ValueError(
                    f"limit must be <= {spec.max_limit} ({source_note}) for '{spec.operation_id}'."
                )
        if self.start is not None and self.start < spec.min_start:
            raise ValueError(f"start must be >= {spec.min_start} for '{spec.operation_id}'.")
        return self

    def to_query_params(self) -> dict[str, str | int]:
        """Serialize non-None query parameters using exact OpenAPI query names."""
        params: dict[str, str | int] = {}
        if self.filter is not None:
            params["filter"] = self.filter
        if self.limit is not None:
            params["limit"] = self.limit
        if self.start is not None:
            params["start"] = self.start
        if self.sort_by is not None:
            params["sortBy"] = self.sort_by
        return params


def validate_pagination_params(
    operation_id: str,
    *,
    filter: str | None = None,
    limit: int | None = None,
    start: int | None = None,
    sort_by: str | None = None,
) -> dict[str, str | int]:
    """Validate and serialize pagination/query parameters for ``operation_id``."""
    spec = get_pagination_spec(operation_id)
    payload: dict[str, Any] = {
        "filter": filter,
        "limit": limit,
        "start": start,
        "sort_by": sort_by,
    }
    validated = PaginatedQueryParams.model_validate(
        payload,
        context={"pagination_spec": spec},
    )
    return validated.to_query_params()


def compute_has_more(
    *,
    item_count: int,
    count: int | None,
    start: int | None,
    limit: int | None,
) -> bool | None:
    """Conservatively indicate whether more results may exist using response fields only.

    Never performs follow-up requests and never invents fields absent from the response:
    - If ``count`` and ``start`` are present and ``count > start + item_count``, returns ``True``.
    - Else if ``limit`` is present and positive, returns ``item_count >= limit``.
    - Else if ``item_count == 0`` and ``count == 0``, returns ``False``.
    - Otherwise returns ``None`` because remaining pages cannot be inferred reliably.
    """
    if count is not None and start is not None and count > start + item_count:
        return True
    if limit is not None and limit > 0:
        return item_count >= limit
    if item_count == 0 and count == 0:
        return False
    return None
