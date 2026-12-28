"""Structured MCP tool output models (snake_case, JSON-serializable)."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from sas_ram_mcp.limits import (
    CONTENT_OMITTED_MARKER,
    DEFAULT_MAX_FIELD_CHARS,
    truncate_nested_strings,
    truncate_text,
)
from sas_ram_mcp.ram_client.models import (
    AgentCollectionResponse,
    AsyncQueryResponse,
    CollectionCollectionResponse,
    LlmCallCollectionResponse,
    LlmCollectionResponse,
    MinimizedLlmCall,
    MinimizedQuery,
    MinimizedRetrievalCall,
    MinimizedToolCall,
    QueryCollectionResponse,
    QueryResponse,
    QuerySessionCollectionResponse,
    ResponseMessage,
    RetrievalCallCollectionResponse,
    RootResponse,
    Source,
    SourceCollectionResponse,
    SourceFile,
    SourceFileCollectionResponse,
    SourceFileTagCollectionResponse,
    SourceFileTagResponse,
    ToolCallCollectionResponse,
    UploadedSourceFile,
)
from sas_ram_mcp.ram_client.pagination import compute_has_more
from sas_ram_mcp.ram_client.sanitizers import (
    SECRET_REDACTED_MARKER,
    redact_nested_secrets,
    strip_uri_userinfo,
)


class RamLinkResult(BaseModel):
    """Safe hypermedia link metadata returned by ``ram_status``."""

    model_config = ConfigDict(extra="ignore")

    rel: str | None = None
    method: str | None = None
    href: str | None = None
    uri: str | None = None
    type: str | None = None
    response_type: str | None = None


class RamStatusResult(BaseModel):
    """Structured status result for ``ram_status``."""

    model_config = ConfigDict(extra="ignore")

    status: Literal["ok"] = "ok"
    version: str | None = None
    links: list[RamLinkResult] = []

    @classmethod
    def from_root_response(cls, response: RootResponse) -> "RamStatusResult":
        """Build ``RamStatusResult`` from ``RootResponse``."""
        links = [
            RamLinkResult(
                rel=link.rel,
                method=link.method,
                href=link.href,
                uri=link.uri,
                type=link.type,
                response_type=link.response_type,
            )
            for link in response.links
        ]
        return cls(status="ok", version=response.version, links=links)


class RamAgentSummary(BaseModel):
    """Summary of a SAS RAM agent."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None


class RamAgentListResult(BaseModel):
    """Structured paginated agent list returned by ``ram_list_agents``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamAgentSummary] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: AgentCollectionResponse,
    ) -> "RamAgentListResult":
        """Build ``RamAgentListResult`` preserving pagination metadata."""
        items = [
            RamAgentSummary(id=item.id, name=item.name, description=item.description)
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamCollectionSummary(BaseModel):
    """Summary of a SAS RAM collection."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None


class RamCollectionListResult(BaseModel):
    """Structured paginated collection list returned by ``ram_list_collections``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamCollectionSummary] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: CollectionCollectionResponse,
    ) -> "RamCollectionListResult":
        """Build ``RamCollectionListResult`` preserving pagination metadata."""
        items = [
            RamCollectionSummary(id=item.id, name=item.name, description=item.description)
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamLlmSummary(BaseModel):
    """Summary of a SAS RAM LLM configuration."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None
    type: str | None = None


class RamLlmListResult(BaseModel):
    """Structured paginated LLM list returned by ``ram_list_llms``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamLlmSummary] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: LlmCollectionResponse,
    ) -> "RamLlmListResult":
        """Build ``RamLlmListResult`` preserving pagination metadata."""
        items = [
            RamLlmSummary(
                id=item.id,
                name=item.name,
                description=item.description,
                type=item.type,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamQuerySessionSummary(BaseModel):
    """Summary of a SAS RAM query session."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    title: str | None = None
    insert_timestamp: str | None = None
    update_timestamp: str | None = None


class RamQuerySessionListResult(BaseModel):
    """Structured paginated query session list returned by ``ram_list_query_sessions``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamQuerySessionSummary] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: QuerySessionCollectionResponse,
    ) -> "RamQuerySessionListResult":
        """Build ``RamQuerySessionListResult`` preserving pagination metadata."""
        items = [
            RamQuerySessionSummary(
                id=item.id,
                title=item.title,
                insert_timestamp=item.insert_timestamp,
                update_timestamp=item.update_timestamp,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamTagSummary(BaseModel):
    """Summary of a SAS RAM source file tag."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None
    source_id: str | None = None


class RamTagListResult(BaseModel):
    """Structured paginated tag list returned by ``ram_list_tags``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamTagSummary] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: SourceFileTagCollectionResponse,
    ) -> "RamTagListResult":
        """Build ``RamTagListResult`` preserving pagination metadata."""
        items = [
            RamTagSummary(
                id=item.id,
                name=item.name,
                description=item.description,
                source_id=item.source_id,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamUsageMetadata(BaseModel):
    """Token and cost usage metadata for a synchronous query."""

    model_config = ConfigDict(extra="ignore")

    llm_completion_cost: float | None = None
    llm_completion_tokens: int | None = None
    llm_prompt_cost: float | None = None
    llm_prompt_tokens: int | None = None
    llm_total_cost: float | None = None
    llm_total_tokens: int | None = None


class RamSyncQueryResult(BaseModel):
    """Structured synchronous query result returned by query tools."""

    model_config = ConfigDict(extra="ignore")

    mode: Literal["synchronous"] = "synchronous"
    query_id: str
    query_session_id: str
    parent_query_id: str | None = None
    origin: str
    target: str
    target_id: dict[str, Any]
    error_code: int
    error_text: str | None = None
    answer: str | None = None
    context: list[Any] | None = None
    tool_calls: list[Any] | None = None
    usage_metadata: RamUsageMetadata | None = None

    @classmethod
    def from_query_response(cls, response: QueryResponse) -> "RamSyncQueryResult":
        """Build ``RamSyncQueryResult`` from ``QueryResponse``."""
        output = response.response
        usage: RamUsageMetadata | None = None
        if output is not None and output.usage_metadata is not None:
            meta = output.usage_metadata
            usage = RamUsageMetadata(
                llm_completion_cost=meta.llm_completion_cost,
                llm_completion_tokens=meta.llm_completion_tokens,
                llm_prompt_cost=meta.llm_prompt_cost,
                llm_prompt_tokens=meta.llm_prompt_tokens,
                llm_total_cost=meta.llm_total_cost,
                llm_total_tokens=meta.llm_total_tokens,
            )

        return cls(
            query_id=response.id,
            query_session_id=response.query_session_id,
            parent_query_id=response.parent_query_id,
            origin=response.origin,
            target=response.target,
            target_id=dict(response.target_id),
            error_code=response.error_code,
            error_text=response.error_text,
            answer=output.answer if output is not None else None,
            context=output.context if output is not None else None,
            tool_calls=output.tool_calls if output is not None else None,
            usage_metadata=usage,
        )


class RamAsyncQueryResult(BaseModel):
    """Structured asynchronous query acknowledgment returned when ``synchronous=false``."""

    model_config = ConfigDict(extra="ignore")

    mode: Literal["asynchronous"] = "asynchronous"
    query_id: str
    query_session_id: str

    @classmethod
    def from_async_response(cls, response: AsyncQueryResponse) -> "RamAsyncQueryResult":
        """Build ``RamAsyncQueryResult`` from ``AsyncQueryResponse``."""
        return cls(
            query_id=response.query_id,
            query_session_id=response.query_session_id,
        )


def to_mcp_query_result(
    result: QueryResponse | AsyncQueryResponse,
) -> RamSyncQueryResult | RamAsyncQueryResult:
    """Convert a ``RAMClient`` query result into a distinguishable MCP output model."""
    if isinstance(result, AsyncQueryResponse):
        return RamAsyncQueryResult.from_async_response(result)
    return RamSyncQueryResult.from_query_response(result)


class RamQueryHistoryItem(BaseModel):
    """Normalized historical query record returned by ``ram_list_queries``."""

    model_config = ConfigDict(extra="ignore")

    id: str
    content: str
    query_session_id: str
    parent_query_id: str | None = None
    origin: str
    target: str
    target_id: dict[str, Any]
    error_code: int
    error_text: str | None = None
    answer: str | None = None
    context: list[Any] | str | None = None
    tool_calls: list[Any] | str | None = None
    usage_metadata: RamUsageMetadata | None = None

    @classmethod
    def from_minimized_query(
        cls,
        item: MinimizedQuery,
        *,
        include_content: bool = False,
        max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
    ) -> "RamQueryHistoryItem":
        """Build ``RamQueryHistoryItem`` applying content omission or field-length truncation."""
        output = item.response
        usage: RamUsageMetadata | None = None
        if output is not None and output.usage_metadata is not None:
            meta = output.usage_metadata
            usage = RamUsageMetadata(
                llm_completion_cost=meta.llm_completion_cost,
                llm_completion_tokens=meta.llm_completion_tokens,
                llm_prompt_cost=meta.llm_prompt_cost,
                llm_prompt_tokens=meta.llm_prompt_tokens,
                llm_total_cost=meta.llm_total_cost,
                llm_total_tokens=meta.llm_total_tokens,
            )

        safe_content = (
            truncate_text(item.content, max_chars=max_field_chars)
            if include_content
            else CONTENT_OMITTED_MARKER
        )
        safe_answer: str | None = None
        if output is not None and output.answer is not None:
            safe_answer = (
                truncate_text(output.answer, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )
        safe_context: list[Any] | str | None = None
        if output is not None and output.context is not None:
            safe_context = (
                truncate_nested_strings(output.context, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )
        safe_tool_calls: list[Any] | str | None = None
        if output is not None and output.tool_calls is not None:
            safe_tool_calls = (
                truncate_nested_strings(output.tool_calls, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        return cls(
            id=item.id,
            content=safe_content,
            query_session_id=item.query_session_id,
            parent_query_id=item.parent_query_id,
            origin=item.origin,
            target=item.target,
            target_id=dict(item.target_id),
            error_code=item.error_code,
            error_text=item.error_text,
            answer=safe_answer,
            context=safe_context,
            tool_calls=safe_tool_calls,
            usage_metadata=usage,
        )


class RamQueryListResult(BaseModel):
    """Structured paginated query history returned by ``ram_list_queries``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamQueryHistoryItem] = []
    include_content: bool = False
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: QueryCollectionResponse,
        *,
        include_content: bool = False,
        max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
    ) -> "RamQueryListResult":
        """Build ``RamQueryListResult`` with mandatory content minimization/truncation."""
        items = [
            RamQueryHistoryItem.from_minimized_query(
                item,
                include_content=include_content,
                max_field_chars=max_field_chars,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            include_content=include_content,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamLlmCallItem(BaseModel):
    """Normalized LLM call observability record returned by ``ram_list_llm_calls``."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    llm_id: str | None = None
    parent_query_id: str | None = None
    model_name: str | None = None
    model_provider: str | None = None
    temperature: float | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    prompt_cost: float | int | None = None
    completion_cost: float | int | None = None
    input_content: str | None = None
    output_response: str | None = None
    output_tool_calls: list[Any] | str | None = None

    @classmethod
    def from_minimized(
        cls,
        item: MinimizedLlmCall,
        *,
        include_content: bool,
        max_field_chars: int,
    ) -> "RamLlmCallItem":
        """Build ``RamLlmCallItem`` applying content omission or field-length truncation."""
        raw_input = item.input
        raw_output = item.output

        input_content: str | None = None
        if raw_input is not None and raw_input.content is not None:
            input_content = (
                truncate_text(raw_input.content, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        output_response: str | None = None
        if raw_output is not None and raw_output.response is not None:
            output_response = (
                truncate_text(raw_output.response, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        output_tool_calls: list[Any] | str | None = None
        if raw_output is not None and raw_output.tool_calls is not None:
            output_tool_calls = (
                truncate_nested_strings(raw_output.tool_calls, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        return cls(
            id=item.id,
            llm_id=item.llm_id,
            parent_query_id=item.parent_query_id,
            model_name=raw_input.model_name if raw_input is not None else None,
            model_provider=raw_input.model_provider if raw_input is not None else None,
            temperature=raw_input.temperature if raw_input is not None else None,
            prompt_tokens=item.prompt_tokens,
            completion_tokens=item.completion_tokens,
            prompt_cost=item.prompt_cost,
            completion_cost=item.completion_cost,
            input_content=input_content,
            output_response=output_response,
            output_tool_calls=output_tool_calls,
        )


class RamLlmCallListResult(BaseModel):
    """Structured paginated LLM call list returned by ``ram_list_llm_calls``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamLlmCallItem] = []
    include_content: bool = False
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: LlmCallCollectionResponse,
        *,
        include_content: bool,
        max_field_chars: int,
    ) -> "RamLlmCallListResult":
        """Build ``RamLlmCallListResult`` with mandatory content minimization/truncation."""
        items = [
            RamLlmCallItem.from_minimized(
                item,
                include_content=include_content,
                max_field_chars=max_field_chars,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            include_content=include_content,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamRetrievalCallItem(BaseModel):
    """Normalized retrieval call observability record returned by ``ram_list_retrieval_calls``."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    parent_query_id: str | None = None
    completion_tokens: int | None = None
    completion_cost: float | int | None = None
    input: dict[str, Any] | str | None = None
    output: dict[str, Any] | str | None = None

    @classmethod
    def from_minimized(
        cls,
        item: MinimizedRetrievalCall,
        *,
        include_content: bool,
        max_field_chars: int,
    ) -> "RamRetrievalCallItem":
        """Build ``RamRetrievalCallItem`` applying content omission or field-length truncation."""
        safe_input: dict[str, Any] | str | None = None
        if item.input is not None:
            safe_input = (
                truncate_nested_strings(item.input, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        safe_output: dict[str, Any] | str | None = None
        if item.output is not None:
            safe_output = (
                truncate_nested_strings(item.output, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        return cls(
            id=item.id,
            parent_query_id=item.parent_query_id,
            completion_tokens=item.completion_tokens,
            completion_cost=item.completion_cost,
            input=safe_input,
            output=safe_output,
        )


class RamRetrievalCallListResult(BaseModel):
    """Structured paginated retrieval call list returned by ``ram_list_retrieval_calls``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamRetrievalCallItem] = []
    include_content: bool = False
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: RetrievalCallCollectionResponse,
        *,
        include_content: bool,
        max_field_chars: int,
    ) -> "RamRetrievalCallListResult":
        """Build ``RamRetrievalCallListResult`` with mandatory content minimization/truncation."""
        items = [
            RamRetrievalCallItem.from_minimized(
                item,
                include_content=include_content,
                max_field_chars=max_field_chars,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            include_content=include_content,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamToolCallItem(BaseModel):
    """Normalized tool call observability record returned by ``ram_list_tool_calls``."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    parent_query_id: str | None = None
    tool_server_id: str | None = None
    tool_name: str | None = None
    cost: float | int | None = None
    output_is_error: bool | None = None
    input: dict[str, Any] | str | None = None
    output_content: list[Any] | str | None = None
    output_structured_content: dict[str, Any] | str | None = None

    @classmethod
    def from_minimized(
        cls,
        item: MinimizedToolCall,
        *,
        include_content: bool,
        max_field_chars: int,
    ) -> "RamToolCallItem":
        """Build ``RamToolCallItem`` applying content omission or field-length truncation."""
        safe_input: dict[str, Any] | str | None = None
        if item.input is not None:
            safe_input = (
                truncate_nested_strings(item.input, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        raw_output = item.output
        output_content: list[Any] | str | None = None
        if raw_output is not None and raw_output.content is not None:
            output_content = (
                truncate_nested_strings(raw_output.content, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        output_structured: dict[str, Any] | str | None = None
        if raw_output is not None and raw_output.structured_content is not None:
            output_structured = (
                truncate_nested_strings(raw_output.structured_content, max_chars=max_field_chars)
                if include_content
                else CONTENT_OMITTED_MARKER
            )

        return cls(
            id=item.id,
            parent_query_id=item.parent_query_id,
            tool_server_id=item.tool_server_id,
            tool_name=item.tool_name,
            cost=item.cost,
            output_is_error=raw_output.is_error if raw_output is not None else None,
            input=safe_input,
            output_content=output_content,
            output_structured_content=output_structured,
        )


class RamToolCallListResult(BaseModel):
    """Structured paginated tool call list returned by ``ram_list_tool_calls``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamToolCallItem] = []
    include_content: bool = False
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: ToolCallCollectionResponse,
        *,
        include_content: bool,
        max_field_chars: int,
    ) -> "RamToolCallListResult":
        """Build ``RamToolCallListResult`` with mandatory content minimization/truncation."""
        items = [
            RamToolCallItem.from_minimized(
                item,
                include_content=include_content,
                max_field_chars=max_field_chars,
            )
            for item in (response.items or [])
        ]
        return cls(
            items=items,
            include_content=include_content,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamSourceResult(BaseModel):
    """Sanitized source object returned by ``ram_get_source`` and ``ram_list_sources``.

    ``secrets`` is unconditionally redacted to ``[REDACTED]`` whenever present, and
    embedded userinfo is unconditionally stripped from ``remote_uri``.
    """

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    source_type: str
    input_type: str
    local_uri: str | None = None
    remote_uri: str | None = None
    metadata: dict[str, Any] | None = None
    secrets: str | None = None
    source_template_id: str | None = None
    source_template_version: int | None = None
    insert_timestamp: str | None = None
    update_timestamp: str | None = None

    @classmethod
    def from_source(cls, source: Source) -> "RamSourceResult":
        """Build ``RamSourceResult`` enforcing unconditional secret & userinfo redaction."""
        return cls(
            id=source.id,
            name=source.name,
            description=source.description,
            source_type=source.source_type,
            input_type=source.input_type,
            local_uri=source.local_uri,
            remote_uri=strip_uri_userinfo(source.remote_uri),
            metadata=(
                redact_nested_secrets(source.metadata) if source.metadata is not None else None
            ),
            secrets=SECRET_REDACTED_MARKER if source.secrets is not None else None,
            source_template_id=source.source_template_id,
            source_template_version=source.source_template_version,
            insert_timestamp=source.insert_timestamp,
            update_timestamp=source.update_timestamp,
        )


class RamSourceListResult(BaseModel):
    """Structured paginated source list returned by ``ram_list_sources``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamSourceResult] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: SourceCollectionResponse,
    ) -> "RamSourceListResult":
        """Build ``RamSourceListResult`` preserving pagination metadata."""
        items = [RamSourceResult.from_source(item) for item in (response.items or [])]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamSourceFileResult(BaseModel):
    """Sanitized source file metadata returned by ``ram_get_source_file`` and list."""

    model_config = ConfigDict(extra="ignore")

    source_file_id: str
    source_id: str
    filepath: str
    filters: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = None
    insert_timestamp: str | None = None
    update_timestamp: str | None = None

    @classmethod
    def from_source_file(cls, source_file: SourceFile) -> "RamSourceFileResult":
        """Build ``RamSourceFileResult`` with defensive secret redaction on metadata/filters."""
        return cls(
            source_file_id=source_file.source_file_id,
            source_id=source_file.source_id,
            filepath=source_file.filepath,
            filters=(
                redact_nested_secrets(source_file.filters)
                if source_file.filters is not None
                else None
            ),
            metadata=(
                redact_nested_secrets(source_file.metadata)
                if source_file.metadata is not None
                else None
            ),
            insert_timestamp=source_file.insert_timestamp,
            update_timestamp=source_file.update_timestamp,
        )


class RamSourceFileListResult(BaseModel):
    """Structured paginated source file list returned by ``ram_list_source_files``."""

    model_config = ConfigDict(extra="ignore")

    items: list[RamSourceFileResult] = []
    count: int | None = None
    limit: int | None = None
    start: int | None = None
    has_more: bool | None = None
    name: str | None = None

    @classmethod
    def from_collection_response(
        cls,
        response: SourceFileCollectionResponse,
    ) -> "RamSourceFileListResult":
        """Build ``RamSourceFileListResult`` preserving pagination metadata."""
        items = [RamSourceFileResult.from_source_file(item) for item in (response.items or [])]
        return cls(
            items=items,
            count=response.count,
            limit=response.limit,
            start=response.start,
            has_more=compute_has_more(
                item_count=len(items),
                count=response.count,
                start=response.start,
                limit=response.limit,
            ),
            name=response.name,
        )


class RamCreatedTagResult(BaseModel):
    """Safe identifiers and metadata returned by ``ram_create_tag``."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    source_id: str | None = None
    insert_timestamp: str | None = None
    update_timestamp: str | None = None

    @classmethod
    def from_tag_response(cls, response: SourceFileTagResponse) -> "RamCreatedTagResult":
        """Build ``RamCreatedTagResult`` from ``SourceFileTagResponse``."""
        return cls(
            id=response.id,
            name=response.name,
            description=response.description,
            source_id=response.source_id,
            insert_timestamp=response.insert_timestamp,
            update_timestamp=response.update_timestamp,
        )


class RamTagSourceFileResult(BaseModel):
    """Safe confirmation returned by ``ram_tag_source_file``."""

    model_config = ConfigDict(extra="ignore")

    status: Literal["tagged"] = "tagged"
    source_id: str
    file_id: str
    tag_id: str
    message: str | None = None

    @classmethod
    def from_response_message(
        cls,
        *,
        source_id: str,
        file_id: str,
        tag_id: str,
        response: ResponseMessage,
    ) -> "RamTagSourceFileResult":
        """Build ``RamTagSourceFileResult`` from ``ResponseMessage``."""
        return cls(
            status="tagged",
            source_id=source_id,
            file_id=file_id,
            tag_id=tag_id,
            message=response.message,
        )


class RamUntagSourceFileResult(BaseModel):
    """Safe confirmation returned by ``ram_untag_source_file``."""

    model_config = ConfigDict(extra="ignore")

    status: Literal["untagged"] = "untagged"
    source_id: str
    file_id: str
    tag_id: str


class RamUploadedSourceFileResult(BaseModel):
    """Safe identifiers and metadata returned by ``ram_upload_source_file``."""

    model_config = ConfigDict(extra="ignore")

    id: str
    source_id: str
    filename: str
    size_bytes: int
    content_type: str

    @classmethod
    def from_uploaded_file(cls, uploaded: UploadedSourceFile) -> "RamUploadedSourceFileResult":
        """Build ``RamUploadedSourceFileResult`` from ``UploadedSourceFile``."""
        return cls(
            id=uploaded.id,
            source_id=uploaded.source_id,
            filename=uploaded.filename,
            size_bytes=uploaded.size_bytes,
            content_type=uploaded.content_type,
        )


class RamCreatedLocalSourceResult(BaseModel):
    """Safe identifiers and metadata returned by ``ram_create_local_source``."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    source_type: str
    input_type: str
    secrets: str | None = None
    remote_uri: str | None = None

    @classmethod
    def from_source(cls, source: Source) -> "RamCreatedLocalSourceResult":
        """Build ``RamCreatedLocalSourceResult`` with unconditional secret redaction."""
        return cls(
            id=source.id,
            name=source.name,
            description=source.description,
            source_type=source.source_type,
            input_type=source.input_type,
            secrets=SECRET_REDACTED_MARKER if source.secrets is not None else None,
            remote_uri=strip_uri_userinfo(source.remote_uri),
        )
