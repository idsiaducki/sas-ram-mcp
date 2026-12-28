"""Pydantic models for the Milestone 1 subset of SAS RAM OpenAPI schemas."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sas_ram_mcp.ram_client.sanitizers import (
    validate_optional_description,
    validate_path_id,
    validate_resource_name,
)


def _require_non_blank(value: str, field_name: str) -> str:
    if not value.strip():
        raise ValueError(f"{field_name} must not be empty or whitespace.")
    return value


class SasApiException(BaseModel):
    """Standard SAS API error payload (`sasApiException`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    details: list[str] = Field(default_factory=list)
    error_code: int | float | None = Field(default=None, alias="errorCode")
    http_status_code: int | float | None = Field(default=None, alias="httpStatusCode")
    message: str | None = None
    version: int | float | None = None


class RootLink(BaseModel):
    """Hypermedia link item returned by `GET /`."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    href: str | None = None
    method: str | None = None
    rel: str | None = None
    response_type: str | None = Field(default=None, alias="responseType")
    type: str | None = None
    uri: str | None = None


class RootResponse(BaseModel):
    """Response model for `GET /` (`root`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    links: list[RootLink] = Field(default_factory=list)
    version: str | None = None


class ListQueryParams(BaseModel):
    """Validated query parameters for paginated list endpoints."""

    model_config = ConfigDict(extra="forbid")

    filter: str | None = None
    limit: int | None = Field(default=50, ge=1, le=100)
    start: int | None = Field(default=0, ge=0)

    @field_validator("limit", "start", mode="before")
    @classmethod
    def _reject_bool_for_int(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Pagination parameters must be integers, not booleans.")
        return value

    def to_query_params(self) -> dict[str, str | int]:
        """Serialize non-None query parameters for ``httpx``."""
        params: dict[str, str | int] = {}
        if self.filter is not None:
            params["filter"] = self.filter
        if self.limit is not None:
            params["limit"] = self.limit
        if self.start is not None:
            params["start"] = self.start
        return params


class MinimizedAgent(BaseModel):
    """Minimized agent resource (`minimizedAgent`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None


class AgentCollectionResponse(BaseModel):
    """Paginated list of agents (`agentCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedAgent] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class MinimizedCollection(BaseModel):
    """Minimized collection resource (`minimizedCollection`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None


class CollectionCollectionResponse(BaseModel):
    """Paginated list of collections (`collectionCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedCollection] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class MinimizedLlm(BaseModel):
    """Minimized LLM resource (`minimizedLlm`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None
    type: str | None = None


class LlmCollectionResponse(BaseModel):
    """Paginated list of LLMs (`llmCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedLlm] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class MinimizedQuerySession(BaseModel):
    """Minimized query session resource (`minimizedQuerySession`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    title: str | None = None
    insert_timestamp: str | None = Field(default=None, alias="insertTimestamp")
    update_timestamp: str | None = Field(default=None, alias="updateTimestamp")


class QuerySessionCollectionResponse(BaseModel):
    """Paginated list of query sessions (`querySessionCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedQuerySession] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class MinimizedSourceFileTag(BaseModel):
    """Minimized source file tag resource (`minimizedSourceFileTag`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None
    source_id: str | None = Field(default=None, alias="sourceId")


class SourceFileTagCollectionResponse(BaseModel):
    """Paginated list of source file tags (`sourceFileTagCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedSourceFileTag] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class UsageMetadata(BaseModel):
    """Token and cost metadata for a query (`usageMetadata`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    llm_completion_cost: float | None = Field(default=None, alias="llmCompletionCost")
    llm_completion_tokens: int | None = Field(default=None, alias="llmCompletionTokens")
    llm_prompt_cost: float | None = Field(default=None, alias="llmPromptCost")
    llm_prompt_tokens: int | None = Field(default=None, alias="llmPromptTokens")
    llm_total_cost: float | None = Field(default=None, alias="llmTotalCost")
    llm_total_tokens: int | None = Field(default=None, alias="llmTotalTokens")


class QueryOutput(BaseModel):
    """Structured answer payload inside a query response (`queryOutput`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    answer: str | None = None
    context: list[Any] | None = None
    tool_calls: list[Any] | None = Field(default=None, alias="toolCalls")
    usage_metadata: UsageMetadata | None = Field(default=None, alias="usageMetadata")


class UserAgentQueryRequest(BaseModel):
    """User query against an agent (`userAgentQueryRequest`)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    agent_id: str = Field(alias="agentId")
    content: str
    query_session_id: str | None = Field(default=None, alias="querySessionId")

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, value: str) -> str:
        return _require_non_blank(value, "agentId")

    @field_validator("content")
    @classmethod
    def _validate_content(cls, value: str) -> str:
        return _require_non_blank(value, "content")

    @field_validator("query_session_id")
    @classmethod
    def _validate_session_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_blank(value, "querySessionId")


class UserCollectionQueryRequest(BaseModel):
    """User query against one or more collections (`userCollectionQueryRequest`)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    collection_ids: list[str] = Field(alias="collectionIds", min_length=1)
    content: str
    query_session_id: str | None = Field(default=None, alias="querySessionId")

    @field_validator("collection_ids")
    @classmethod
    def _validate_collection_ids(cls, values: list[str]) -> list[str]:
        if not values:
            raise ValueError("collectionIds must contain at least one collection ID.")
        return [_require_non_blank(item, "collectionIds item") for item in values]

    @field_validator("content")
    @classmethod
    def _validate_content(cls, value: str) -> str:
        return _require_non_blank(value, "content")

    @field_validator("query_session_id")
    @classmethod
    def _validate_session_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_blank(value, "querySessionId")


class QueryResponse(BaseModel):
    """Synchronous query response (`queryResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    content: str
    user_email: str = Field(alias="userEmail")
    error_code: int = Field(alias="errorCode")
    error_text: str | None = Field(default=None, alias="errorText")
    origin: str
    parent_query_id: str | None = Field(default=None, alias="parentQueryId")
    query_session_id: str = Field(alias="querySessionId")
    response: QueryOutput | None = None
    target: str
    target_id: dict[str, Any] = Field(alias="targetId")


class AsyncQueryResponse(BaseModel):
    """Asynchronous query response (`asyncQueryResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    query_id: str = Field(alias="queryId")
    query_session_id: str = Field(alias="querySessionId")


class MinimizedQuery(BaseModel):
    """Minimized query history item (`minimizedQuery`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    content: str
    error_code: int = Field(alias="errorCode")
    error_text: str | None = Field(default=None, alias="errorText")
    origin: str
    parent_query_id: str | None = Field(default=None, alias="parentQueryId")
    query_session_id: str = Field(alias="querySessionId")
    response: QueryOutput | None = None
    target: str
    target_id: dict[str, Any] = Field(alias="targetId")


class QueryCollectionResponse(BaseModel):
    """Paginated list of queries (`queryCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedQuery] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class LlmCallInput(BaseModel):
    """LLM call input representation (`llmCallInput`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    content: str | None = None
    model_name: str | None = Field(default=None, alias="modelName")
    model_provider: str | None = Field(default=None, alias="modelProvider")
    temperature: float | None = None


class LlmCallOutput(BaseModel):
    """LLM call output representation (`llmCallOutput`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    response: str | None = None
    tool_calls: list[Any] | None = Field(default=None, alias="toolCalls")


class MinimizedLlmCall(BaseModel):
    """Minimized LLM call resource (`minimizedLlmCall`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    llm_id: str | None = Field(default=None, alias="llmId")
    parent_query_id: str | None = Field(default=None, alias="parentQueryId")
    prompt_tokens: int | None = Field(default=None, alias="promptTokens")
    completion_tokens: int | None = Field(default=None, alias="completionTokens")
    prompt_cost: float | int | None = Field(default=None, alias="promptCost")
    completion_cost: float | int | None = Field(default=None, alias="completionCost")
    input: LlmCallInput | None = None
    output: LlmCallOutput | None = None


class LlmCallCollectionResponse(BaseModel):
    """Paginated list of LLM calls (`llmCallCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedLlmCall] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class MinimizedRetrievalCall(BaseModel):
    """Minimized retrieval call resource (`minimizedRetrievalCall`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    parent_query_id: str | None = Field(default=None, alias="parentQueryId")
    completion_tokens: int | None = Field(default=None, alias="completionTokens")
    completion_cost: float | int | None = Field(default=None, alias="completionCost")
    input: dict[str, Any] | None = None
    output: dict[str, Any] | None = None


class RetrievalCallCollectionResponse(BaseModel):
    """Paginated list of retrieval calls (`retrievalCallCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedRetrievalCall] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class ToolCallOutput(BaseModel):
    """Tool call output representation (`toolCallOutput`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    content: list[Any] | None = None
    is_error: bool | None = Field(default=None, alias="isError")
    structured_content: dict[str, Any] | None = Field(default=None, alias="structuredContent")


class MinimizedToolCall(BaseModel):
    """Minimized tool call resource (`minimizedToolCall`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str | None = None
    parent_query_id: str | None = Field(default=None, alias="parentQueryId")
    tool_server_id: str | None = Field(default=None, alias="toolServerId")
    tool_name: str | None = Field(default=None, alias="toolName")
    cost: float | int | None = None
    input: dict[str, Any] | None = None
    output: ToolCallOutput | None = None


class ToolCallCollectionResponse(BaseModel):
    """Paginated list of tool calls (`toolCallCollectionResponse`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[MinimizedToolCall] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class Source(BaseModel):
    """Source object (`source`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    name: str
    description: str | None = None
    source_type: str = Field(alias="sourceType")
    input_type: str = Field(alias="inputType")
    local_uri: str | None = Field(default=None, alias="localUri")
    remote_uri: str | None = Field(default=None, alias="remoteUri")
    metadata: dict[str, Any] | None = None
    secrets: dict[str, Any] | str | None = None
    source_template_id: str | None = Field(default=None, alias="sourceTemplateId")
    source_template_version: int | None = Field(default=None, alias="sourceTemplateVersion")
    insert_timestamp: str | None = Field(default=None, alias="insertTimestamp")
    update_timestamp: str | None = Field(default=None, alias="updateTimestamp")


class SourceCollectionResponse(BaseModel):
    """Paginated list of sources (`sourceCollection`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[Source] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class SourceFile(BaseModel):
    """Source file metadata object (`sourceFile`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    source_file_id: str = Field(alias="sourceFileId")
    source_id: str = Field(alias="sourceId")
    filepath: str
    filters: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = None
    insert_timestamp: str | None = Field(default=None, alias="insertTimestamp")
    update_timestamp: str | None = Field(default=None, alias="updateTimestamp")


class SourceFileCollectionResponse(BaseModel):
    """Paginated list of source files (`sourceFileCollection`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    count: int | None = None
    items: list[SourceFile] | None = None
    limit: int | None = None
    name: str | None = None
    start: int | None = None


class SourceFileTagRequest(BaseModel):
    """Request payload for ``POST /tags`` (``sourceFileTagRequest``)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    name: str
    description: str | None = None
    source_id: str | None = Field(default=None, alias="sourceId")

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return validate_resource_name(value)

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str | None) -> str | None:
        return validate_optional_description(value)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        validate_path_id(value, field_name="source_id")
        return value

    def to_api_payload(self) -> dict[str, Any]:
        """Serialize only explicitly provided fields using OpenAPI camelCase names."""
        payload: dict[str, Any] = {"name": self.name}
        if self.description is not None:
            payload["description"] = self.description
        if self.source_id is not None:
            payload["sourceId"] = self.source_id
        return payload


class SourceFileTagResponse(BaseModel):
    """Response model for ``POST /tags`` (``sourceFileTagResponse``)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    name: str
    description: str | None = None
    source_id: str | None = Field(default=None, alias="sourceId")
    metadata: dict[str, Any] | None = None
    insert_timestamp: str | None = Field(default=None, alias="insertTimestamp")
    update_timestamp: str | None = Field(default=None, alias="updateTimestamp")


class ResponseMessage(BaseModel):
    """Confirmation message response (`responseMessage`)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    message: str


class SourceFileUploadResponse(BaseModel):
    """Response model for ``POST /sources/{sourceId}/files`` (``sourceFileResponse``)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    source_id: str = Field(alias="sourceId")


class UploadedSourceFile(BaseModel):
    """Client result combining ``sourceFileResponse`` with validated upload metadata."""

    model_config = ConfigDict(extra="forbid")

    id: str
    source_id: str
    filename: str
    size_bytes: int
    content_type: str


class CreateLocalSourceRequest(BaseModel):
    """Strictly restricted ``POST /sources`` request for ``local`` file sources only.

    Forbids ``secrets``, ``remoteUri``, ``id``, ``metadata``, non-local ``sourceType``,
    non-file ``inputType``, and any unknown fields.
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    name: str
    description: str | None = None
    source_type: Literal["local"] = Field(default="local", alias="sourceType")
    input_type: Literal["file"] = Field(default="file", alias="inputType")

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return validate_resource_name(value)

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str | None) -> str | None:
        return validate_optional_description(value)

    def to_api_payload(self) -> dict[str, Any]:
        """Serialize the exact OpenAPI payload for a local source (never includes secrets/URI)."""
        payload: dict[str, Any] = {
            "name": self.name,
            "sourceType": "local",
            "inputType": "file",
        }
        if self.description is not None:
            payload["description"] = self.description
        return payload
