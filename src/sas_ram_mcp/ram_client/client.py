"""Async HTTP client for the SAS Retrieval Agent Manager REST API."""

import json
import logging
from collections.abc import Callable
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any, Literal, Self
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ValidationError

from sas_ram_mcp.auth import (
    AuthProvider,
    CredentialAuthProvider,
)
from sas_ram_mcp.config import Settings
from sas_ram_mcp.credentials import build_default_credential_chain
from sas_ram_mcp.errors import (
    ConfigurationError,
    RamApiError,
    RamAuthenticationError,
    RamResponseTooLargeError,
    RamTimeoutError,
    RamTransportError,
)
from sas_ram_mcp.limits import validate_query_content_length
from sas_ram_mcp.ram_client.models import (
    AgentCollectionResponse,
    AsyncQueryResponse,
    CollectionCollectionResponse,
    CreateLocalSourceRequest,
    LlmCallCollectionResponse,
    LlmCollectionResponse,
    QueryCollectionResponse,
    QueryResponse,
    QuerySessionCollectionResponse,
    ResponseMessage,
    RetrievalCallCollectionResponse,
    RootResponse,
    SasApiException,
    Source,
    SourceCollectionResponse,
    SourceFile,
    SourceFileCollectionResponse,
    SourceFileTagCollectionResponse,
    SourceFileTagRequest,
    SourceFileTagResponse,
    SourceFileUploadResponse,
    ToolCallCollectionResponse,
    UploadedSourceFile,
    UserAgentQueryRequest,
    UserCollectionQueryRequest,
)
from sas_ram_mcp.ram_client.pagination import validate_pagination_params
from sas_ram_mcp.ram_client.sanitizers import (
    SECRET_REDACTED_MARKER,
    decode_and_validate_upload_bytes,
    redact_nested_secrets,
    strip_uri_userinfo,
    validate_path_id,
    validate_upload_content_type,
    validate_upload_filename,
)

logger = logging.getLogger(__name__)

_SAFE_REQUEST_ID_HEADERS: tuple[str, ...] = (
    "x-request-id",
    "x-correlation-id",
    "sas-correlator",
    "x-sas-correlator",
    "traceparent",
    "x-trace-id",
)

_GENERIC_STATUS_MESSAGES: dict[int, str] = {
    400: "Bad request rejected by SAS RAM API.",
    401: "Authentication failed or bearer token was rejected by SAS RAM API.",
    403: "Access forbidden by SAS RAM API.",
    404: "Requested SAS RAM resource was not found.",
    409: "Request conflicted with current SAS RAM resource state.",
    413: "Request payload too large for SAS RAM API.",
    415: "Unsupported media type rejected by SAS RAM API.",
    422: "Unprocessable entity reported by SAS RAM API.",
    429: "SAS RAM API rate limit exceeded.",
}


def _generic_error_message(status_code: int) -> str:
    if status_code in _GENERIC_STATUS_MESSAGES:
        return _GENERIC_STATUS_MESSAGES[status_code]
    if 500 <= status_code <= 599:
        return "SAS RAM API server error."
    return "SAS RAM API request error."


def _extract_request_id(response: httpx.Response) -> str | None:
    for header_name in _SAFE_REQUEST_ID_HEADERS:
        value = response.headers.get(header_name)
        if isinstance(value, str):
            stripped = value.strip()
            if stripped:
                return stripped
    return None


def _blocking_cookie_jar() -> CookieJar:
    """Return a cookie jar that never stores cookies (prevents cross-caller leakage)."""
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


def build_shared_http_client(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Build the single ``httpx.AsyncClient`` shared by all RAM clients of a server.

    The client carries no credentials and never stores cookies, so it is safe to
    share across callers; per-request ``Authorization`` headers are supplied by
    each ``RAMClient``'s own ``AuthProvider``.
    """
    return httpx.AsyncClient(
        base_url=settings.base_url or "",
        timeout=settings.request_timeout,
        verify=settings.ssl_verify_target(),
        headers={"Accept": "application/json"},
        cookies=_blocking_cookie_jar(),
        follow_redirects=False,
        transport=transport,
    )


class RAMClient:
    """Async REST client around ``httpx.AsyncClient`` for SAS RAM.

    Constructing ``RAMClient`` never performs any network calls. When ``http_client``
    is supplied, the caller owns that client and ``aclose`` does not close it.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        auth_provider: AuthProvider | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        http_client: httpx.AsyncClient | None = None,
        on_upstream_401: Callable[[httpx.Response], None] | None = None,
    ) -> None:
        self._settings = settings
        self._on_upstream_401 = on_upstream_401
        self._last_request_id: str | None = None
        self._last_status_code: int | None = None
        if auth_provider is not None:
            self._auth_provider = auth_provider
        else:
            self._auth_provider = CredentialAuthProvider(
                build_default_credential_chain(settings),
                base_url=settings.base_url,
            )

        if http_client is not None:
            self._http = http_client
            self._owns_http = False
        else:
            self._http = build_shared_http_client(settings, transport=transport)
            self._owns_http = True

    def __repr__(self) -> str:
        return (
            f"RAMClient(base_url={self.base_url!r}, "
            f"auth_provider={self._auth_provider!r}, "
            f"closed={self.is_closed})"
        )

    @property
    def settings(self) -> Settings:
        """Return the configuration bound to this client."""
        return self._settings

    @property
    def base_url(self) -> str:
        """Return the configured base URL string without trailing slash (empty if unset)."""
        return str(self._http.base_url).rstrip("/")

    @property
    def is_closed(self) -> bool:
        """Return whether the underlying ``httpx.AsyncClient`` is closed."""
        return self._http.is_closed

    @property
    def last_request_id(self) -> str | None:
        """Return the upstream correlation ID observed on the most recent HTTP response."""
        return self._last_request_id

    @property
    def last_status_code(self) -> int | None:
        """Return the HTTP status code observed on the most recent HTTP response."""
        return self._last_status_code

    def require_base_url(self) -> str:
        """Validate and return the configured base URL, or raise ``ConfigurationError``."""
        raw = self._settings.base_url
        if not raw:
            raise ConfigurationError(
                "SAS_RAM_BASE_URL must be configured before making SAS RAM API requests."
            )
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigurationError("SAS_RAM_BASE_URL must be an absolute HTTP or HTTPS URL.")
        return raw

    async def aclose(self) -> None:
        """Close the underlying ``httpx.AsyncClient`` when owned by this client."""
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        operation: str,
        params: dict[str, str | int | bool] | None = None,
        json_body: dict[str, Any] | None = None,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        expect_empty_body: bool = False,
        timeout: float | None = None,
    ) -> tuple[Any, int]:
        self._last_request_id = None
        self._last_status_code = None
        self.require_base_url()
        auth_headers = await self._auth_provider.get_headers()
        request_headers: dict[str, str] = dict(auth_headers)
        if json_body is not None and files is None:
            request_headers["Content-Type"] = "application/json"

        logger.debug(
            "Sending SAS RAM request: method=%s path=%s operation=%s",
            method,
            path,
            operation,
        )

        effective_timeout = timeout if timeout is not None else self._settings.request_timeout
        max_bytes = self._settings.mcp_max_response_bytes
        try:
            async with self._http.stream(
                method,
                path,
                params=params,
                json=json_body,
                files=files,
                headers=request_headers,
                timeout=effective_timeout,
            ) as response:
                status_code = response.status_code
                request_id = _extract_request_id(response)
                self._last_status_code = status_code
                self._last_request_id = request_id

                if status_code == 401 and self._on_upstream_401 is not None:
                    self._on_upstream_401(response)

                content_length_raw = response.headers.get("content-length")
                if isinstance(content_length_raw, str):
                    try:
                        declared_length = int(content_length_raw.strip())
                    except ValueError:
                        declared_length = None
                    if declared_length is not None and declared_length > max_bytes:
                        raise RamResponseTooLargeError(
                            status_code=status_code,
                            max_bytes=max_bytes,
                            received_bytes=declared_length,
                            request_id=request_id,
                            operation=operation,
                        )

                body_chunks = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body_chunks) + len(chunk) > max_bytes:
                        raise RamResponseTooLargeError(
                            status_code=status_code,
                            max_bytes=max_bytes,
                            received_bytes=len(body_chunks) + len(chunk),
                            request_id=request_id,
                            operation=operation,
                        )
                    body_chunks.extend(chunk)
        except httpx.TimeoutException as exc:
            raise RamTimeoutError(
                f"SAS RAM request timed out during '{operation}'.",
                operation=operation,
            ) from exc
        except httpx.TransportError as exc:
            raise RamTransportError(
                f"SAS RAM transport error during '{operation}'.",
                operation=operation,
            ) from exc

        body_bytes = bytes(body_chunks)

        if status_code >= 400:
            auth_val = request_headers.get("Authorization", "")
            sent_secret = auth_val.split(None, 1)[1].strip() if " " in auth_val else None
            raise self._build_api_error(
                status_code=status_code,
                body_bytes=body_bytes,
                operation=operation,
                request_id=request_id,
                redacted_secret=sent_secret,
            )

        if expect_empty_body and (status_code == 204 or not body_bytes):
            return None, status_code

        try:
            return json.loads(body_bytes), status_code
        except (ValueError, UnicodeDecodeError) as exc:
            raise RamApiError(
                "SAS RAM API returned invalid JSON in success response.",
                status_code=status_code,
                request_id=request_id,
                operation=operation,
            ) from exc

    def _build_api_error(
        self,
        *,
        status_code: int,
        body_bytes: bytes,
        operation: str,
        request_id: str | None,
        redacted_secret: str | None = None,
    ) -> RamApiError:
        message = _generic_error_message(status_code)
        error_code: int | float | None = None
        details: list[str] = []

        try:
            raw_json = json.loads(body_bytes)
        except (ValueError, UnicodeDecodeError):
            raw_json = None

        if isinstance(raw_json, dict):
            try:
                parsed = SasApiException.model_validate(raw_json)
            except ValidationError:
                parsed = None
            if parsed is not None:
                if parsed.message and parsed.message.strip():
                    message = parsed.message.strip()
                error_code = parsed.error_code
                details = parsed.details

        if redacted_secret and len(redacted_secret) >= 4:
            message = message.replace(redacted_secret, "[REDACTED]")
            details = [d.replace(redacted_secret, "[REDACTED]") for d in details]

        error_cls: type[RamApiError] = RamAuthenticationError if status_code == 401 else RamApiError
        return error_cls(
            message,
            status_code=status_code,
            error_code=error_code,
            details=details,
            request_id=request_id,
            operation=operation,
        )

    def _validate_model[ModelT: BaseModel](
        self,
        model_cls: type[ModelT],
        payload: Any,
        *,
        operation: str,
        status_code: int = 200,
    ) -> ModelT:
        try:
            return model_cls.model_validate(payload)
        except ValidationError as exc:
            raise RamApiError(
                "SAS RAM API returned an unexpected response payload.",
                status_code=status_code,
                operation=operation,
            ) from exc

    async def get_root(self) -> RootResponse:
        """Call ``GET /`` (``operationId: root``)."""
        data, status_code = await self._request("GET", "/", operation="root")
        return self._validate_model(
            RootResponse,
            data,
            operation="root",
            status_code=status_code,
        )

    async def list_agents(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> AgentCollectionResponse:
        """Call ``GET /agents`` (``operationId: getAgents``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getAgents", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/agents",
            operation="getAgents",
            params=params or None,
        )
        return self._validate_model(
            AgentCollectionResponse,
            data,
            operation="getAgents",
            status_code=status_code,
        )

    async def list_collections(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> CollectionCollectionResponse:
        """Call ``GET /collections`` (``operationId: getCollections``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getCollections", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/collections",
            operation="getCollections",
            params=params or None,
        )
        return self._validate_model(
            CollectionCollectionResponse,
            data,
            operation="getCollections",
            status_code=status_code,
        )

    async def list_llms(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> LlmCollectionResponse:
        """Call ``GET /llms`` (``operationId: getLlms``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getLlms", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/llms",
            operation="getLlms",
            params=params or None,
        )
        return self._validate_model(
            LlmCollectionResponse,
            data,
            operation="getLlms",
            status_code=status_code,
        )

    async def list_query_sessions(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
        sort_by: str | None = None,
    ) -> QuerySessionCollectionResponse:
        """Call ``GET /querySessions`` (``operationId: getQuerySessions``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params(
                "getQuerySessions",
                filter=filter,
                limit=limit,
                start=start,
                sort_by=sort_by,
            )
        )
        data, status_code = await self._request(
            "GET",
            "/querySessions",
            operation="getQuerySessions",
            params=params or None,
        )
        return self._validate_model(
            QuerySessionCollectionResponse,
            data,
            operation="getQuerySessions",
            status_code=status_code,
        )

    async def list_tags(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> SourceFileTagCollectionResponse:
        """Call ``GET /tags`` (``operationId: getTags``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getTags", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/tags",
            operation="getTags",
            params=params or None,
        )
        return self._validate_model(
            SourceFileTagCollectionResponse,
            data,
            operation="getTags",
            status_code=status_code,
        )

    async def list_queries(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> QueryCollectionResponse:
        """Call ``GET /query`` (``operationId: getQueries``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getQueries", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/query",
            operation="getQueries",
            params=params or None,
        )
        return self._validate_model(
            QueryCollectionResponse,
            data,
            operation="getQueries",
            status_code=status_code,
        )

    async def list_llm_calls(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> LlmCallCollectionResponse:
        """Call ``GET /llmCalls`` (``operationId: getLlmCalls``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getLlmCalls", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/llmCalls",
            operation="getLlmCalls",
            params=params or None,
        )
        return self._validate_model(
            LlmCallCollectionResponse,
            data,
            operation="getLlmCalls",
            status_code=status_code,
        )

    async def list_retrieval_calls(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> RetrievalCallCollectionResponse:
        """Call ``GET /retrievalCalls`` (``operationId: getRetrievalCalls``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getRetrievalCalls", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/retrievalCalls",
            operation="getRetrievalCalls",
            params=params or None,
        )
        return self._validate_model(
            RetrievalCallCollectionResponse,
            data,
            operation="getRetrievalCalls",
            status_code=status_code,
        )

    async def list_tool_calls(
        self,
        *,
        filter: str | None = None,
        limit: int | None = 50,
        start: int | None = 0,
    ) -> ToolCallCollectionResponse:
        """Call ``GET /toolCalls`` (``operationId: getToolCalls``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getToolCalls", filter=filter, limit=limit, start=start)
        )
        data, status_code = await self._request(
            "GET",
            "/toolCalls",
            operation="getToolCalls",
            params=params or None,
        )
        return self._validate_model(
            ToolCallCollectionResponse,
            data,
            operation="getToolCalls",
            status_code=status_code,
        )

    @staticmethod
    def _sanitize_source(source: Source) -> Source:
        """Unconditionally redact secrets and strip userinfo from ``remote_uri``."""
        return source.model_copy(
            update={
                "secrets": SECRET_REDACTED_MARKER if source.secrets is not None else None,
                "remote_uri": strip_uri_userinfo(source.remote_uri),
                "metadata": (
                    redact_nested_secrets(source.metadata) if source.metadata is not None else None
                ),
            }
        )

    @staticmethod
    def _sanitize_source_file(source_file: SourceFile) -> SourceFile:
        """Unconditionally redact any nested secret/credential keys in source file metadata."""
        return source_file.model_copy(
            update={
                "metadata": (
                    redact_nested_secrets(source_file.metadata)
                    if source_file.metadata is not None
                    else None
                ),
                "filters": (
                    redact_nested_secrets(source_file.filters)
                    if source_file.filters is not None
                    else None
                ),
            }
        )

    async def list_sources(
        self,
        *,
        limit: int | None = 10,
        start: int | None = 0,
        sort_by: str | None = None,
    ) -> SourceCollectionResponse:
        """Call ``GET /sources`` (``operationId: getSources``)."""
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params("getSources", limit=limit, start=start, sort_by=sort_by)
        )
        data, status_code = await self._request(
            "GET",
            "/sources",
            operation="getSources",
            params=params or None,
        )
        validated = self._validate_model(
            SourceCollectionResponse,
            data,
            operation="getSources",
            status_code=status_code,
        )
        if validated.items is not None:
            validated = validated.model_copy(
                update={"items": [self._sanitize_source(item) for item in validated.items]}
            )
        return validated

    async def get_source(self, *, source_id: str) -> Source:
        """Call ``GET /sources/{sourceId}`` (``operationId: getSource``)."""
        safe_source_id = validate_path_id(source_id, field_name="source_id")
        data, status_code = await self._request(
            "GET",
            f"/sources/{safe_source_id}",
            operation="getSource",
        )
        validated = self._validate_model(
            Source,
            data,
            operation="getSource",
            status_code=status_code,
        )
        return self._sanitize_source(validated)

    async def list_source_files(
        self,
        *,
        source_id: str,
        limit: int | None = 10,
        start: int | None = 0,
        sort_by: str | None = None,
    ) -> SourceFileCollectionResponse:
        """Call ``GET /sources/{sourceId}/files`` (``operationId: getSourceFiles``)."""
        safe_source_id = validate_path_id(source_id, field_name="source_id")
        params: dict[str, str | int | bool] = dict(
            validate_pagination_params(
                "getSourceFiles",
                limit=limit,
                start=start,
                sort_by=sort_by,
            )
        )
        data, status_code = await self._request(
            "GET",
            f"/sources/{safe_source_id}/files",
            operation="getSourceFiles",
            params=params or None,
        )
        validated = self._validate_model(
            SourceFileCollectionResponse,
            data,
            operation="getSourceFiles",
            status_code=status_code,
        )
        if validated.items is not None:
            validated = validated.model_copy(
                update={"items": [self._sanitize_source_file(item) for item in validated.items]}
            )
        return validated

    async def get_source_file(self, *, source_id: str, file_id: str) -> SourceFile:
        """Call ``GET /sources/{sourceId}/files/{fileId}`` (``operationId: getSourceFile``)."""
        safe_source_id = validate_path_id(source_id, field_name="source_id")
        safe_file_id = validate_path_id(file_id, field_name="file_id")
        data, status_code = await self._request(
            "GET",
            f"/sources/{safe_source_id}/files/{safe_file_id}",
            operation="getSourceFile",
        )
        validated = self._validate_model(
            SourceFile,
            data,
            operation="getSourceFile",
            status_code=status_code,
        )
        return self._sanitize_source_file(validated)

    async def query_agent(
        self,
        *,
        agent_id: str,
        content: str,
        query_session_id: str | None = None,
        synchronous: bool = True,
        persistent: bool = False,
    ) -> QueryResponse | AsyncQueryResponse:
        """Call ``POST /query`` for an agent (``operationId: createQuery``).

        Defaults to ``persistent=False`` (privacy-by-default transient query) and
        ``synchronous=True``. Always sends ``persistent`` explicitly rather than
        omitting it because the upstream SAS RAM OpenAPI specification defaults
        ``persistent`` to ``true``.
        """
        request_model = UserAgentQueryRequest(
            agentId=agent_id,
            content=content,
            querySessionId=query_session_id,
        )
        validate_query_content_length(
            request_model.content, max_chars=self._settings.mcp_max_query_chars
        )
        return await self._create_query(
            request_model.model_dump(by_alias=True, exclude_none=True),
            synchronous=synchronous,
            persistent=persistent,
        )

    async def query_collections(
        self,
        *,
        collection_ids: list[str],
        content: str,
        query_session_id: str | None = None,
        synchronous: bool = True,
        persistent: bool = False,
    ) -> QueryResponse | AsyncQueryResponse:
        """Call ``POST /query`` for collections (``operationId: createQuery``).

        Defaults to ``persistent=False`` (privacy-by-default transient query) and
        ``synchronous=True``. Always sends ``persistent`` explicitly rather than
        omitting it because the upstream SAS RAM OpenAPI specification defaults
        ``persistent`` to ``true``.
        """
        request_model = UserCollectionQueryRequest(
            collectionIds=collection_ids,
            content=content,
            querySessionId=query_session_id,
        )
        validate_query_content_length(
            request_model.content, max_chars=self._settings.mcp_max_query_chars
        )
        return await self._create_query(
            request_model.model_dump(by_alias=True, exclude_none=True),
            synchronous=synchronous,
            persistent=persistent,
        )

    async def _create_query(
        self,
        body: dict[str, Any],
        *,
        synchronous: bool,
        persistent: bool,
    ) -> QueryResponse | AsyncQueryResponse:
        params: dict[str, str | int | bool] = {
            "synchronous": synchronous,
            "persistent": persistent,
        }
        data, status_code = await self._request(
            "POST",
            "/query",
            operation="createQuery",
            params=params,
            json_body=body,
            timeout=self._settings.query_timeout,
        )
        if not synchronous and isinstance(data, dict) and "queryId" in data and "id" not in data:
            return self._validate_model(
                AsyncQueryResponse,
                data,
                operation="createQuery",
                status_code=status_code,
            )
        return self._validate_model(
            QueryResponse,
            data,
            operation="createQuery",
            status_code=status_code,
        )

    async def create_tag(
        self,
        *,
        name: str,
        description: str | None = None,
        source_id: str | None = None,
    ) -> SourceFileTagResponse:
        """Call ``POST /tags`` (``operationId: createTag``)."""
        request_model = SourceFileTagRequest(
            name=name,
            description=description,
            sourceId=source_id,
        )
        data, status_code = await self._request(
            "POST",
            "/tags",
            operation="createTag",
            json_body=request_model.to_api_payload(),
        )
        return self._validate_model(
            SourceFileTagResponse,
            data,
            operation="createTag",
            status_code=status_code,
        )

    async def tag_source_file(
        self,
        *,
        source_id: str,
        file_id: str,
        tag_id: str,
    ) -> ResponseMessage:
        """Call ``PUT /sources/{sourceId}/files/{fileId}/tags/{tagId}`` (``updateFileWithTag``)."""
        safe_source_id = validate_path_id(source_id, field_name="source_id")
        safe_file_id = validate_path_id(file_id, field_name="file_id")
        safe_tag_id = validate_path_id(tag_id, field_name="tag_id")
        data, status_code = await self._request(
            "PUT",
            f"/sources/{safe_source_id}/files/{safe_file_id}/tags/{safe_tag_id}",
            operation="updateFileWithTag",
        )
        return self._validate_model(
            ResponseMessage,
            data,
            operation="updateFileWithTag",
            status_code=status_code,
        )

    async def untag_source_file(
        self,
        *,
        source_id: str,
        file_id: str,
        tag_id: str,
    ) -> None:
        """Call ``DELETE /sources/{sourceId}/files/{fileId}/tags/{tagId}``."""
        safe_source_id = validate_path_id(source_id, field_name="source_id")
        safe_file_id = validate_path_id(file_id, field_name="file_id")
        safe_tag_id = validate_path_id(tag_id, field_name="tag_id")
        await self._request(
            "DELETE",
            f"/sources/{safe_source_id}/files/{safe_file_id}/tags/{safe_tag_id}",
            operation="deleteTagFromSourceFile",
            expect_empty_body=True,
        )

    async def upload_source_file(
        self,
        *,
        source_id: str,
        filename: str,
        content: str,
        encoding: Literal["utf-8", "base64"] = "utf-8",
        content_type: str | None = None,
    ) -> UploadedSourceFile:
        """Call ``POST /sources/{sourceId}/files`` (``operationId: createSourceFile``).

        Content is supplied strictly in-call (UTF-8 text or base64); never reads the
        server filesystem. Validates ID, filename, extension/MIME allowlist, and decoded
        byte size before any network request.
        """
        safe_source_id = validate_path_id(source_id, field_name="source_id")
        safe_filename, default_content_type = validate_upload_filename(filename)
        resolved_content_type = validate_upload_content_type(
            content_type,
            default_content_type=default_content_type,
        )
        payload_bytes = decode_and_validate_upload_bytes(
            content,
            encoding=encoding,
            max_bytes=self._settings.mcp_max_upload_bytes,
        )
        data, status_code = await self._request(
            "POST",
            f"/sources/{safe_source_id}/files",
            operation="createSourceFile",
            files={"file": (safe_filename, payload_bytes, resolved_content_type)},
        )
        validated = self._validate_model(
            SourceFileUploadResponse,
            data,
            operation="createSourceFile",
            status_code=status_code,
        )
        return UploadedSourceFile(
            id=validated.id,
            source_id=validated.source_id,
            filename=safe_filename,
            size_bytes=len(payload_bytes),
            content_type=resolved_content_type,
        )

    async def create_local_source(
        self,
        *,
        name: str,
        description: str | None = None,
    ) -> Source:
        """Call ``POST /sources`` restricted strictly to ``local`` file sources."""
        request_model = CreateLocalSourceRequest(
            name=name,
            description=description,
        )
        data, status_code = await self._request(
            "POST",
            "/sources",
            operation="createSource",
            json_body=request_model.to_api_payload(),
        )
        validated = self._validate_model(
            Source,
            data,
            operation="createSource",
            status_code=status_code,
        )
        return self._sanitize_source(validated)
