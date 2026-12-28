# MCP Tool Catalog

Authoritative reference for every MCP tool registered by `sas-ram-mcp`, derived from the pinned SAS Retrieval Agent Manager v1 OpenAPI contract (see [`spec/README.md`](../spec/README.md) to obtain and verify the official specification independently). See [docs/openapi-coverage.md](openapi-coverage.md) for the generated OpenAPI operation matrix and [COMPATIBILITY.md](../COMPATIBILITY.md) for evidence definitions.

## Risk Classes & Registration Policy

| Risk Class | v1.0 Tool Count | Registration Gate | Call-Time Enforcement |
| --- | --- | --- | --- |
| `READ_ONLY` | `14` | Always registered (default) | Always permitted |
| `EXECUTION` | `2` | Always registered (default) | Always permitted (bounded by `SAS_RAM_MCP_MAX_QUERY_CHARS` and `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES`) |
| `WRITE` | `5` | Registered only when `SAS_RAM_MCP_ENABLE_WRITE=true` (disabled by default; `21` total tools when enabled) | Refuses with `[policy_disabled]` before any upstream call if gate is off |
| `DESTRUCTIVE` | `0` | Not shipped in v1.0 (`SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false` default) | Refuses with `[policy_disabled]` before any upstream call if gate is off |
| `ADMIN_OR_UNSUPPORTED` | `0` | Never registered (`updateSourceTriggerAutomation`, A2A `agentAgentQueryRequest`) | Rejected by registration framework |

> **Client/IDE Tool Toggles**: Client-side or IDE-side controls that disable an MCP server or individual tools are optional session-level defense in depth and **do not** change a tool's server-side risk classification or registration boundary. Server-side risk gates (`SAS_RAM_MCP_ENABLE_WRITE`, `SAS_RAM_MCP_ENABLE_DESTRUCTIVE`) remain authoritative for all clients.

All upstream responses are bounded by `SAS_RAM_MCP_MAX_RESPONSE_BYTES` (default `1048576` bytes, range `65536..16777216`) before JSON parsing. Paginated list tools never auto-fetch additional pages and return `count`, `start`, `limit`, and `has_more` (inferred strictly from response fields).

---

## Default Core Discovery & Query Tools (`5` tools, exposed by default)

### `ram_status`
- **Operation**: `GET /` (`operationId: root`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (`stdio`, remote `oauth-proxy`)
- **Parameters**: None
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT` (`30.0`s), `SAS_RAM_MCP_MAX_RESPONSE_BYTES` (`1048576` B)
- **Example**: `{}` -> `{"status": "ok", "version": "1", "links": [...]}`

### `ram_list_agents`
- **Operation**: `GET /agents` (`operationId: getAgents`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (`stdio`, remote `oauth-proxy`)
- **Parameters**: `filter: str | None` (attributes: `id`, `name`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`)
- **Limits**: Single page only; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10, "start": 0}` -> `{"items": [...], "count": 1, "limit": 10, "start": 0, "has_more": false, "name": "agents"}`

### `ram_list_collections`
- **Operation**: `GET /collections` (`operationId: getCollections`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (`stdio`), `UNIT/CONTRACT-TESTED` (remote)
- **Parameters**: `filter: str | None` (attributes: `id`, `name`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`)
- **Limits**: Single page only; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 25, "start": 0}` -> `{"items": [...], "count": 1, "limit": 25, "start": 0, "has_more": false, "name": "collections"}`

### `ram_query_agent`
- **Operation**: `POST /query` (`operationId: createQuery`, variant `userAgentQueryRequest`) | **Risk**: `EXECUTION` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (`stdio`), `UNIT/CONTRACT-TESTED` (remote)
- **Parameters**: `agent_id: str` (required, non-blank), `content: str` (required, non-blank), `query_session_id: str | None = None`, `persistent: bool = False` (always sent explicitly), `synchronous: bool = True`
- **Limits**: `SAS_RAM_MCP_MAX_QUERY_CHARS` (`16000`), `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES` (`4`), `SAS_RAM_QUERY_TIMEOUT` (`120.0`s), `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, `0` retries
- **Example**: `{"agent_id": "agent-1", "content": "Summarize quarterly revenue."}`

### `ram_query_collections`
- **Operation**: `POST /query` (`operationId: createQuery`, variant `userCollectionQueryRequest`) | **Risk**: `EXECUTION` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (`stdio`), `UNIT/CONTRACT-TESTED` (remote)
- **Parameters**: `collection_ids: list[str]` (required, non-empty, each non-blank), `content: str` (required, non-blank), `query_session_id: str | None = None`, `persistent: bool = False` (always sent explicitly), `synchronous: bool = True`
- **Limits**: `SAS_RAM_MCP_MAX_QUERY_CHARS` (`16000`), `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES` (`4`), `SAS_RAM_QUERY_TIMEOUT` (`120.0`s), `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, `0` retries
- **Example**: `{"collection_ids": ["col-1"], "content": "Find retention policy."}`

---

## Default Discovery & Query History Tools (`4` tools, exposed by default)

### `ram_list_llms`
- **Operation**: `GET /llms` (`operationId: getLlms`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `filter: str | None` (attributes: `id`, `name`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`)
- **Limits**: Single page only; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 20, "start": 0}` -> `{"items": [...], "count": 1, "limit": 20, "start": 0, "has_more": false, "name": "llms"}`

### `ram_list_query_sessions`
- **Operation**: `GET /querySessions` (`operationId: getQuerySessions`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `filter: str | None` (attributes: `id`, `title`), `sort_by: str | None` (`sortBy`: `id`, `title`, `insertTimestamp`, `updateTimestamp`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`)
- **Limits**: Single page only; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10, "start": 0}`

### `ram_list_tags`
- **Operation**: `GET /tags` (`operationId: getTags`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `filter: str | None` (attributes: `id`, `name`, `sourceId`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`)
- **Limits**: Single page only; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 50, "start": 0}`

### `ram_list_queries`
- **Operation**: `GET /query` (`operationId: getQueries`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only, including `include_content=false` omission and `include_content=true` truncation)
- **Parameters**: `filter: str | None` (passed through unchanged; OpenAPI lists `id`, `querySessionId`, `parentQueryId` without defining filter syntax), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`), `include_content: bool = False` (defaults to omitting `content`, `answer`, `context`, and `tool_calls` with `"[OMITTED: set include_content=true]"`; truncates to `SAS_RAM_MCP_MAX_FIELD_CHARS` when `true`)
- **Limits**: Single page only; `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000`), `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10, "start": 0}`

---

## Default Observability Tools (`3` tools, exposed by default)

All three observability tools (and `ram_list_queries` above) default to `include_content=false`, replacing free-text content fields with `"[OMITTED: set include_content=true]"` while retaining identifiers, model metadata, status, token counts, and costs. When `include_content=true`, each string inside a content field is truncated to `SAS_RAM_MCP_MAX_FIELD_CHARS` (default `2000`, range `200..20000`) with marker `...[TRUNCATED]`.

| Tool | OpenAPI Schema | Content Fields Omitted by Default (`include_content=false`) | Safe Metadata Always Retained |
| --- | --- | --- | --- |
| `ram_list_queries` | `minimizedQuery`, `queryOutput` | `content`, `response.answer`, `response.context`, `response.toolCalls` | `id`, `querySessionId`, `parentQueryId`, `origin`, `target`, `targetId`, `errorCode`, `errorText`, `response.usageMetadata` |
| `ram_list_llm_calls` | `minimizedLlmCall`, `llmCallInput`, `llmCallOutput` | `input.content`, `output.response`, `output.toolCalls` | `id`, `llmId`, `parentQueryId`, `input.modelName`, `input.modelProvider`, `input.temperature`, `promptTokens`, `completionTokens`, `promptCost`, `completionCost` |
| `ram_list_retrieval_calls` | `minimizedRetrievalCall` | `input`, `output` (retrieved documents / `pageContent`) | `id`, `parentQueryId`, `completionTokens`, `completionCost` |
| `ram_list_tool_calls` | `minimizedToolCall`, `toolCallOutput` | `input`, `output.content`, `output.structuredContent` | `id`, `parentQueryId`, `toolServerId`, `toolName`, `cost`, `output.isError` |

### `ram_list_llm_calls`
- **Operation**: `GET /llmCalls` (`operationId: getLlmCalls`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `filter: str | None` (`id`, `llmId`, `parentQueryId`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`), `include_content: bool = False`
- **Limits**: Single page; `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000`), `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10}`

### `ram_list_retrieval_calls`
- **Operation**: `GET /retrievalCalls` (`operationId: getRetrievalCalls`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `filter: str | None` (`id`, `parentQueryId`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`), `include_content: bool = False`
- **Limits**: Single page; `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000`), `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10}`

### `ram_list_tool_calls`
- **Operation**: `GET /toolCalls` (`operationId: getToolCalls`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `filter: str | None` (`id`, `toolServerId`, `toolName`, `parentQueryId`), `limit: int = 50` (`1..100`), `start: int = 0` (`>= 0`), `include_content: bool = False`
- **Limits**: Single page; `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000`), `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10}`

---

## Default Source Inspection Tools (`4` tools, exposed by default)

> **Authorization Notice**: Source endpoints are restricted to authorized users in SAS RAM. An HTTP `403` (translated to a sanitized MCP `api_error`) is expected for callers without SAS RAM source permissions.

**Mandatory security controls**:
- **Unconditional secret redaction**: `source.secrets` and nested secret/credential/token/password keys and `envVars` inside `source.metadata`, `sourceFile.metadata`, and `sourceFile.filters` are replaced with `"[REDACTED]"` (no opt-out parameter; `source.secrets` redaction is `LIVE-VALIDATED`).
- **`remoteUri` userinfo stripping**: Embedded `user:password@` or `user@` in `source.remoteUri` is stripped unconditionally (`UNIT/CONTRACT-TESTED`; not yet exercised against a live remote-URI source).
- **Local path-ID validation**: `source_id` and `file_id` must be non-empty, `<= 128` chars, with no whitespace, control chars, `/`, `\`, `..`, `%`, `?`, or `#`.
- **Per-operation pagination**: OpenAPI specifies `default: 10` and no upper bound; MCPRAM enforces a conservative local policy maximum of `50`.

### `ram_list_sources`
- **Operation**: `GET /sources` (`operationId: getSources`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only; `remoteUri` stripping `UNIT/CONTRACT-TESTED`)
- **Parameters**: `limit: int = 10` (`1..50`, MCPRAM policy max), `start: int = 0` (`>= 0`), `sort_by: str | None` (`name`, `insertTimestamp`, `updateTimestamp`)
- **Limits**: Single page; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"limit": 10, "start": 0}`

### `ram_get_source`
- **Operation**: `GET /sources/{sourceId}` (`operationId: getSource`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (`secrets: "[REDACTED]"` verified live; `remoteUri` stripping `UNIT/CONTRACT-TESTED`)
- **Parameters**: `source_id: str` (required, locally validated path ID)
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"source_id": "src-001"}`

### `ram_list_source_files`
- **Operation**: `GET /sources/{sourceId}/files` (`operationId: getSourceFiles`) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `source_id: str` (required, locally validated path ID), `limit: int = 10` (`1..50`, MCPRAM policy max), `start: int = 0` (`>= 0`), `sort_by: str | None` (`sourceFileId`, `filepath`, `insertTimestamp`, `updateTimestamp`)
- **Limits**: Single page; `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"source_id": "src-001", "limit": 10, "start": 0}`

### `ram_get_source_file`
- **Operation**: `GET /sources/{sourceId}/files/{fileId}` (`operationId: getSourceFile`, metadata only) | **Risk**: `READ_ONLY` | **Default Exposure**: Exposed by default | **Evidence**: `LIVE-VALIDATED` (read-only)
- **Parameters**: `source_id: str` (required, locally validated path ID), `file_id: str` (required, locally validated path ID)
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`
- **Example**: `{"source_id": "src-001", "file_id": "file-001"}`

---

## Opt-In `WRITE` Tools (`5` tools, disabled by default)

> **Server-Wide Opt-In Gate**: None of these `5` tools are registered when `SAS_RAM_MCP_ENABLE_WRITE=false` (the default, exposing `16` tools). When `SAS_RAM_MCP_ENABLE_WRITE=true` (exposing `21` tools with `0` `DESTRUCTIVE` tools), every tool enforces call-time `PolicyDisabledError` defense in depth, performs **zero automatic retries** (returning `"result unknown: verify with the corresponding list tool ... before retrying"` on timeout or transport failure), and emits one sanitized `sas_ram_mcp.audit` (`write_audit`) log record (`tool`, `operation`, `outcome`, `status`, `correlation_id`; never bodies, names, file contents, tokens, headers, or user identity). All `5` tools are `LIVE-VALIDATED` as opt-in `WRITE` capabilities.

### `ram_create_tag`
- **Operation**: `POST /tags` (`operationId: createTag`) | **Risk**: `WRITE` | **Default Exposure**: Opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`) | **Evidence**: `LIVE-VALIDATED`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=true`
- **Parameters**: `name: str` (`1..256` chars, non-blank, no control chars), `description: str | None = None` (`<= 2000` chars), `source_id: str | None = None` (omitted creates a global tag; provided creates a source-scoped tag)
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, `0` retries (verify with `ram_list_tags` before retrying)
- **Example**: `{"name": "release-notes", "description": "Release documentation tags"}`

### `ram_tag_source_file`
- **Operation**: `PUT /sources/{sourceId}/files/{fileId}/tags/{tagId}` (`operationId: updateFileWithTag`) | **Risk**: `WRITE` (idempotent) | **Default Exposure**: Opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`) | **Evidence**: `LIVE-VALIDATED`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=true`
- **Parameters**: `source_id: str`, `file_id: str`, `tag_id: str` (all required, locally validated path IDs `<= 128` chars)
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, `0` retries (verify with `ram_get_source_file` before retrying)
- **Example**: `{"source_id": "src-001", "file_id": "file-001", "tag_id": "tag-001"}`

### `ram_untag_source_file`
- **Operation**: `DELETE /sources/{sourceId}/files/{fileId}/tags/{tagId}` (`operationId: deleteTagFromSourceFile`) | **Risk**: `WRITE` (reversible disassociation, idempotent; removes the tag association without deleting the tag or file) | **Default Exposure**: Opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`) | **Evidence**: `LIVE-VALIDATED`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=true`
- **Parameters**: `source_id: str`, `file_id: str`, `tag_id: str` (all required, locally validated path IDs `<= 128` chars)
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, `0` retries (verify with `ram_get_source_file` before retrying)
- **Example**: `{"source_id": "src-001", "file_id": "file-001", "tag_id": "tag-001"}`

### `ram_upload_source_file`
- **Operation**: `POST /sources/{sourceId}/files` (`operationId: createSourceFile`, `multipart/form-data` field `file`) | **Risk**: `WRITE` | **Default Exposure**: Opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`) | **Evidence**: `LIVE-VALIDATED`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=true`
- **Parameters**: `source_id: str` (locally validated path ID), `filename: str` (`1..255` chars, no path separators, traversal, leading `.`, or control chars, allowed extension), `content: str` (in-call payload only; never reads server filesystem paths), `encoding: Literal["utf-8", "base64"] = "utf-8"`, `content_type: str | None = None`
- **Limits & Policy**: `SAS_RAM_MCP_MAX_UPLOAD_BYTES` (default `1048576`, range `1024..1048576`, enforced on decoded bytes before any request); conservative text-only allowlist (`.txt`, `.md`, `.csv`, `.json`, `.yaml`, `.yml`, `.xml`); `0` retries (verify with `ram_list_source_files` before retrying)
- **Example**: `{"source_id": "src-001", "filename": "summary.md", "content": "# Overview\n...", "encoding": "utf-8"}`

### `ram_create_local_source`
- **Operation**: `POST /sources` (`operationId: createSource`, restricted strictly to `sourceType="local"`, `inputType="file"`) | **Risk**: `WRITE` (high risk) | **Default Exposure**: Opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`) | **Evidence**: `LIVE-VALIDATED`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=true`
- **Parameters**: `name: str` (`1..256` chars, non-blank, no control chars), `description: str | None = None` (`<= 2000` chars). Strictly forbids `secrets`, `remoteUri`, credentials, environment variables, `metadata`, `id`, non-local `sourceType`, non-file `inputType`, and any unknown fields. Does not link the source to any collection.
- **Observed Upstream Behavior**: MCPRAM sends `inputType="file"` per the pinned OpenAPI contract; SAS RAM returns the created local source normalized as `inputType="dir"`, and subsequent file upload succeeds. Unconditional secret redaction and `remoteUri` userinfo stripping apply to any returned source object.
- **Limits**: `SAS_RAM_REQUEST_TIMEOUT`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, `0` retries (verify with `ram_list_sources` before retrying)
- **Example**: `{"name": "local-docs", "description": "Local uploaded documents"}`

---

## Excluded Operations & Blocked Helpers

- **`DESTRUCTIVE` operations (not shipped in v1.0)**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are excluded (`0` destructive tools shipped).
- **`ADMIN_OR_UNSUPPORTED` operations (permanently excluded)**: `updateSourceTriggerAutomation` (`PUT /sources/{sourceId}/triggerAutomation`) and the A2A `agentAgentQueryRequest` variant of `createQuery`.
- **Blocked candidate helper — `ram_get_query_result` (`BLOCKED_PENDING_LIVE_VALIDATION`)**: Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId`. Not implemented because the upstream filter grammar is undocumented and has not been independently observed. Excluded from v1.0; does not block v1.0 release.
