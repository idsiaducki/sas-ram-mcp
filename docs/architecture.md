# MCPRAM Architecture

## 1. Overview

`sas-ram-mcp` is a typed, security-conscious Model Context Protocol (MCP) server built with [FastMCP](https://github.com/jlowin/fastmcp) over the **SAS Retrieval Agent Manager (SAS RAM)** REST API (`/SASRetrievalAgentManager/api/v1`). It translates MCP tool calls into validated, bounded HTTP requests against the pinned SAS RAM OpenAPI v1 contract (`spec/SASRetrievalAgentManager-v1-openapi.yml`), allowing MCP clients to discover SAS RAM resources, execute agent or collection queries, inspect observability and source metadata, and optionally perform gated write operations.

The server supports both **local `stdio`** execution (for individual developer workstations) and **remote Streamable HTTP** execution (for shared multi-user deployments behind HTTPS ingress).

## 2. Component Boundaries

```text
Local mode (stdio):
+-----------------------+        MCP (JSON-RPC / stdio)        +-----------------------+
| MCP Client            | <----------------------------------> | sas-ram-mcp           |
+-----------------------+                                      |  - FastMCP server     |
                                                               |  - Tool & risk layer  |
                                                               |  - RAMClient (httpx)  |
                                                               +-----------+-----------+
                                                                           |
                                                                           | HTTPS + Bearer
                                                                           v
                                                               +-----------------------+
                                                               | SAS RAM REST API      |
                                                               | (.../api/v1)          |
                                                               +-----------------------+

Remote mode (Streamable HTTP):
+-----------------------+   HTTPS + OAuth (Streamable HTTP)    +-----------------------+
| MCP Client            | -----------------------------------> | Ingress / Gateway     |
+-----------------------+                                      +-----------+-----------+
                                                                           |
                                                                           | HTTP :8000
                                                                           v
                                                               +-----------------------+
                                                               | sas-ram-mcp Pod       |
                                                               |  - FastMCP Auth       |
                                                               |    (OAuthProxy /      |
                                                               |     RemoteAuth)       |
                                                               |  - Request-scoped     |
                                                               |    RequestBearerAuth  |
                                                               |  - Shared cookie-free |
                                                               |    httpx.AsyncClient  |
                                                               +-----------+-----------+
                                                                           |
                                                                           | HTTPS + Caller Bearer
                                                                           v
                                                               +-----------------------+
                                                               | SAS RAM REST API      |
                                                               +-----------------------+
```

- **FastMCP server & lifespan (`server.py`, `main.py`)**: Owns transport wiring (`stdio` or `streamable-http`), tool registration, server instructions, error masking (`mask_error_details=True`), health probes (`/health/live`, `/health/ready` in remote mode), optional static HTML browser landing page (`GET /ram-mcp` via `@mcp.custom_route` when `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`, strictly separate from `SAS_RAM_MCP_HTTP_PATH` with zero SAS RAM calls or user data), and uvicorn access-log query-string redaction (`UvicornAccessQueryRedactionFilter`).
- **Typed REST client (`ram_client/`)**: Wraps `httpx.AsyncClient` with explicit TLS verification (`SAS_RAM_VERIFY_SSL=true`, optional `SAS_RAM_CA_BUNDLE`), `follow_redirects=False`, separate request (`30s`) and query (`120s`) timeouts, response byte caps before JSON parsing, response sanitizers, and structured error mapping (`RamApiError`, `RamAuthenticationError`, `RamTimeoutError`, `RamTransportError`, `RamResponseTooLargeError`).
- **Error translation (`tools/_errors.py`)**: Converts client and validation errors into sanitized `ToolError` messages (`configuration_error`, `authentication_error`, `policy_disabled`, `validation_error`, `overload_error`, `api_error`, `timeout_error`, `transport_error`) without exposing bearer tokens, cookies, raw HTML error pages, or complete prompts. `BaseException` (such as `asyncio.CancelledError`) is never swallowed.
- **API base URL**: `SAS_RAM_BASE_URL` must include the full API path (for example, `https://viya.example.com/SASRetrievalAgentManager/api/v1`). `Settings` trims whitespace and trailing slashes but never silently appends `/SASRetrievalAgentManager/api/v1`.

## 3. Authentication Modes

All SAS RAM API endpoints declare `security: [{ httpBearer: [] }]`.

### 3.1 Local `stdio` Credential Chain

In local `stdio` mode, `sas_ram_mcp.credentials` resolves credentials at request time in strict precedence order:

1. `SAS_RAM_ACCESS_TOKEN` environment variable.
2. `~/.sas-ram-mcp/credentials.json` (version `1` schema written atomically by `sas-ram-mcp-login`).
3. `~/.sas/credentials.json` (SAS Viya CLI profile selected by `SAS_CLI_PROFILE`, default `Default`, with optional `sas-endpoint` checked from sibling `~/.sas/config.json`).
4. Unauthenticated fallback (`Authorization` omitted; server starts cleanly without prompting or network calls, and upstream API calls fail safely with `401` or `configuration_error`).

Cache files must be regular, non-symlink files with owner-only POSIX permissions (`0600` or `0400`). Cached endpoints must use `https://` and match the normalized scheme/host/port of `SAS_RAM_BASE_URL`. Timezone-aware UTC expiry timestamps are enforced with a 60-second safety skew.

`sas-ram-mcp-login` performs read-only OIDC discovery (`GET <viya-origin>/SASLogon/.well-known/openid-configuration`), authenticates using Authorization Code + RFC 7636 PKCE (`S256`) with SAS Viya's built-in public `sas.cli` client, reads the authorization code via hidden prompt (`getpass`), exchanges it once with zero retries, and atomically writes `~/.sas-ram-mcp/credentials.json` (`0600`, `fsync`, non-symlink). `sas-ram-mcp auth logout` removes only `~/.sas-ram-mcp/credentials.json`.

### 3.2 Remote `resource-server` Mode

In `SAS_RAM_MCP_AUTH_MODE=resource-server`, MCPRAM acts strictly as an OAuth 2.0 Resource Server using FastMCP's `RemoteAuthProvider` and `SasViyaTokenVerifier`:

- Publishes RFC 9728 Protected Resource Metadata at `/.well-known/oauth-protected-resource<resource_path>`.
- Verifies caller JWTs directly against `SAS_RAM_MCP_JWKS_URI` (`RS256` only), exact `SAS_RAM_MCP_TOKEN_ISSUER`, numeric `exp` and `nbf`, required `sub`, consistent `client_id`/`azp`, and optional `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`.
- Requires no `SAS_RAM_MCP_JWT_SIGNING_KEY`, no callback route, and no persistent OAuth storage.
- Intended for Authorization Servers that support RFC 8414 discovery and Dynamic Client Registration (DCR). **Not recommended for SASLogon**, because SASLogon does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`.

### 3.3 Remote `oauth-proxy` Mode (Recommended for SAS Viya / SASLogon)

In `SAS_RAM_MCP_AUTH_MODE=oauth-proxy`, MCPRAM uses stock FastMCP `OAuthProxy` (live-validated against SAS Viya / SASLogon):

- Bridges RFC 8414 Authorization Server metadata, RFC 7591 Dynamic Client Registration (DCR), and OAuth Client ID Metadata Documents (CIMD) for SASLogon using a registered public SASLogon client (`SAS_RAM_MCP_OAUTH_CLIENT_ID=sas-ram-mcp`, `allowpublic: true`, `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none`, PKCE `S256`, scope `openid`, no SASLogon `client_secret`).
- Requires authoritative `SAS_RAM_MCP_TOKEN_ISSUER`, HTTPS `SAS_RAM_MCP_JWKS_URI`, `SAS_RAM_MCP_BASE_URL`, and `SAS_RAM_MCP_JWT_SIGNING_KEY` (`>=32` chars, used solely by FastMCP to sign/encrypt MCP reference tokens and OAuth state; never sent to SASLogon). Fails closed before serving traffic if any required value is missing or invalid.
- Supports path-scoped deployment (for example, `/sas-ram-mcp` with ingress prefix rewrites for OAuth endpoints) so it avoids colliding with root OAuth routes on shared hosts.
- `SAS_RAM_MCP_ALLOW_RAW_BEARER` defaults to `false`; when explicitly enabled, direct bearer tokens still pass full `RS256` JWKS, exact `iss`, `exp`, `nbf`, and `sub` verification.

| Property | `oauth-proxy` (Recommended for SASLogon) | `resource-server` (RFC 8414 + DCR AS) |
| --- | --- | --- |
| SASLogon compatibility | Live-validated (bridges RFC 8414 + DCR) | Not recommended (SASLogon lacks expected RFC 8414 path and DCR) |
| OAuth endpoints hosted | Path-scoped OAuth proxy routes under `/sas-ram-mcp/*` | Minimal (`/sas-ram-mcp` + RFC 9728 metadata only) |
| Server-side secret | `SAS_RAM_MCP_JWT_SIGNING_KEY` (Kubernetes `Secret`) | None |
| Persistent OAuth state | Single-replica encrypted `FileTreeStore` on `ReadWriteOnce` PVC | None (stateless JWT verification) |

## 4. Request-Scoped Upstream Token Isolation

In remote Streamable HTTP mode (`remote=True`):

- `create_server()` rejects any injected `RAMClient`, requires a FastMCP `AuthProvider`, and owns a single shared credential-free, cookie-free `httpx.AsyncClient` (`build_shared_http_client()` with a blocking cookie jar that drops all `Set-Cookie` headers and `follow_redirects=False`).
- Each tool call resolves the caller's verified `AccessToken` via `fastmcp.server.dependencies.get_access_token()`, fails closed with `authentication_error` if missing or empty, and constructs a lightweight per-request `RAMClient` bound to `RequestBearerAuthProvider(SecretStr(token))`.
- In `oauth-proxy` mode, only the upstream SASLogon access token is forwarded to SAS RAM; FastMCP's MCP-issued reference JWT is never sent upstream.
- Remote mode never consults `SAS_RAM_ACCESS_TOKEN`, `~/.sas-ram-mcp/credentials.json`, or `~/.sas/credentials.json`.

## 5. Tool Registration and Risk Gates

`src/sas_ram_mcp/tools/registry.py` declares an explicit `ToolRiskClass` and OpenAPI `operationId` for every tool:

- **`READ_ONLY` and `EXECUTION` (`16` tools, default)**: Always registered. Query tools (`ram_query_agent`, `ram_query_collections`) default to `synchronous=True` and `persistent=False`, always sending `persistent` explicitly on `POST /query` (overriding the upstream OpenAPI default of `true`), and enforce `SAS_RAM_MCP_MAX_QUERY_CHARS` (`16000`), `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES` (`4`, failing fast with `overload_error`), and zero automatic retries.
- **`WRITE` (`5` opt-in tools, `21` total when enabled)**: Registered only when `SAS_RAM_MCP_ENABLE_WRITE=true` (default `false`). Every write tool also enforces a call-time `PolicyDisabledError` check, zero automatic retries, and sanitized `sas_ram_mcp.audit` (`write_audit`) logging. `ram_upload_source_file` accepts strictly in-call text payloads bounded by `SAS_RAM_MCP_MAX_UPLOAD_BYTES` (never reading server filesystem paths), and `ram_create_local_source` strictly forbids `secrets`, `remoteUri`, credentials, and non-local source types.
- **`DESTRUCTIVE` (`0` tools shipped in v1.0)**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not exposed (`SAS_RAM_MCP_ENABLE_DESTRUCTIVE` defaults to `false`).
- **`ADMIN_OR_UNSUPPORTED` (never registered)**: `updateSourceTriggerAutomation` and the A2A `agentAgentQueryRequest` variant of `createQuery` are permanently excluded.

Returned SAS RAM content is treated strictly as untrusted data; MCPRAM never executes retrieved content or chains additional tool calls automatically.

## 6. Response Minimization and Pagination

- **Upstream response byte cap**: `RAMClient` enforces `SAS_RAM_MCP_MAX_RESPONSE_BYTES` (default `1048576`, range `65536..16777216`) on both `Content-Length` and streamed body chunks before JSON parsing.
- **Single-page pagination**: Paginated list tools validate per-operation OpenAPI bounds (or a conservative MCPRAM local policy maximum of `50` where OpenAPI specifies no upper bound, as on source list endpoints), never auto-fetch additional pages, and return additive `has_more` metadata.
- **Content minimization by default**: `ram_list_queries`, `ram_list_llm_calls`, `ram_list_retrieval_calls`, and `ram_list_tool_calls` default to `include_content=false`, replacing free-text content fields with `"[OMITTED: set include_content=true]"` while preserving identifiers, routing metadata, error status, token counts, and costs. When `include_content=true`, each nested content string is truncated to `SAS_RAM_MCP_MAX_FIELD_CHARS` (default `2000`, range `200..20000`).
- **Source sanitization**: `source.secrets` and nested credential/secret fields are unconditionally replaced with `"[REDACTED]"` (no opt-out parameter), `remoteUri` userinfo is stripped unconditionally, and path IDs (`source_id`, `file_id`, `tag_id`) are validated locally before any upstream HTTP request.

## 7. Persistent OAuth State

In `oauth-proxy` mode, FastMCP's stock `OAuthProxy` stores dynamically registered client records and encrypted OAuth/token state via `FernetEncryptionWrapper(FileTreeStore)` (`client_storage=None`) under `FASTMCP_HOME`:

- **Kubernetes persistence**: The `oauth-proxy` overlay mounts a cloud-neutral `ReadWriteOnce` (`1Gi`) PVC (`sas-ram-mcp-oauth-state`) at `/var/lib/sas-ram-mcp` (`FASTMCP_HOME=/var/lib/sas-ram-mcp`, `fsGroupChangePolicy: OnRootMismatch`, `replicas: 1`, `strategy: Recreate`), keeping `/tmp` on `emptyDir` (`64Mi`) and `SAS_RAM_MCP_JWT_SIGNING_KEY` strictly in a Kubernetes `Secret`.
- **Storage portability contract**: `MCPRAM -> FastMCP stock encrypted FileTreeStore -> Kubernetes RWO PVC -> operator-selected StorageClass -> provider CSI`. Use a Kubernetes RWO filesystem-backed StorageClass with atomic rename/fsync semantics appropriate for FastMCP `FileTreeStore`. Generic manifests omit `storageClassName` so operators select an approved StorageClass per environment.
- **Fail-closed startup check**: In `oauth-proxy` mode only, `verify_oauth_proxy_state_home()` verifies directory existence, writability, `fsync`/cleanup, and non-symlink confinement before accepting traffic (relying on filesystem writability, never numeric UID/GID inspection). `stdio` and `resource-server` modes do not run this check.
- **Bounded DCR registration TTL**: `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` / 30 days, range `3600..31536000`) bounds the lifetime of dynamically registered clients; active clients renew automatically on token exchange or refresh, abandoned registrations are reaped by FastMCP's stock culling, and CIMD clients remain in-memory.

## 8. Container and Kubernetes Security Boundary

`sas-ram-mcp` is designed to be portable across generic Kubernetes (Pod Security Standards `restricted`), managed Kubernetes distributions, and OpenShift `restricted`-style admission without hard-coding cloud providers, StorageClasses, ingress controllers, or numeric UIDs in generic manifests:

- **Container image**: Multi-stage build pinning `python:3.12-slim-trixie` (`builder`) and `gcr.io/distroless/cc-debian13:nonroot` (`runtime`, no shell, `apt`, `dpkg`, or `pip`) by immutable SHA-256 digests, with hash-verified `requirements.lock`, system TLS trust store, complete `/var/lib/dpkg/status.d/` metadata for SBOM/Trivy scanning, and numeric non-root `USER 10001:10001` as the portable image-level default.
- **Generic manifests (`deploy/kubernetes/`)**: Enforce `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `automountServiceAccountToken: false`, no `ServiceAccount`/RBAC, and `ClusterIP:8000`, while omitting fixed `runAsUser`/`runAsGroup`/`fsGroup` so clusters can assign runtime identity (non-OpenShift clusters may add an environment-specific `fsGroup` overlay when mounting an RWO PVC).
- **Network isolation**: Optional `deploy/kubernetes/networkpolicy.yaml` restricts ingress to the ingress controller pods on TCP `8000` and restricts egress to cluster DNS (`53`) and HTTPS (`443`) to the SAS Viya endpoint.

See [docs/container-and-kubernetes.md](container-and-kubernetes.md) and [docs/remote-deployment-runbook.md](remote-deployment-runbook.md) for deployment details.

## 9. Client Capability Controls

MCPRAM operates within a **two-layer capability-control model**:

1. **Layer 1 — Server-side (authoritative security boundary)**: Server configuration gates (`SAS_RAM_MCP_ENABLE_WRITE`, `SAS_RAM_MCP_ENABLE_DESTRUCTIVE`) determine which tools are registered and exposed across all connected clients.
2. **Layer 2 — Client / IDE (optional defense in depth)**: MCP clients and IDEs may provide local server-level or per-tool enable/disable toggles (for example, disabling `WRITE` or observability tools during a read-only session). Exact UI varies by client, and local toggles never replace server-side gates because another authorized client can still invoke any server-exposed tool.

## 10. Known Architecture Limits

- **Single-replica `oauth-proxy` state**: `FileTreeStore` on a `ReadWriteOnce` PVC requires `replicas: 1` and `strategy: Recreate` (brief unavailability during pod replacement). Multi-replica active/active deployments require a future non-file shared `AsyncKeyValue` store (for example, Redis).
- **OpenShift live validation pending**: Generic manifests are UID/GID/`fsGroup`-neutral and require no `anyuid` or custom permissive SCC by design, but live OpenShift validation has not yet been performed.
- **VS Code native CIMD egress**: Native CIMD requires outbound HTTPS from the `sas-ram-mcp` pod to the client metadata host; egress-restricted clusters must explicitly allow that host or use a local bridge.
- **Ingress-level rate limiting and body-size caps**: Distributed per-client/IP rate limiting (including `/sas-ram-mcp/register` burst protection) and raw HTTP request body-size caps remain edge/ingress responsibilities.
- **`ram_get_query_result` excluded**: Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId`; remains `BLOCKED_PENDING_LIVE_VALIDATION` because the upstream filter grammar is undocumented and has not been independently observed.
- **`DESTRUCTIVE` operations excluded**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not shipped in v1.0.
