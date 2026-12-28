# Remote Exposure Technical Review Checklist & Security Rationale

This document serves as a **technical review checklist and security rationale** for remote Streamable HTTP deployments of `sas-ram-mcp`. It complements [docs/threat-model.md](../threat-model.md) and documents the technical controls and residual boundaries across remote authentication, content handling, resource bounds, and network isolation.

---

## 1. Authentication Isolation & Client Binding (`TM-02`)

### Rationale
In remote Streamable HTTP mode, every tool call must execute strictly under the authenticated caller's own SAS Viya bearer token. In `resource-server` mode, leaving `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` unset accepts any valid `RS256`-signed token from the trusted issuer (`iss`), which permits cross-application token replay within the same issuer (still bounded by the user's downstream SAS RAM RBAC).

### Technical Controls
- **Per-request token isolation**: Remote mode uses a shared credential-free, cookie-free `httpx.AsyncClient` (`allowed_domains=[]`, `follow_redirects=False`) and constructs a request-scoped `RAMClient` bound to the caller's verified `AccessToken`. Remote mode never falls back to `SAS_RAM_ACCESS_TOKEN` or local credential caches.
- **Explicit allowlist mode (`SAS_RAM_MCP_ALLOWED_CLIENT_IDS` set)**: Enforces that `client_id` or `azp` is present, non-empty, non-conflicting (`client_id == azp` when both exist), and listed in the allowlist; malformed, missing, or non-allowlisted claims fail closed (`401`).
- **Temporary `issuer-trust compatibility mode` (`SAS_RAM_MCP_ALLOWED_CLIENT_IDS` unset)**: Retained for initial client onboarding without hard-coding unverified client IDs; emits a non-secret startup warning. Hardened `resource-server` deployments should populate `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` once target client IDs are observed.
- **Mandatory token checks**: Exact `iss`, `RS256` JWKS signature, numeric `exp`, numeric `nbf` (when present), and non-empty `sub` are always enforced.
- **`oauth-proxy` boundary**: Stock FastMCP `OAuthProxy` binds its registered public SASLogon client (`SAS_RAM_MCP_OAUTH_CLIENT_ID`), forwards only the upstream SASLogon access token to SAS RAM (never FastMCP's reference JWT), stores encrypted state in `FileTreeStore` on a `ReadWriteOnce` PVC separately from `SAS_RAM_MCP_JWT_SIGNING_KEY` (`Secret`), and bounds DCR registrations via `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`.
- **Allowlisted diagnostics**: `SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS` and `SAS_RAM_MCP_LOG_CLIENT_IDENTITY` default to `false` and never log raw tokens, JWTs, `Authorization` headers, cookies, `sub`, or response bodies.

### Status
**`PARTIALLY_MITIGATED`** — fail-closed enforcement is implemented; full mitigation in `resource-server` mode requires operators to populate `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`.

---

## 2. Untrusted SAS RAM Content, Risk Gates & Prompt-Injection Boundary (`TM-03`)

### Technical Controls
- **Zero dynamic execution primitives**: Static inspection of `src/sas_ram_mcp/` confirms zero `eval`, `exec`, `subprocess`, `shell=True`, dynamic imports, `pickle`, template execution, or response-driven URL fetches or file writes.
- **Structured data boundary**: Upstream JSON responses are parsed through Pydantic models (`extra="ignore"`) and returned strictly as data; `SERVER_INSTRUCTIONS` and tool descriptions label retrieved SAS RAM content as untrusted data.
- **Fail-closed risk gates**: `SAS_RAM_MCP_ENABLE_WRITE=false` and `SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false` are the defaults (`16` default tools, `0` `DESTRUCTIVE` tools shipped in v1.0). When `WRITE` is explicitly enabled (`21` tools), every write tool enforces a call-time `PolicyDisabledError` check, zero automatic retries, bounded in-call text uploads (`SAS_RAM_MCP_MAX_UPLOAD_BYTES`, never reading server filesystem paths), local-only source creation forbidding `secrets`/`remoteUri`, and sanitized `write_audit` logging.
- **Logs, headers & redaction**: `SecretStr` masking, `mask_error_details=True`, generic non-JSON error mapping, unconditional `source.secrets` and nested credential redaction (`"[REDACTED]"`), `remoteUri` userinfo stripping, and `UvicornAccessQueryRedactionFilter` (`path?[redacted]`) on `uvicorn.access`.

### Status
**`PARTIALLY_MITIGATED`** — server-side non-execution and data-boundary isolation are enforced; downstream MCP host prompt-injection and tool-approval policies remain outside MCPRAM's control boundary.

---

## 3. Query, Concurrency, Pagination & Network Bounds (`TM-04`, `TM-05`, `TM-11`)

### Technical Controls
- **Query size bound (`SAS_RAM_MCP_MAX_QUERY_CHARS`)**: Default `16000` Unicode characters validated before concurrency acquisition or network calls; oversized rejections return `[validation_error]` with zero prompt echo.
- **In-process concurrency bound (`SAS_RAM_MCP_MAX_CONCURRENT_QUERIES`)**: Default `4` concurrent in-flight `POST /query` calls per process, failing fast with `[overload_error]` via `QueryConcurrencyLimiter` without affecting discovery/status tools.
- **Response & pagination bounds**: `SAS_RAM_MCP_MAX_RESPONSE_BYTES` (`1048576` default) enforced before JSON parsing; single-page pagination with conservative caps (no auto-paging); default `include_content=false` on query history and observability tools with `SAS_RAM_MCP_MAX_FIELD_CHARS=2000` truncation on opt-in.
- **TLS, redirects & SSRF**: `SAS_RAM_VERIFY_SSL=true` default, `follow_redirects=False`, HTTPS-only enforcement on remote URLs and `SAS_RAM_MCP_JWKS_URI`, link-local/metadata IP literal blocking, FastMCP `JWTVerifier(ssrf_safe=True)`, and FastMCP built-in SSRF protections on CIMD metadata fetches.
- **Ingress & NetworkPolicy controls**: Operators should enforce edge HTTP request body-size caps (`128 KiB`–`256 KiB` recommended; Contour `HTTPProxy` requires enforcement at the upstream gateway/WAF), coarse IP/route rate limiting (never keyed on raw bearer tokens), and Kubernetes `NetworkPolicy` restricting ingress to ingress controller pods and egress to DNS, SAS Viya HTTPS, and (only if native CIMD is required) the client metadata host.

### Status
**`PARTIALLY_MITIGATED`** — application-layer query, concurrency, response, and upload bounds are enforced; distributed rate limiting, edge body-size capping, and cluster `NetworkPolicy` remain deployment controls.
