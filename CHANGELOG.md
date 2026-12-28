# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Multilingual Installation & Implementation Guides (`docs/guides/`)**:
  - Added beginner-friendly canonical English installation and implementation guides (`docs/guides/en/`) covering Journey A (workstation local `stdio` and Google Antigravity) and Journey B (platform administrator remote Streamable HTTP, Kubernetes `oauth-proxy`, Visual Studio Code native CIMD, and symptom-based troubleshooting).
  - Added synchronized Brazilian Portuguese (`docs/guides/pt-BR/`) and Spanish (`docs/guides/es/`) translations with English remaining the single canonical technical source, plus a multilingual hub and terminology glossary in `docs/guides/README.md` and automated cross-language synchronization tests (`tests/unit/test_installation_guides.py`).
- **Optional Browser Landing Page (`GET /ram-mcp`, disabled by default)**:
  - Added opt-in `SAS_RAM_MCP_LANDING_PAGE_ENABLED` setting (default `false`) registering a JavaScript-free static HTML browser landing page at `GET /ram-mcp` via FastMCP's `@mcp.custom_route` in remote Streamable HTTP mode.
  - Derives the static tool catalogue directly from `SHIPPED_TOOL_SPECS`, derives public endpoint URLs strictly from trusted `SAS_RAM_MCP_BASE_URL` + `SAS_RAM_MCP_HTTP_PATH` (preserving external prefixes and ignoring untrusted request headers), enforces strict CSP (`script-src 'none'`, SHA-256 hashed inline CSS) and security headers, renders zero SAS user data, and keeps `/ram-mcp` strictly separate from the configured MCP protocol endpoint and shared-host `/mcp`.
- **Default MCP Tool Surface (`16` tools, `SAS_RAM_MCP_ENABLE_WRITE=false`)**:
  - Core discovery and query tools: `ram_status` (`GET /`), `ram_list_agents` (`GET /agents`), `ram_list_collections` (`GET /collections`), `ram_query_agent` (`POST /query`), and `ram_query_collections` (`POST /query`).
  - Discovery and query history tools: `ram_list_llms` (`GET /llms`), `ram_list_query_sessions` (`GET /querySessions`), `ram_list_tags` (`GET /tags`), and `ram_list_queries` (`GET /query`, `getQueries`).
  - Observability tools: `ram_list_llm_calls` (`GET /llmCalls`), `ram_list_retrieval_calls` (`GET /retrievalCalls`), and `ram_list_tool_calls` (`GET /toolCalls`).
  - Source inspection tools: `ram_list_sources` (`GET /sources`), `ram_get_source` (`GET /sources/{sourceId}`), `ram_list_source_files` (`GET /sources/{sourceId}/files`), and `ram_get_source_file` (`GET /sources/{sourceId}/files/{fileId}`, metadata only).
- **Opt-In `WRITE` Tool Surface (`+5` tools, `21` total when `SAS_RAM_MCP_ENABLE_WRITE=true`)**:
  - Tag management: `ram_create_tag` (`POST /tags`), `ram_tag_source_file` (`PUT /sources/{sourceId}/files/{fileId}/tags/{tagId}`, idempotent), and `ram_untag_source_file` (`DELETE /sources/{sourceId}/files/{fileId}/tags/{tagId}`, reversible disassociation, idempotent).
  - Local source and bounded upload: `ram_upload_source_file` (`POST /sources/{sourceId}/files`, in-call UTF-8/base64 text allowlist bounded by `SAS_RAM_MCP_MAX_UPLOAD_BYTES`, zero server filesystem reads) and `ram_create_local_source` (`POST /sources`, restricted strictly to `sourceType="local"`, `inputType="file"`, rejecting `secrets`, `remoteUri`, credentials, and unknown fields).
- **Transports & Authentication**:
  - Local `stdio` transport (`sas-ram-mcp --transport stdio`, `python -m sas_ram_mcp`) with request-time credential resolution (`SAS_RAM_ACCESS_TOKEN` -> `~/.sas-ram-mcp/credentials.json` -> `~/.sas/credentials.json`), interactive `sas-ram-mcp-login` (OIDC discovery + Authorization Code + PKCE `S256` + atomic `0600` cache write), and `sas-ram-mcp auth status` / `auth logout`.
  - Remote Streamable HTTP transport (`--transport streamable-http`) supporting `oauth-proxy` (stock FastMCP `OAuthProxy` with PKCE `S256`, RFC 7591 DCR, native CIMD, path-scoped routing, and bounded DCR registration TTL via `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`) and `resource-server` (RFC 9728 metadata + direct `RS256` JWKS verification + optional `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`), plus unauthenticated minimal `/health/live` and `/health/ready` probes.
- **Packaging, Deployment & Public Documentation**:
  - Multi-stage non-root `Dockerfile` (`python:3.12-slim-trixie` pinned by digest, hash-verified `requirements.lock`), `.dockerignore`, and cloud-/distribution-neutral Kubernetes manifests under `deploy/kubernetes/` (base `resource-server` profile, `oauth-proxy` overlay with `ReadWriteOnce` PVC persistence, and optional `NetworkPolicy`).
  - Offline OpenAPI coverage generator (`scripts/generate_openapi_coverage.py`), generated `docs/openapi-coverage.md`, and contract/unit test suite.
  - Apache-2.0 `LICENSE`, `CONTRIBUTING.md`, `ContributorAgreement.txt`, `SECURITY.md`, `COMPATIBILITY.md`, `TROUBLESHOOTING.md`, and product/architecture/security guides under `docs/`.

### Changed

- **External SAS RAM OpenAPI contract baseline**: Defined the official public SAS Developer Portal specification as the authoritative SAS Retrieval Agent Manager API v1 source (`spec/README.md`), documented SAS Viya `2026.11` as the validated contract baseline with SHA-256 pinning for contract-drift detection, and documented exclusion of the downloaded OpenAPI YAML from future public exports (no runtime behavior change).
- **Public deployment & security documentation sanitization**: Sanitized remote deployment, Kubernetes/container, release security gate, remote exposure technical review, and target CI/CD supply-chain documentation and manifest comments for public readiness with zero runtime or Kubernetes semantic changes.
- **Privacy-by-default query persistence**: `ram_query_agent`, `ram_query_collections`, `RAMClient.query_agent`, and `RAMClient.query_collections` default to `persistent=False` (`synchronous=True`) and always transmit `persistent` explicitly on `POST /query` (overriding the upstream OpenAPI default of `true`). Callers requiring durable SAS RAM query history must pass `persistent=true` explicitly.
- **Content minimization by default**: `ram_list_queries`, `ram_list_llm_calls`, `ram_list_retrieval_calls`, and `ram_list_tool_calls` default to `include_content=false` (omitting free-text content fields with `"[OMITTED: set include_content=true]"` while preserving identifiers, routing metadata, token counts, and costs) and truncate content fields to `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000` default) when `include_content=true`.
- **Cloud- and distribution-neutral Kubernetes security identity**: Generic manifests omit fixed `runAsUser`, `runAsGroup`, and `fsGroup` values while retaining `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and `seccompProfile.type: RuntimeDefault`; the container image retains numeric non-root `USER 10001:10001` as its portable default.

### Security

- **Request-scoped upstream token isolation**: Remote Streamable HTTP requests execute through per-request `RAMClient` instances over a shared credential-free, cookie-free `httpx.AsyncClient` (`follow_redirects=False`) and never fall back to `SAS_RAM_ACCESS_TOKEN` or local credential caches. In `oauth-proxy` mode, only the upstream SASLogon access token is forwarded to SAS RAM (never FastMCP's reference JWT).
- **Risk gates and write controls**: Server-side risk-class registration (`READ_ONLY`, `EXECUTION`, `WRITE`, `DESTRUCTIVE`) with `SAS_RAM_MCP_ENABLE_WRITE=false` default, call-time `PolicyDisabledError` enforcement, zero automatic retries on `POST /query` and all `WRITE` operations, sanitized `sas_ram_mcp.audit` (`write_audit`) logs, and `ADMIN_OR_UNSUPPORTED` exclusions (`updateSourceTriggerAutomation`, A2A `agentAgentQueryRequest`).
- **Redaction and input/output bounds**: Unconditional `source.secrets` and nested credential redaction (`"[REDACTED]"`), `remoteUri` userinfo stripping, local path-ID validation, `UvicornAccessQueryRedactionFilter` query-string redaction on `uvicorn.access`, link-local/metadata IP blocking on configured HTTPS URLs, `SAS_RAM_MCP_MAX_QUERY_CHARS`, `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, and `SAS_RAM_MCP_MAX_UPLOAD_BYTES`.
- **Fail-closed OAuth persistence**: `oauth-proxy` startup verifies persistent-root writability, `fsync`/cleanup, and non-symlink confinement before serving traffic, storing Fernet-encrypted `FileTreeStore` state separately from `SAS_RAM_MCP_JWT_SIGNING_KEY` (`Secret`).
- **Candidate OpenVEX v0.2.0 assessment (`VEX-1`)**: Added candidate OpenVEX assessment (`security/openvex/v1.0.0.json`) and core fail-closed validator (`scripts/ci/validate_vex_clearance.py`) covering the 13 residual Debian `trixie` HIGH findings (`12` assessed `not_affected` based on vulnerable feature/execute-path evidence; `CVE-2026-54369` in `libacl1` retained as `affected` pending Debian point-release remediation and independent review). Raw Trivy reporting is unchanged, and the candidate VEX does not grant public-release clearance.
- **v1.0 clearance package (`VEX-2`)**: Added machine-readable clearance metadata (`security/v1-container-clearance.json`, `approval_state: READY_FOR_INDEPENDENT_REVIEW`, expiry `2026-12-26`), extended `scripts/ci/validate_vex_clearance.py` with `--clearance`/`--policy`/`--mode` (`candidate` vs fail-closed `public-release`) governance checks, and reconciled container CVE/clearance review docs with verified `2026-12-02` evidence. Public release remains blocked pending independent approval; VEX-2 introduces no runtime or container changes.

### Known limitations

- **`ram_get_query_result` excluded from v1.0**: Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId`. Remains `BLOCKED_PENDING_LIVE_VALIDATION` because the upstream filter grammar is undocumented and has not been independently observed; does not block v1.0.
- **`DESTRUCTIVE` operations excluded from v1.0**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not exposed (`0` destructive tools shipped).
- **Single-replica `oauth-proxy` persistence**: Persistent `FileTreeStore` state requires `replicas: 1` and `strategy: Recreate` on a `ReadWriteOnce` PVC. Multi-replica active/active shared storage (for example, Redis) is out of scope for v1.0.
- **VS Code native CIMD egress prerequisite**: Native CIMD requires outbound HTTPS from the server pod to the client metadata host; strict egress-blocked environments must permit that host or use a local bridge.
- **OpenShift live validation pending**: Generic manifests are UID/GID/`fsGroup`-neutral and require no permissive SCC by design, but live OpenShift validation has not yet been performed.
