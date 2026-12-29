# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] (`v1.0.1` Maintenance Release Candidate — Not Yet Published)

Post-`v1.0.0` maintenance, installer, release-workflow, version consistency, and documentation improvements prepared on `main` for `v1.0.1`. The frozen `v1.0.0` source commit (`6ab01a956e80dbfbece3030681744e06f4f6246b`) and published `v1.0.0` GHCR image remain unchanged until a `v1.0.1` image is built, reviewed, and published.

### Added

- **Kubernetes OAuth installer hardening (`scripts/install_k8s.py`, commit `1657296`)**:
  - Validates existing upstream SASLogon public OAuth client `sas-ram-mcp` against the complete contract (`client_id`, `allowpublic`, `autoapprove`, `scope`, `authorized_grant_types`, `redirect_uri`), safely normalizing live-observed SASLogon list/string serialization formats and failing closed before Kubernetes apply without overwriting existing clients or echoing untrusted metadata or tokens.
  - Rejects malformed `SAS_ADMIN_TOKEN` values containing leading, trailing, or embedded whitespace, explicitly reports `SASLOGON_CLIENT_VERIFICATION` states (`VERIFIED`, `SKIPPED`, `MISSING`, `INVALID`, `REGISTERED`), warns when `SAS_ADMIN_TOKEN` is absent that Kubernetes `READY 1/1` does not prove upstream OAuth readiness, and verifies newly registered clients via a subsequent `GET`.
- **Auditable maintainer-approved GHCR promotion path (`release-ghcr.yml`)**:
  - Added `approval_mode=maintainer-approved` (`MAINTAINER_RISK_ACCEPTED_RELEASE`, explicitly distinguished from independent third-party review) and promotion-workflow fixes allowing promotion of frozen release tags from `main` without rebuilding.

### Changed

- **Version consistency & landing page maintenance (`1.0.1` preparation)**:
  - Aligned package metadata (`pyproject.toml`, `src/sas_ram_mcp/__init__.py`), CLI `--version`, and `GET /ram-mcp` landing page badge to `1.0.1` / `v1.0.1` and updated the PyPI development status classifier from `Pre-Alpha` to `Production/Stable`.
  - Replaced the stale planned-guides notice on `GET /ram-mcp` with direct public GitHub links to `docs/guides/en/`, `docs/guides/pt-BR/`, and `docs/guides/es/`.
  - Clarified `SAS_RAM_MCP_AUTH_MODE` description (`src/sas_ram_mcp/config.py`) and base Kubernetes manifest comments (`deploy/kubernetes/base/{deployment,httpproxy}.yaml`) so `oauth-proxy` is clearly identified as recommended for SAS Viya / SASLogon and `resource-server` as the generic alternative profile.
- **Release & installation documentation (Milestones 1–3)**: Reconciled `v1.0.0` release and security evidence, Distroless runtime architecture, Kubernetes OAuth verification and troubleshooting across `en`/`pt-BR`/`es`, client compatibility taxonomy, and `snake_case` observability tool catalog output fields.

## [1.0.0] - 2026-12-28

First public release of MCPRAM (`sas-ram-mcp`).

- **Frozen release source commit**: `6ab01a956e80dbfbece3030681744e06f4f6246b`
- **Approved Release Candidate run**: `52349608829` (`.github/workflows/prepare-release-candidate.yml`)
- **Promotion workflow**: `Release Container to GHCR #9` (`.github/workflows/release-ghcr.yml`, Build Once, Review, Promote — promoted without rebuilding)
- **Published immutable GHCR image**: `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184`
- **Authoritative release approval evidence**: `origin/release-approvals` (`approvals/v1.0.0/clearance.json` and `approvals/v1.0.0/openvex.json`; `MAINTAINER_RISK_ACCEPTED_RELEASE` — maintainer-approved release; independent third-party review was not performed)

### Added

- **Multilingual Installation & Implementation Guides (`docs/guides/`)**:
  - Added beginner-friendly canonical English installation and implementation guides (`docs/guides/en/`) covering Journey A (workstation local `stdio` and Google Antigravity) and Journey B (platform administrator remote Streamable HTTP, Kubernetes `oauth-proxy`, Visual Studio Code native CIMD, and symptom-based troubleshooting).
  - Added synchronized Brazilian Portuguese (`docs/guides/pt-BR/`) and Spanish (`docs/guides/es/`) translations with English remaining the single canonical technical source, plus a multilingual hub and terminology glossary in `docs/guides/README.md` and automated cross-language synchronization tests (`tests/unit/test_installation_guides.py`).
- **Browser Landing Page (`GET /ram-mcp`, enabled by default in `v1.0.0`)**:
  - Added `SAS_RAM_MCP_LANDING_PAGE_ENABLED` setting (default `true`; set `false` to opt out) registering a JavaScript-free static HTML browser landing page at `GET /ram-mcp` via FastMCP's `@mcp.custom_route` in remote Streamable HTTP mode.
  - Derives the static tool catalogue directly from `SHIPPED_TOOL_SPECS`, derives public endpoint URLs strictly from trusted `SAS_RAM_MCP_BASE_URL` + `SAS_RAM_MCP_HTTP_PATH` (preserving external prefixes and ignoring untrusted request headers), enforces strict CSP (`script-src 'none'`, SHA-256 hashed inline CSS) and security headers, renders zero SAS user data, and keeps `/ram-mcp` strictly separate from the configured MCP protocol endpoint and shared-host `/mcp`.
- **Default MCP Tool Surface (`16` tools, `SAS_RAM_MCP_ENABLE_WRITE=false`)**:
  - Core discovery and query tools: `ram_status` (`GET /`), `ram_list_agents` (`GET /agents`), `ram_list_collections` (`GET /collections`), `ram_query_agent` (`POST /query`), and `ram_query_collections` (`POST /query`).
  - Discovery and query history tools: `ram_list_llms` (`GET /llms`), `ram_list_query_sessions` (`GET /querySessions`), `ram_list_tags` (`GET /tags`), and `ram_list_queries` (`GET /query`, `getQueries`).
  - Observability tools: `ram_list_llm_calls` (`GET /llmCalls`), `ram_list_retrieval_calls` (`GET /retrievalCalls`), and `ram_list_tool_calls` (`GET /toolCalls`).
  - Source inspection tools: `ram_list_sources` (`GET /sources`), `ram_get_source` (`GET /sources/{sourceId}`), `ram_list_source_files` (`GET /sources/{sourceId}/files`), and `ram_get_source_file` (`GET /sources/{sourceId}/files/{fileId}`, metadata only).
- **Opt-In `WRITE` Tool Surface (`+5` tools, `21` total when `SAS_RAM_MCP_ENABLE_WRITE=true`; `0` `DESTRUCTIVE` tools exposed)**:
  - Tag management: `ram_create_tag` (`POST /tags`), `ram_tag_source_file` (`PUT /sources/{sourceId}/files/{fileId}/tags/{tagId}`, idempotent), and `ram_untag_source_file` (`DELETE /sources/{sourceId}/files/{fileId}/tags/{tagId}`, reversible disassociation, idempotent).
  - Local source and bounded upload: `ram_upload_source_file` (`POST /sources/{sourceId}/files`, in-call UTF-8/base64 text allowlist bounded by `SAS_RAM_MCP_MAX_UPLOAD_BYTES`, zero server filesystem reads) and `ram_create_local_source` (`POST /sources`, restricted strictly to `sourceType="local"`, `inputType="file"`, rejecting `secrets`, `remoteUri`, credentials, and unknown fields).
- **Transports & Authentication**:
  - Local `stdio` transport (`sas-ram-mcp --transport stdio`, `python -m sas_ram_mcp`) with request-time credential resolution (`SAS_RAM_ACCESS_TOKEN` -> `~/.sas-ram-mcp/credentials.json` -> `~/.sas/credentials.json`), interactive `sas-ram-mcp-login` (OIDC discovery + Authorization Code + PKCE `S256` + atomic `0600` cache write), and `sas-ram-mcp auth status` / `auth logout`.
  - Remote Streamable HTTP transport (`--transport streamable-http`) supporting `oauth-proxy` (stock FastMCP `OAuthProxy` with PKCE `S256`, RFC 7591 DCR, native CIMD, path-scoped routing, and bounded DCR registration TTL via `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`) and `resource-server` (RFC 9728 metadata + direct `RS256` JWKS verification + optional `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`), plus unauthenticated minimal `/health/live` and `/health/ready` probes.
- **Hardened Distroless Container, Kubernetes Deployment & Supply-Chain Controls**:
  - Multi-stage non-root `Dockerfile` pinning `python:3.12-slim-trixie` (`builder`) and `gcr.io/distroless/cc-debian13:nonroot` (`runtime`, no shell, `apt`, `dpkg`, or `pip`) by immutable multi-arch SHA-256 digests, with hash-verified `requirements.lock` and complete `/var/lib/dpkg/status.d/` metadata for Trivy.
  - Cloud- and distribution-neutral Kubernetes manifests under `deploy/kubernetes/` (base `resource-server` profile, `oauth-proxy` overlay with `ReadWriteOnce` PVC persistence, and optional `NetworkPolicy`), plus `scripts/install_k8s.py`.
  - Build-Once, Review, Promote GHCR release pipeline with GitHub build provenance attestation, keyless Cosign signature, CycloneDX SBOM attestation, unfiltered Trivy scanning, and fail-closed CVE policy and clearance gates (`docs/ci-cd-security.md`).
  - Offline OpenAPI coverage generator (`scripts/generate_openapi_coverage.py`), generated `docs/openapi-coverage.md`, and contract/unit test suite.
  - Apache-2.0 `LICENSE`, `CONTRIBUTING.md`, `ContributorAgreement.txt`, `SECURITY.md`, `COMPATIBILITY.md`, `TROUBLESHOOTING.md`, and product/architecture/security guides under `docs/`.

### Changed

- **External SAS RAM OpenAPI contract baseline**: Defined the official public SAS Developer Portal specification as the authoritative SAS Retrieval Agent Manager API v1 source (`spec/README.md`), documented SAS Viya `2026.11` as the validated contract baseline with SHA-256 pinning for contract-drift detection, and excluded the downloaded OpenAPI YAML from the public repository (no runtime behavior change).
- **Public deployment & security documentation sanitization**: Sanitized remote deployment, Kubernetes/container, release security gate, remote exposure technical review, and target CI/CD supply-chain documentation and manifest comments for public readiness with zero runtime or Kubernetes semantic changes.
- **Privacy-by-default query persistence**: `ram_query_agent`, `ram_query_collections`, `RAMClient.query_agent`, and `RAMClient.query_collections` default to `persistent=False` (`synchronous=True`) and always transmit `persistent` explicitly on `POST /query` (overriding the upstream OpenAPI default of `true`). Callers requiring durable SAS RAM query history must pass `persistent=true` explicitly.
- **Content minimization by default**: `ram_list_queries`, `ram_list_llm_calls`, `ram_list_retrieval_calls`, and `ram_list_tool_calls` default to `include_content=false` (omitting free-text content fields with `"[OMITTED: set include_content=true]"` while preserving identifiers, routing metadata, token counts, and costs) and truncate content fields to `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000` default) when `include_content=true`.
- **Cloud- and distribution-neutral Kubernetes security identity**: Generic manifests omit fixed `runAsUser`, `runAsGroup`, and `fsGroup` values while retaining `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and `seccompProfile.type: RuntimeDefault`; the container image retains numeric non-root `USER 10001:10001` as its portable default.

### Security

- **Request-scoped upstream token isolation**: Remote Streamable HTTP requests execute through per-request `RAMClient` instances over a shared credential-free, cookie-free `httpx.AsyncClient` (`follow_redirects=False`) and never fall back to `SAS_RAM_ACCESS_TOKEN` or local credential caches. In `oauth-proxy` mode, only the upstream SASLogon access token is forwarded to SAS RAM (never FastMCP's reference JWT).
- **Risk gates and write controls**: Server-side risk-class registration (`READ_ONLY`, `EXECUTION`, `WRITE`, `DESTRUCTIVE`) with `SAS_RAM_MCP_ENABLE_WRITE=false` default, call-time `PolicyDisabledError` enforcement, zero automatic retries on `POST /query` and all `WRITE` operations, sanitized `sas_ram_mcp.audit` (`write_audit`) logs, and `ADMIN_OR_UNSUPPORTED` exclusions (`updateSourceTriggerAutomation`, A2A `agentAgentQueryRequest`).
- **Redaction and input/output bounds**: Unconditional `source.secrets` and nested credential redaction (`"[REDACTED]"`), `remoteUri` userinfo stripping, local path-ID validation, `UvicornAccessQueryRedactionFilter` query-string redaction on `uvicorn.access`, link-local/metadata IP blocking on configured HTTPS URLs, `SAS_RAM_MCP_MAX_QUERY_CHARS`, `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES`, `SAS_RAM_MCP_MAX_RESPONSE_BYTES`, and `SAS_RAM_MCP_MAX_UPLOAD_BYTES`.
- **Fail-closed OAuth persistence**: `oauth-proxy` startup verifies persistent-root writability, `fsync`/cleanup, and non-symlink confinement before serving traffic, storing Fernet-encrypted `FileTreeStore` state separately from `SAS_RAM_MCP_JWT_SIGNING_KEY` (`Secret`).
- **OpenVEX & release clearance governance (`VEX-1` / `VEX-2` / Distroless `v1.0.0`)**: Added fail-closed OpenVEX and clearance validation (`scripts/ci/validate_vex_clearance.py`), machine-readable clearance metadata, and Distroless container CVE reconciliation (migrating from historical Debian Slim `13`–`16` unfixed HIGH findings to `1` unfixed HIGH finding `CVE-2026-146838` in `libc6 2.41-12+deb13u6`, `0` CRITICAL, `0` fixable HIGH). `v1.0.0` was promoted to GHCR via the maintainer-approved release path recorded on `origin/release-approvals` (`approvals/v1.0.0/`). Raw Trivy reporting remains unfiltered.

### Known limitations

- **`ram_get_query_result` excluded from v1.0**: Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId`. Remains `BLOCKED_PENDING_LIVE_VALIDATION` because the upstream filter grammar is undocumented and has not been independently observed; does not block v1.0.
- **`DESTRUCTIVE` operations excluded from v1.0**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not exposed (`0` destructive tools shipped).
- **Single-replica `oauth-proxy` persistence**: Persistent `FileTreeStore` state requires `replicas: 1` and `strategy: Recreate` on a `ReadWriteOnce` PVC. Multi-replica active/active shared storage (for example, Redis) is out of scope for v1.0.
- **VS Code native CIMD egress prerequisite**: Native CIMD requires outbound HTTPS from the server pod to the client metadata host; strict egress-blocked environments must permit that host or use a local bridge.
- **OpenShift live validation pending**: Generic manifests are UID/GID/`fsGroup`-neutral and require no permissive SCC by design, but live OpenShift validation has not yet been performed.
