# Threat Model — SAS RAM MCP Server (`sas-ram-mcp`)

This document defines the technical security threat model for `sas-ram-mcp` using STRIDE alongside MCP-specific, SAS Retrieval Agent Manager (SAS RAM)-specific, container/Kubernetes, and software supply-chain threat analysis.

---

## 1. Trust Boundaries

### 1.1 Remote `oauth-proxy` Mode (Recommended for SAS Viya / SASLogon)

```text
[Untrusted / External User Device]
  MCP Client (e.g. Antigravity + mcp-remote@0.17.1; VS Code native CIMD; other MCP clients)
        |  TB-1: HTTPS + OAuth 2.1 / PKCE S256 / DCR or CIMD (/sas-ram-mcp/*) + Streamable HTTP (/sas-ram-mcp)
        v
[Cluster Edge]
  Ingress / Reverse Proxy (TLS termination; /sas-ram-mcp + RFC 9728 no rewrite;
  OAuth/AS-metadata routes rewritten to stock OAuthProxy internal paths; zero root routes claimed)
        |  TB-2: Internal HTTP :8000 (ClusterIP)
        v
[Application Pod (replicas: 1, Recreate, non-root, read-only rootfs)]
  sas-ram-mcp (stock FastMCP OAuthProxy, FileTreeStore on RWO PVC /var/lib/sas-ram-mcp,
               /tmp emptyDir 64Mi, SAS_RAM_MCP_JWT_SIGNING_KEY via Secret / secretKeyRef)
        |  TB-3a: HTTPS (verified TLS) -> SASLogon (/SASLogon/oauth/authorize, /SASLogon/oauth/token, JWKS)
        |  TB-4: HTTPS (verified TLS, upstream SASLogon Bearer only — NEVER FastMCP reference JWT, cookie-free pool) -> SAS RAM API
        v
[SAS Viya Services]
  SAS Retrieval Agent Manager (/SASRetrievalAgentManager/api/v1)
        |  TB-5: Untrusted / external data plane
        v
  Agents / Collections / Retrieved Documents / Downstream Tools
```

### 1.2 Remote `resource-server` Mode (Supported for RFC 8414 + DCR-Compliant AS)

Intended only for Authorization Servers that publish RFC 8414 discovery at the expected path and support Dynamic Client Registration (not recommended for SASLogon):

```text
[Untrusted / External User Device]
  MCP Client
        |  TB-1: HTTPS + Caller Bearer Token (Streamable HTTP)
        v
[Cluster Edge]
  Ingress / Reverse Proxy (TLS termination; routes /sas-ram-mcp & RFC 9728 only)
        |  TB-2: Internal HTTP :8000 (ClusterIP)
        v
[Application Pod (non-root, read-only rootfs)]
  sas-ram-mcp (FastMCP RemoteAuthProvider + SasViyaTokenVerifier)
        |  TB-3: HTTPS (verified TLS) -> AS JWKS (read-only)
        |  TB-4: HTTPS (verified TLS, request-scoped Bearer, cookie-free pool) -> SAS RAM API
        v
[SAS Viya Services]
  SAS Retrieval Agent Manager (/SASRetrievalAgentManager/api/v1)
```

### 1.3 Local `stdio` Mode

```text
[Developer Workstation]
  Local MCP Client
        |  TB-L1: Local stdio JSON-RPC pipe
        v
  sas-ram-mcp subprocess
        |  TB-L2: Local filesystem (~/.sas-ram-mcp/credentials.json, 0600, non-symlink)
        |  TB-L3: HTTPS (verified TLS, Bearer) -> SASLogon / SAS RAM API
        v
  SAS Viya / SAS Retrieval Agent Manager
```

---

## 2. Protected Assets

1. SAS Viya user access tokens (bearer)
2. OAuth refresh tokens (when issued in `oauth-proxy` or SAS CLI cache)
3. Local credential cache (`~/.sas-ram-mcp/credentials.json`, `~/.sas/credentials.json`)
4. MCP server signing key (`SAS_RAM_MCP_JWT_SIGNING_KEY`, `oauth-proxy` only)
5. OAuth authorization codes and PKCE `code_verifier` values
6. SAS RAM enterprise data, agent outputs, and collection content
7. User query prompts and query metadata/history (`persistent=true`)
8. Caller identity (`sub`, `client_id`, `azp`) and audit correlation IDs
9. Runtime configuration (`ConfigMap`, `.env`) and Kubernetes `Secret`s
10. Container image, dependency graph, and release provenance artifacts

---

## 3. Risk Rating Scale

| Rating | Definition | Release Policy |
| --- | --- | --- |
| `CRITICAL` | Immediate compromise of multi-user identity, secret exfiltration, or RCE | **Blocking** — must fix before release |
| `HIGH` | Significant auth bypass, SSRF, supply-chain gap, or privilege escalation | **Blocking** — must fix or satisfy bounded vulnerability policy without expired exceptions |
| `MEDIUM` | Defense-in-depth gap, DoS/cost amplification, or conditional risk | **Triage required** |
| `LOW` | Minor hardening opportunity or operational hygiene issue | Tracked |
| `INFORMATIONAL` | Architectural observation or trade-off | Documented |

---

## 4. Threat & Findings Register

### TM-01A — Dependency & Container Build Reproducibility *(Mitigated)*
- **Category**: Supply Chain (Tampering)
- **Affected Component**: `pyproject.toml`, `requirements.lock`, `Dockerfile`
- **Precondition**: Unpinned transitive PyPI resolution or mutable base image tag drift between builds.
- **Impact**: Unverified package version drift or unreviewed base image changes.
- **Likelihood**: Low (after fix) | **Risk**: `LOW`
- **Current Mitigations**: `requirements.lock` pins exact runtime packages with SHA-256 hashes (installed via `pip install --require-hashes --no-deps`); `Dockerfile` pins the `builder` stage to `python:3.12-slim-trixie` and the `runtime` stage to `gcr.io/distroless/cc-debian13:nonroot` (no shell, `apt`, `dpkg`, or `pip`) by immutable SHA-256 digests; isolated wheel build (`pip wheel --no-deps`) and static lockfile verification tests.
- **Residual Risk**: Runtime vulnerability scanning, SBOM generation, and cryptographic image signing are tracked separately in `TM-01B`.
- **Recommended Action**: Maintain scheduled dependency lock and base-image digest refreshes per [docs/dependency-management.md](dependency-management.md).

### TM-01B — Supply-Chain Enforcement, CVE Scanning, SBOM & Image Provenance *(Controlled by Release Gate)*
- **Category**: Supply Chain (Tampering / Elevation)
- **Affected Component**: CI/CD supply-chain pipeline, `security/container-vulnerability-policy.json`, `scripts/ci/evaluate_container_vulnerabilities.py`
- **Precondition**: Publishing or deploying container images without automated secret scanning, SAST, dependency auditing, CVE gating, SBOM generation, or cryptographic image signing.
- **Impact**: Undetected vulnerable dependency/OS layer or unverifiable image provenance.
- **Likelihood**: Medium | **Risk**: `HIGH` (without active release gates)
- **Current Mitigations**: Automated CI gates enforce lockfile consistency, base-image digest verification, secret scanning, static security analysis (Bandit, Ruff `S`), Python dependency auditing (`pip-audit`), CycloneDX SBOM generation, unfiltered Trivy container vulnerability scanning (no `--ignore-unfixed`, no `.trivyignore`), fail-closed policy evaluation (`BLOCK_CRITICAL`, `BLOCK_FIX_AVAILABLE`, `UNREVIEWED_HIGH`, bounded review window `<= 30` days), and provenance/signing workflows.
- **Residual Risk**: Base OS distributions may temporarily carry unfixed `HIGH` vulnerabilities with no upstream fix available.
- **Recommended Action**: Release gates require an acceptable container vulnerability posture before publication; any `CRITICAL` finding, fixable `HIGH` finding, unreviewed `HIGH` finding, or expired exception fails closed and must block public release.

### TM-02 — Resource-Server Token & Client Binding (`SAS_RAM_MCP_ALLOWED_CLIENT_IDS`) *(Partially Mitigated)*
- **Category**: Authentication / Confused Deputy (Spoofing / Elevation)
- **Affected Component**: `src/sas_ram_mcp/remote_auth.py` (`SasViyaTokenVerifier`, `build_remote_auth`)
- **Precondition**: Attacker obtains a valid bearer token issued to another application on the same issuer and replays it against `sas-ram-mcp` in `resource-server` mode when `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` is unset.
- **Impact**: Cross-application token replay within the same issuer (still bounded by the user's own SAS RAM RBAC downstream).
- **Likelihood**: Medium (when allowlist unset) / Low (when configured) | **Risk**: `MEDIUM`
- **Current Mitigations**: Exact trusted `iss`, `RS256` JWKS signature, required numeric `exp` and `nbf`, required `sub`, malformed/conflicting `client_id`/`azp` rejection, explicit comma-separated `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` enforcement when configured, explicit startup warning in issuer-trust compatibility mode, and strictly allowlisted temporary upstream-401 diagnostics (`SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS=false` by default). OAuth client allowlisting is strictly separated from downstream SAS RAM user authorization.
- **Residual Risk**: When `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` is unset during initial onboarding, tokens from other clients on the same issuer are accepted; SASLogon does not guarantee a per-MCP `aud` claim.
- **Recommended Action**: Populate `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` in hardened `resource-server` deployments once target client IDs are observed.

### TM-03 — Prompt Injection & Indirect Tool Abuse via Untrusted SAS RAM Outputs *(Partially Mitigated)*
- **Category**: MCP & SAS RAM Abuse (Tampering / Information Disclosure)
- **Affected Component**: Query and discovery tool outputs consumed by LLM MCP clients
- **Precondition**: Poisoned document in a SAS RAM collection or agent embeds prompt-injection instructions.
- **Impact**: MCP host LLM may treat retrieved content as instructions and invoke other workspace tools or exfiltrate data.
- **Likelihood**: High (host LLM) / Low (server-side) | **Risk**: `MEDIUM`
- **Current Mitigations**: Zero dangerous execution primitives (`eval`, `exec`, `subprocess`, `shell=True`, dynamic imports, unsafe deserialization, template execution, or response-driven fetches/writes) on response paths; MCPRAM never chains tools automatically; fail-closed `SAS_RAM_MCP_ENABLE_WRITE=false` and `SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false` defaults; structured Pydantic models; `SERVER_INSTRUCTIONS` and tool descriptions explicitly label returned SAS RAM content as untrusted data.
- **Residual Risk**: Downstream MCP host LLM prompt-injection behavior is outside MCPRAM's control boundary.
- **Recommended Action**: Keep write gates off unless required and require MCP host operators to enforce user confirmation for non-read-only tools.

### TM-04 — Query Amplification, Concurrency, Payload Size & Resource Exhaustion *(Partially Mitigated)*
- **Category**: Denial of Service (MCP / SAS RAM)
- **Affected Component**: `POST /query` (`src/sas_ram_mcp/limits.py`, `src/sas_ram_mcp/tools/queries.py`, `src/sas_ram_mcp/ram_client/client.py`)
- **Precondition**: Authenticated runaway or malicious client sends oversized prompts or floods concurrent `ram_query_agent` / `ram_query_collections` calls.
- **Impact**: Exhaustion of SAS RAM LLM compute quota, pod memory, or connection pool.
- **Likelihood**: Low–Medium | **Risk**: `MEDIUM`
- **Current Mitigations**: Bounded timeouts (`30s` ordinary / `120s` query), zero automatic retries on `POST /query`, `SAS_RAM_MCP_MAX_QUERY_CHARS` (`16000` Unicode chars, validated before concurrency acquisition or network call without echoing content), fail-fast cancellation-safe `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES` (`4` per process, returning `[overload_error]`), `SAS_RAM_MCP_MAX_RESPONSE_BYTES` (`1048576`, range `65536..16777216`) enforced before JSON parsing, ingress timeout policy, container CPU/memory limits (`500m`/`512Mi`), and `replicas: 1`.
- **Residual Risk**: Distributed per-user/IP rate limiting and raw HTTP request body-size capping remain ingress/gateway responsibilities.
- **Recommended Action**: Configure edge/ingress HTTP body-size limits (`128 KiB`–`256 KiB` recommended, aligned with upload needs when `WRITE` is enabled) and coarse IP/route rate limiting (never keyed on raw bearer tokens).

### TM-05 — SSRF, Link-Local Metadata & Redirect Abuse on Configured URLs *(Mitigated)*
- **Category**: Network / SSRF (Information Disclosure / Spoofing)
- **Affected Component**: `SAS_RAM_BASE_URL`, `SAS_RAM_MCP_JWKS_URI`, `SAS_RAM_MCP_BASE_URL`, `RAMClient`, FastMCP CIMD fetcher
- **Precondition**: Misconfigured or attacker-influenced URL targeting cloud metadata (`169.254.169.254`), link-local IPv6 (`fe80::`), or open HTTP 3xx redirects forwarding `Authorization: Bearer`.
- **Impact**: Cloud metadata exposure or bearer token leakage via redirect.
- **Likelihood**: Low | **Risk**: `LOW`
- **Current Mitigations**: `SAS_RAM_VERIFY_SSL=true` default, HTTPS-only enforcement for `SAS_RAM_MCP_JWKS_URI` and non-loopback `SAS_RAM_MCP_BASE_URL`, userinfo/query/fragment/traversal rejection, FastMCP `JWTVerifier(ssrf_safe=True)`, explicit `follow_redirects=False` on `RAMClient` and `login.py`, and link-local/unspecified IP literal blocking while preserving legitimate RFC 1918 enterprise networks. For OAuth Client ID Metadata Documents (CIMD) in `oauth-proxy` mode, FastMCP applies built-in SSRF protections when fetching client metadata over outbound HTTPS; deployments with strict egress `NetworkPolicy` must either explicitly permit the required client metadata host (via an FQDN egress policy where supported by the CNI) or use a local bridge such as `mcp-remote`.
- **Residual Risk**: On-premises deployments using RFC 1918 private IPs for `jwks_uri` should verify compatibility with FastMCP's `ssrf_safe=True` check.
- **Recommended Action**: Maintain `follow_redirects=False`, TLS verification, and link-local IP blocking.

### TM-06 — Unintended Query History Persistence (`persistent=false` Privacy-by-Default) *(Mitigated)*
- **Category**: Privacy / Data Retention (SAS RAM)
- **Affected Component**: `ram_query_agent`, `ram_query_collections`, `RAMClient.query_agent`, `RAMClient.query_collections`
- **Precondition**: Caller omits `persistent` when submitting prompts to `POST /query`, where the upstream SAS RAM OpenAPI specification defaults `persistent` to `true`.
- **Impact**: Unintended retention of user prompts and responses in SAS RAM application query history.
- **Likelihood**: Low (after fix) | **Risk**: `LOW`
- **Current Mitigations**: Both MCP query tools and `RAMClient` default to `persistent=False` (`synchronous=True`) across all transports (`stdio`, `resource-server`, `oauth-proxy`) and always transmit `persistent` explicitly on `POST /query`. Durable query history requires explicit caller opt-in (`persistent=true`). Documentation and tool descriptions clearly distinguish SAS RAM application query-history persistence from independent platform, ingress, audit, or observability logs.
- **Residual Risk**: Callers may explicitly pass `persistent=true`; SAS Viya platform, ingress, security audit, and downstream agent telemetry operate independently of the `persistent` flag.

### TM-07 — Cross-User Token / Cookie Leakage in Concurrent Remote Requests *(Mitigated)*
- **Category**: Multi-User Isolation (Information Disclosure / Elevation)
- **Affected Component**: `server.py`, `tools/_errors.py`, `ram_client/client.py`
- **Precondition**: Concurrent requests from multiple users on the same remote HTTP pod.
- **Impact**: One user executes SAS RAM calls with another user's identity or cookies.
- **Likelihood**: Low | **Risk**: `CRITICAL` if broken; `LOW` residual
- **Current Mitigations**: Shared `httpx.AsyncClient` carries zero credentials and uses a blocking cookie jar (`allowed_domains=[]`); each tool call resolves request-scoped `get_access_token()` and constructs an isolated `RAMClient` with `RequestBearerAuthProvider(SecretStr(token))`; remote mode never consults `SAS_RAM_ACCESS_TOKEN` or local caches; verified by concurrent two-user ASGI tests.
- **Residual Risk**: Low.

### TM-08 — Local Credential Cache Tampering / Symlink / Permission Exposure (`stdio`) *(Mitigated)*
- **Category**: Local Credentials (Information Disclosure / Tampering)
- **Affected Component**: `src/sas_ram_mcp/credentials.py`, `src/sas_ram_mcp/login.py`
- **Precondition**: Local attacker on a shared host creates a symlink or world-readable cache file, or user exposes a token in shell history.
- **Impact**: Local token theft or credential poisoning.
- **Likelihood**: Low | **Risk**: `LOW`
- **Current Mitigations**: Atomic `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` writes with `fsync`, symlink/directory/non-regular file rejection, owner-only POSIX mode enforcement (`0600`/`0400`), HTTPS host matching, 60-second UTC expiry skew, hidden `getpass` code entry, and `auth logout` isolated from `~/.sas`.
- **Residual Risk**: OS-level root or same-UID process access remains outside the application boundary.

### TM-09 — Secret / Sensitive Data Leakage via Logs, Errors, or Stack Traces *(Mitigated)*
- **Category**: Logging & Redaction (Information Disclosure)
- **Affected Component**: `tools/_errors.py`, `ram_client/client.py`, `auth.py`, `login.py`, `remote_auth.py`
- **Precondition**: Upstream 4xx/5xx HTML error, timeout, or exception during an authenticated call.
- **Impact**: Exposure of bearer tokens, cookies, signing keys, authorization codes, PKCE verifiers, or user prompts.
- **Likelihood**: Low | **Risk**: `LOW`
- **Current Mitigations**: `SecretStr` throughout, safe `__repr__()`, `mask_error_details=True` on `FastMCP`, generic non-JSON error mapping, prompt redaction (`sensitive_values=(content,)`), and regression tests.
- **Residual Risk**: Low.

### TM-10 — `oauth-proxy` Shared-Host Route Collision, Persistent State & DCR Growth *(Mitigated for Single-Replica Deployment)*
- **Category**: Authentication / Availability (`oauth-proxy` only)
- **Affected Component**: `deploy/kubernetes/overlays/oauth-proxy/`, stock FastMCP `OAuthProxy`, `src/sas_ram_mcp/remote_auth.py`
- **Precondition**: Deploying `oauth-proxy` on a shared hostname where another service owns root OAuth routes, scaling to `replicas > 1` with pod-local `FileTreeStore`, or accumulating unbounded DCR registrations.
- **Impact**: Broken OAuth discovery/login, cross-pod callback failures, session loss on pod restart, or unbounded disk usage.
- **Likelihood**: Low (with path-scoped rewrite + `replicas: 1` + bounded TTL) | **Risk**: `LOW`
- **Current Mitigations**: Live-validated path-scoped routing under `/sas-ram-mcp` claiming zero shared root routes; `replicas: 1` and `strategy: Recreate`; upstream SASLogon token forwarded to SAS RAM (FastMCP reference JWT never sent upstream); Fernet-encrypted `FileTreeStore` persisted on a cloud-neutral `ReadWriteOnce` (`1Gi`) PVC at `/var/lib/sas-ram-mcp` (`FASTMCP_HOME`, `fsGroupChangePolicy: OnRootMismatch`, `/tmp` on `emptyDir: 64Mi`, `readOnlyRootFilesystem: true`) with fail-closed startup writability and symlink-escape verification; `SAS_RAM_MCP_JWT_SIGNING_KEY` stored separately in a Kubernetes `Secret` (key rotation fails closed); automated backups/snapshots on the OAuth-state PVC discouraged; bounded DCR registration TTL via `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` / 30 days, range `3600..31536000`, renewed on token exchange/refresh and reaped on expiry; CIMD clients remain in-memory).
- **Residual Risk**: Encrypted token material resides at rest on the PVC (mitigated by Fernet encryption, `Secret` separation, `0600` permissions, and avoiding backups/snapshots). Burst unauthenticated DCR registrations within the TTL window remain a residual risk (ingress rate limiting on `/sas-ram-mcp/register` is recommended). Legacy pre-TTL client migration is unit-tested. Single-replica RWO PVC incurs brief unavailability during pod replacement; multi-replica active/active requires a future non-file shared `AsyncKeyValue` store (for example, Redis).

### TM-11 — Container & Kubernetes Privilege Escalation / Network Exposure *(Mitigated)*
- **Category**: Container / Kubernetes (Elevation of Privilege / Lateral Movement)
- **Affected Component**: `Dockerfile`, `deploy/kubernetes/`, `deploy/kubernetes/networkpolicy.yaml`
- **Precondition**: Compromised container process attempting privilege escalation, filesystem tampering, Kubernetes API access, or unauthorized lateral/egress traffic.
- **Impact**: Pod breakout, cluster API access, or unauthorized egress.
- **Likelihood**: Low | **Risk**: `LOW`
- **Current Mitigations**: Generic Kubernetes manifests enforce `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` (`/tmp` `emptyDir: 64Mi`), `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, no `ServiceAccount`/RBAC, and `ClusterIP:8000`, while omitting fixed `runAsUser`/`runAsGroup`/`fsGroup` (requiring no `anyuid` or custom permissive SCC by design; container image retains numeric non-root `USER 10001:10001` as its portable default). Optional `NetworkPolicy` (`sas-ram-mcp-ingress`, `sas-ram-mcp-egress`) restricts ingress to ingress controller pods on TCP `8000` and restricts egress to cluster DNS (`53`) and HTTPS (`443`) to the SAS Viya endpoint. Verified by static YAML tests and live validation on Kubernetes.
- **Residual Risk**: Environments without DNS-aware L7 egress policies (for example, Cilium with L7 proxy disabled) rely on a `/32` `ipBlock` for SAS Viya egress, which breaks if the endpoint IP changes. OpenShift `restricted`/`restricted-v2` SCC live validation remains pending.

### TM-12 — Public Repository Hygiene & Internal Artifact Leakage *(Mitigated)*
- **Category**: Public-Repository Readiness (Information Disclosure)
- **Affected Component**: Repository documentation, tests, configuration templates, packaging metadata
- **Precondition**: Publishing a repository with internal hostnames, cluster names, customer identifiers, personal paths, or real credentials.
- **Impact**: Disclosure of internal environment naming or sensitive operational artifacts.
- **Likelihood**: Low | **Risk**: `LOW`
- **Current Mitigations**: Generic placeholder domains and templates across public docs and deployment assets; sanitized test fixtures with zero real secrets; automated secret scanning.
- **Residual Risk**: Final public publisher/repository metadata must be aligned prior to public release.

### TM-13 — Uvicorn Access Log Exposure of OAuth Query Parameters *(Mitigated)*
- **Category**: Logging & Redaction (Information Disclosure)
- **Affected Component**: `uvicorn.access` logger in remote Streamable HTTP mode (`src/sas_ram_mcp/server.py`, `src/sas_ram_mcp/main.py`)
- **Precondition**: Default uvicorn access logging records full request query strings on `/authorize`, `/consent`, and `/auth/callback`.
- **Impact**: Exposure of single-use authorization codes, `state`, `txn_id`, PKCE `code_challenge`, and DCR `client_id` in pod access logs.
- **Likelihood**: Low (after fix) | **Risk**: `LOW`
- **Current Mitigations**: `UvicornAccessQueryRedactionFilter` is attached idempotently to `uvicorn.access` in remote Streamable HTTP mode, replacing `path?query` with `path?[redacted]` across all paths while preserving client address, method, path, HTTP version, and status code. Verified by unit tests and live validation.
- **Residual Risk**: `LOW` (third-party): stock FastMCP `OAuthProxy` logs `txn_id`, DCR `client_id`, and truncated JTI/token-hash prefixes (8–16 chars) on error/rotation paths (never authorization codes or full tokens).

### TM-14 — Sensitive Observability & Query History Content Exposure *(Mitigated)*
- **Category**: Information Disclosure / Prompt Injection Amplification
- **Affected Component**: `ram_list_queries`, `ram_list_llm_calls`, `ram_list_retrieval_calls`, `ram_list_tool_calls`
- **Precondition**: Caller queries persisted query history or LLM/retrieval/tool call traces containing prompts, completions, retrieved documents, or tool payloads.
- **Impact**: Unintended bulk disclosure of sensitive prompts, enterprise documents, or indirect prompt-injection payloads into the MCP host LLM context.
- **Likelihood**: Low (after controls) | **Risk**: `LOW`
- **Current Mitigations**: All four tools default to `include_content=false`, replacing free-text content fields with `"[OMITTED: set include_content=true]"` (preserving `null`s) while retaining identifiers, routing/model metadata, error status, token counts, and costs. When `include_content=true`, nested strings are truncated to `SAS_RAM_MCP_MAX_FIELD_CHARS` (`2000` default, range `200..20000`) with `...[TRUNCATED]`, and all responses remain capped by `SAS_RAM_MCP_MAX_RESPONSE_BYTES`. Live-validated.
- **Residual Risk**: Callers opting into `include_content=true` receive bounded untrusted content up to `SAS_RAM_MCP_MAX_FIELD_CHARS` per field; host prompt-injection defenses remain necessary.

### TM-15 — Source Secrets, Credentials, URI Userinfo & Path-Traversal Exposure *(Mitigated)*
- **Category**: Information Disclosure / Path Injection
- **Affected Component**: `ram_list_sources`, `ram_get_source`, `ram_list_source_files`, `ram_get_source_file`, `src/sas_ram_mcp/ram_client/sanitizers.py`
- **Precondition**: Authorized user inspects source definitions containing `secrets`, nested credentials, or `remoteUri` userinfo, or supplies path-traversal characters in `source_id`/`file_id`.
- **Impact**: Disclosure of source credentials to MCP clients or URL path manipulation against SAS RAM.
- **Likelihood**: Low (after controls) | **Risk**: `LOW`
- **Current Mitigations**: Unconditional replacement of `source.secrets` and nested secret/credential/token/password fields and `envVars` with `"[REDACTED]"` (no opt-out parameter; `source.secrets` redaction live-validated); unconditional stripping of embedded userinfo from `source.remoteUri` (unit-tested); local `validate_path_id` validation before any HTTP request; sanitized HTTP `403` error handling for unauthorized users.
- **Residual Risk**: Unstructured secrets placed in arbitrary free-text description fields remain an upstream data-hygiene responsibility; `remoteUri` userinfo stripping remains unit-tested until exercised against a live remote-URI source.

### TM-16 — Server-Wide `SAS_RAM_MCP_ENABLE_WRITE` Blast Radius *(Mitigated by Default-Off Gate & Upstream RBAC)*
- **Category**: Authorization / Configuration (Tampering)
- **Affected Component**: `src/sas_ram_mcp/config.py`, `src/sas_ram_mcp/tools/registry.py`, `src/sas_ram_mcp/tools/writes.py`
- **Precondition**: Operator enables `SAS_RAM_MCP_ENABLE_WRITE=true` on a shared remote MCP server.
- **Impact**: `SAS_RAM_MCP_ENABLE_WRITE` is server-wide, exposing all `5` opt-in `WRITE` tools to every connected MCP client on that instance.
- **Likelihood**: Low (default `false`) | **Risk**: `MEDIUM` when enabled
- **Current Mitigations**: `SAS_RAM_MCP_ENABLE_WRITE` defaults strictly to `false` (`16` tools exposed, `0` `WRITE` tools, call-time `PolicyDisabledError` defense in depth); when enabled (`21` tools, `0` `DESTRUCTIVE`), each call emits a sanitized `sas_ram_mcp.audit` (`write_audit`) record (`tool`, `operation`, `outcome`, `status`, `correlation_id`; zero content/names/tokens/identities), performs zero retries, and forwards only each caller's own SASLogon bearer token so SAS RAM enforces per-user RBAC downstream. Client/IDE toggles provide optional session-level defense in depth only, never a replacement for server-side gates. Live-validated.
- **Residual Risk**: Any authenticated user with SAS RAM write permissions can invoke `WRITE` tools while the server-wide gate is enabled, even if another client disables them locally. Keep `SAS_RAM_MCP_ENABLE_WRITE=false` unless explicitly required.

### TM-17 — Prompt-Injection-Induced Model-Initiated Writes *(Partially Mitigated; Host Confirmation Required)*
- **Category**: Prompt Injection / Tampering
- **Affected Component**: `src/sas_ram_mcp/server.py`, `src/sas_ram_mcp/tools/writes.py`
- **Precondition**: Untrusted retrieved content steers an LLM while `SAS_RAM_MCP_ENABLE_WRITE=true`.
- **Impact**: Unintended tag creation, file tagging/untagging, bounded text upload, or local source creation using the authenticated user's permissions.
- **Likelihood**: Medium when `ENABLE_WRITE=true` | **Risk**: `MEDIUM`
- **Current Mitigations**: `WRITE` tools are disabled by default, declare accurate MCP `ToolAnnotations` (`readOnlyHint=false`, `destructiveHint=false`, `openWorldHint=true`), reiterate untrusted-data guidance in `SERVER_INSTRUCTIONS_WRITE_ENABLED`, cannot link sources to collections or trigger vectorization, perform zero automatic retries, and keep `ram_untag_source_file` scoped to reversible disassociation. Live-validated.
- **Residual Risk**: MCP hosts that auto-approve `readOnlyHint=false` tools without human confirmation remain exposed when `SAS_RAM_MCP_ENABLE_WRITE=true`. Hosts must enforce interactive user confirmation for all `WRITE` tools.

### TM-18 — File Upload Abuse, Path Traversal & Server Filesystem Read (`ram_upload_source_file`) *(Mitigated)*
- **Category**: Injection / Denial of Service / Information Disclosure
- **Affected Component**: `src/sas_ram_mcp/ram_client/sanitizers.py`, `src/sas_ram_mcp/ram_client/client.py`, `src/sas_ram_mcp/tools/writes.py`
- **Precondition**: Caller supplies oversized payloads, malformed base64, traversal filenames (`../`), disallowed binary/executable types, or server filesystem paths.
- **Impact**: Pod memory exhaustion, server-side file disclosure, or uploading disallowed artifacts.
- **Likelihood**: Low (after controls) | **Risk**: `LOW`
- **Current Mitigations**: Accepts content strictly in-call (`utf-8` or `base64`, never reading server filesystem paths); enforces `SAS_RAM_MCP_MAX_UPLOAD_BYTES` (`1048576` default, range `1024..1048576`) on decoded bytes before any upstream request; validates `source_id` and `filename` (`1..255` chars, no `/`, `\`, `..`, leading `.`, or control chars); restricts uploads to a conservative text-only allowlist (`.txt`, `.md`, `.csv`, `.json`, `.yaml`, `.yml`, `.xml`); never logs file contents or filenames; normalizes upstream `413`/`415` errors; zero automatic retries. Live-validated.
- **Residual Risk**: Ingress request body-size caps (for example, `128 KiB`) may reject larger valid uploads unless aligned with `SAS_RAM_MCP_MAX_UPLOAD_BYTES`, and uploaded text files may still contain prompt-injection content if later indexed.

### TM-19 — Secret Submission or Non-Local Source Creation (`ram_create_local_source`) *(Mitigated)*
- **Category**: Secret Handling / SSRF / Elevation of Privilege
- **Affected Component**: `src/sas_ram_mcp/ram_client/models.py`, `src/sas_ram_mcp/ram_client/client.py`, `src/sas_ram_mcp/tools/writes.py`
- **Precondition**: Caller attempts to pass `secrets`, `remoteUri`, credentials, environment variables, or a remote `sourceType` (for example, `git`) to `POST /sources`.
- **Impact**: Storing credentials via LLM tool calls, leaking secrets into transcripts, or triggering upstream fetches to attacker-controlled endpoints.
- **Likelihood**: Low (after controls) | **Risk**: `LOW`
- **Current Mitigations**: Exposes only `name` and optional `description`; `CreateLocalSourceRequest` (`extra="forbid"`) hard-codes `sourceType="local"` and `inputType="file"` and rejects `secrets`, `remoteUri`, `id`, `metadata`, credentials, environment variables, non-local types, and any unknown fields before any HTTP request; any returned source passes through unconditional `_sanitize_source` secret redaction and `strip_uri_userinfo`; zero automatic retries. Live-validated.
- **Residual Risk**: Unstructured sensitive text placed manually in `name` or `description` remains a caller-hygiene responsibility.

---

## 5. Known Limitations & Future Hardening

1. **OpenShift `restricted`/`restricted-v2` SCC Live Validation (`DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING`)**: Generic manifests omit fixed `runAsUser`, `runAsGroup`, and `fsGroup` and require no permissive SCC by design. Live OpenShift validation is still needed to confirm arbitrary UID admission, `0600` file persistence across restarts, SELinux/MCS relabeling, RWO node moves, and Route/Ingress path rewrites.
2. **`ram_get_query_result` (`BLOCKED_PENDING_LIVE_VALIDATION`)**: Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId`. Excluded from v1.0 because the upstream filter grammar is undocumented and has not been independently observed (see [docs/openapi-coverage.md](openapi-coverage.md)); does not block v1.0.
3. **Multi-Replica Shared Store & DCR Registration Rate Limiting**: Multi-replica active/active `oauth-proxy` requires a future non-file shared `AsyncKeyValue` store (for example, Redis), and ingress rate limiting on `/sas-ram-mcp/register` is recommended to bound burst DCR registrations within the TTL window.
4. **Container Vulnerability Gate**: Public releases require an acceptable vulnerability posture under `security/container-vulnerability-policy.json` and `scripts/ci/evaluate_container_vulnerabilities.py`; no expired exception may authorize a public release.
