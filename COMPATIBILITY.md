# Compatibility Matrix

This document summarizes `sas-ram-mcp` compatibility across the SAS Retrieval Agent Manager (SAS RAM) API contract, MCP tool surfaces, transports, clients, and deployment platforms based strictly on recorded evidence.

## Evidence Legend

| Classification | Meaning |
| --- | --- |
| `SPEC-DERIVED` | Derived from the pinned SAS RAM OpenAPI specification or published protocol/vendor specifications; not yet live-validated |
| `UNIT/CONTRACT-TESTED` | Verified by automated unit or contract tests in this repository |
| `LIVE-VALIDATED` | Verified end-to-end against a live `sas-ram-mcp` deployment and live SAS Retrieval Agent Manager |
| `LIVE-VALIDATED-CONDITIONAL` | Verified end-to-end live under explicit environmental prerequisites that must be satisfied in production |
| `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING` | Architected and unit-tested for compatibility, but live platform validation has not yet been performed |
| `BLOCKED_PENDING_LIVE_VALIDATION` | Intentionally blocked and excluded until missing upstream syntax or behavior is observed and validated |
| `UNVERIFIED` | Not yet validated against `sas-ram-mcp` |

## Compatibility Matrix

| Component / Capability | v1.0 Scope & Configuration | Evidence Level | Notes & Constraints |
| --- | --- | --- | --- |
| **SAS RAM API Contract** | SAS Retrieval Agent Manager API `v1` (OpenAPI `3.0.3`, `/SASRetrievalAgentManager/api/v1`), validated SAS Viya contract baseline `2026.11`, official source: [SAS Developer Portal](https://developer.sas.com/pt-BR/rest-apis/SASRetrievalAgentManager), SHA-256 pinned (`24` operations: `20` implemented, `3` planned `DESTRUCTIVE` excluded from v1.0, `1` `ADMIN_OR_UNSUPPORTED` excluded) | `SPEC-DERIVED` + `UNIT/CONTRACT-TESTED` + `LIVE-VALIDATED` (implemented operations) | Contract tests and [docs/openapi-coverage.md](docs/openapi-coverage.md) are based on the approved SHA-256-pinned baseline (see [spec/README.md](spec/README.md)). |
| **Default MCP Tool Surface** | `16` tools (`5` core discovery/query + `11` read-only discovery/observability/source tools); `SAS_RAM_MCP_ENABLE_WRITE=false` default | `UNIT/CONTRACT-TESTED` + `LIVE-VALIDATED` | `source.secrets` redaction is live-validated; `remoteUri` userinfo stripping is `UNIT/CONTRACT-TESTED` (not yet exercised against a remote-URI source live). |
| **Opt-In `WRITE` Tool Surface** | `+5` `WRITE` tools (`21` total) when `SAS_RAM_MCP_ENABLE_WRITE=true`; `DESTRUCTIVE` remains excluded (`0` tools) | `UNIT/CONTRACT-TESTED` + `LIVE-VALIDATED` | Zero automatic retries; sanitized `write_audit` logging; disabled by default. |
| **`stdio` Transport** | Local subprocess transport using local credential chain (`SAS_RAM_ACCESS_TOKEN`, `~/.sas-ram-mcp/credentials.json`, `~/.sas/credentials.json`) | `UNIT/CONTRACT-TESTED` + `LIVE-VALIDATED` | Core discovery and query tools validated live in `stdio`; all tool registrations and credential controls covered by unit tests. |
| **Streamable HTTP / `oauth-proxy`** | Recommended remote mode for SAS Viya / SASLogon using stock FastMCP `OAuthProxy` (PKCE `S256`, path-scoped routing, bounded DCR TTL) | `UNIT/CONTRACT-TESTED` + `LIVE-VALIDATED` | Single-replica (`replicas: 1`, `strategy: Recreate`) encrypted `FileTreeStore` boundary on a `ReadWriteOnce` PVC. Legacy pre-TTL client migration is `UNIT/CONTRACT-TESTED`. |
| **Streamable HTTP / `resource-server`** | Supported OAuth 2.0 Resource Server mode (RFC 9728 metadata + direct `RS256` JWKS verification + `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`) | `UNIT/CONTRACT-TESTED` | Intended for RFC 8414 + DCR-compliant Authorization Servers. Not recommended for SASLogon because SASLogon does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`. |
| **Google Antigravity** | Local `stdio`; remote Streamable HTTP via pinned `mcp-remote` bridge | `LIVE-VALIDATED` | Native `serverUrl` OAuth transport is not supported because it does not perform RFC 7591 DCR; use a DCR-capable bridge such as pinned `mcp-remote`. |
| **Visual Studio Code** | Native remote MCP via OAuth Client ID Metadata Documents (CIMD) | `LIVE-VALIDATED-CONDITIONAL` | Requires outbound HTTPS egress from the `sas-ram-mcp` server to the client metadata host. When egress to external metadata hosts is blocked, native CIMD cannot complete unless that host is allowed or a bridge such as `mcp-remote` is used. |
| **Generic Kubernetes** | Cloud- and distribution-neutral manifests (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, UID/GID/`fsGroup`-neutral) | `UNIT/CONTRACT-TESTED` + `LIVE-VALIDATED` | `oauth-proxy` persistence uses `replicas: 1` + `strategy: Recreate` with a `ReadWriteOnce` PVC. Operators must materialize an approved `StorageClass` and, on clusters where volumes mount root-owned without automatic group assignment, an environment-specific `fsGroup` overlay. |
| **OpenShift (`restricted` / `restricted-v2` SCC)** | Generic UID/GID/`fsGroup`-neutral manifests; requires no `anyuid` or custom permissive SCC by design | `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING` | Do not assume production OpenShift support until live validation verifies arbitrary UID admission, `0600` file access across pod restarts, SELinux/MCS relabeling, RWO node moves, and Route/Ingress path rewrites. |
| **Claude Code & Other MCP Clients** | Standard MCP (`stdio` / Streamable HTTP + OAuth) | `UNVERIFIED` | Pending live interoperability validation against `sas-ram-mcp`. |
| **`ram_get_query_result`** | Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId` | `BLOCKED_PENDING_LIVE_VALIDATION` | Excluded from v1.0 because the upstream `GET /query` filter grammar is undocumented and has not been independently observed; does not block v1.0. |

## SAS Viya Contract Baseline

MCPRAM uses **SAS Viya 2026.11** as its validated SAS Retrieval Agent Manager v1 contract baseline, pinned by SHA-256 against the official specification published on the [SAS Developer Portal](https://developer.sas.com/pt-BR/rest-apis/SASRetrievalAgentManager) (see [spec/README.md](spec/README.md)).

Compatibility with earlier or later SAS Viya releases should be established through contract comparison and automated tests rather than assumed.

## Evidence Methodology

Compatibility claims in this repository are classified by the strongest verified evidence available:

- **OpenAPI / specification evidence (`SPEC-DERIVED`)**: Static verification against the SHA-256-pinned SAS RAM OpenAPI specification (`spec/SASRetrievalAgentManager-v1-openapi.yml`) and published OAuth/MCP RFCs.
- **Automated test evidence (`UNIT/CONTRACT-TESTED`)**: Deterministic verification through unit tests, ASGI/HTTP integration tests, deployment manifest checks, and OpenAPI contract checks (`tests/`).
- **Live interoperability evidence (`LIVE-VALIDATED` / `LIVE-VALIDATED-CONDITIONAL`)**: End-to-end execution against a live SAS Viya / SAS Retrieval Agent Manager deployment with real MCP clients and verified TLS. Conditional items explicitly document external prerequisites such as outbound HTTPS egress.
- **Design compatibility (`DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING`)**: Architecture and static manifest checks confirm no incompatible assumptions (for example, no fixed UID/GID or permissive SCC), but live platform testing has not yet been executed.

## Known Boundaries

- **`DESTRUCTIVE` operations excluded from v1.0**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not exposed.
- **`WRITE` disabled by default**: `SAS_RAM_MCP_ENABLE_WRITE=false` is the fail-closed default; enabling it exposes 5 opt-in `WRITE` tools server-wide.
- **Single-replica `oauth-proxy` persistence**: Persistent `FileTreeStore` state requires `replicas: 1` and `strategy: Recreate` on a `ReadWriteOnce` volume. Multi-replica active/active shared storage (for example, Redis) is out of scope for v1.0.
- **VS Code native CIMD egress**: Native CIMD requires outbound HTTPS from the server pod to the client metadata host; strict egress-blocked environments must either permit that host or use a local bridge.
- **OpenShift live validation pending**: Generic manifests are UID/GID/`fsGroup`-neutral by design, but live OpenShift validation is pending.
- **`ram_get_query_result` blocked**: Excluded from v1.0 pending authoritative observation of the upstream `GET /query` filter grammar.
- **Browser landing page (`GET /ram-mcp`)**: Opt-in static HTML informational page (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=false` by default) for human operators and client setup; not an MCP protocol endpoint and does not alter client compatibility classifications.
