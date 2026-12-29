# Compatibility Matrix

This document summarizes `sas-ram-mcp` compatibility across the SAS Retrieval Agent Manager (SAS RAM) API contract, MCP tool surfaces, transports, clients, and deployment platforms based strictly on recorded evidence.

## Evidence Legend

| Classification | Meaning |
| --- | --- |
| `UNIT_TESTED` | Verified by automated offline unit tests in this repository (`tests/unit/`) |
| `CONTRACT_TESTED` | Verified against the SHA-256-pinned SAS RAM OpenAPI specification or published OAuth/MCP protocol contracts (`tests/contract/`) |
| `LIVE_VALIDATED` | Verified end-to-end against a live `sas-ram-mcp` deployment and live SAS Retrieval Agent Manager |
| `LIVE_VALIDATED_CONDITIONAL` | Verified end-to-end live under explicit environmental prerequisites that must be satisfied in production |
| `UNVERIFIED` | Not yet validated against `sas-ram-mcp` |
| `UNSUPPORTED_IN_OBSERVED_TEST` | Observed to fail or lack required protocol support in tested configuration |
| `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING` | Architected and unit-tested for compatibility, but live platform validation has not yet been performed |
| `BLOCKED_PENDING_LIVE_VALIDATION` | Intentionally blocked and excluded until missing upstream syntax or behavior is observed and validated |

## Compatibility Matrix

| Component / Capability | v1.0 Scope & Configuration | Evidence Level | Notes & Constraints |
| --- | --- | --- | --- |
| **SAS RAM API Contract** | SAS Retrieval Agent Manager API `v1` (OpenAPI `3.0.3`, `/SASRetrievalAgentManager/api/v1`), validated SAS Viya contract baseline `2026.11`, official source: [SAS Developer Portal](https://developer.sas.com/rest-apis/SASRetrievalAgentManager), SHA-256 pinned (`24` operations: `20` implemented, `3` planned `DESTRUCTIVE` excluded from v1.0, `1` `ADMIN_OR_UNSUPPORTED` excluded) | `CONTRACT_TESTED` + `UNIT_TESTED` + `LIVE_VALIDATED` (implemented operations) | Contract tests and [docs/openapi-coverage.md](docs/openapi-coverage.md) are based on the approved SHA-256-pinned baseline (see [spec/README.md](spec/README.md)). |
| **Default MCP Tool Surface** | `16` tools (`5` core discovery/query + `11` read-only discovery/observability/source tools); `SAS_RAM_MCP_ENABLE_WRITE=false` default | `UNIT_TESTED` + `CONTRACT_TESTED` + `LIVE_VALIDATED` | `source.secrets` redaction is `LIVE_VALIDATED`; `remoteUri` userinfo stripping is `UNIT_TESTED` (not yet exercised against a remote-URI source live). |
| **Opt-In `WRITE` Tool Surface** | `+5` `WRITE` tools (`21` total) when `SAS_RAM_MCP_ENABLE_WRITE=true`; `DESTRUCTIVE` remains excluded (`0` tools) | `UNIT_TESTED` + `CONTRACT_TESTED` + `LIVE_VALIDATED` | Zero automatic retries; sanitized `write_audit` logging; disabled by default. |
| **`stdio` Transport** | Local subprocess transport using local credential chain (`SAS_RAM_ACCESS_TOKEN`, `~/.sas-ram-mcp/credentials.json`, `~/.sas/credentials.json`) | `UNIT_TESTED` + `LIVE_VALIDATED` | Core discovery and query tools validated live in `stdio`; all tool registrations and credential controls covered by unit tests. |
| **Streamable HTTP / `oauth-proxy`** | Recommended remote mode for SAS Viya / SASLogon using stock FastMCP `OAuthProxy` (PKCE `S256`, path-scoped routing, bounded DCR TTL) | `UNIT_TESTED` + `CONTRACT_TESTED` + `LIVE_VALIDATED` | Single-replica (`replicas: 1`, `strategy: Recreate`) encrypted `FileTreeStore` boundary on a `ReadWriteOnce` PVC. Legacy pre-TTL client migration is `UNIT_TESTED`. |
| **Streamable HTTP / `resource-server`** | Supported OAuth 2.0 Resource Server mode (RFC 9728 metadata + direct `RS256` JWKS verification + optional `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`) | `UNIT_TESTED` + `CONTRACT_TESTED` | Intended for RFC 8414 + DCR-compliant Authorization Servers. Not recommended for SASLogon because SASLogon does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`. |
| **Google Antigravity** | Local `stdio`; remote Streamable HTTP via pinned `mcp-remote@0.17.1` bridge | `LIVE_VALIDATED` (`stdio` & `mcp-remote@0.17.1`); `UNSUPPORTED_IN_OBSERVED_TEST` (native `serverUrl`) | Native `serverUrl` OAuth transport did not execute RFC 7591 DCR in observed validation; use pinned `mcp-remote@0.17.1`. |
| **Visual Studio Code / GitHub Copilot** | Native remote MCP via OAuth Client ID Metadata Documents (CIMD) | `LIVE_VALIDATED_CONDITIONAL` | Requires outbound HTTPS egress from the `sas-ram-mcp` server to the client metadata host. When egress to external metadata hosts is blocked, native CIMD cannot complete unless that host is allowed or a bridge such as pinned `mcp-remote@0.17.1` is used. |
| **Generic Kubernetes** | Cloud- and distribution-neutral base manifests (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp); `oauth-proxy` overlay sets `fsGroup: 10001` | `UNIT_TESTED` + `LIVE_VALIDATED` | `oauth-proxy` persistence uses `replicas: 1` + `strategy: Recreate` with a `ReadWriteOnce` PVC. Operators must materialize an approved `StorageClass`. |
| **OpenShift (`restricted` / `restricted-v2` SCC)** | Base manifests are UID/GID/`fsGroup`-neutral; `oauth-proxy` overlay `fsGroup: 10001` may require environment overlay adaptation | `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING` | Do not assume production OpenShift support until live validation verifies arbitrary UID admission, `0600` file access across pod restarts, SELinux/MCS relabeling, RWO node moves, and Route/Ingress path rewrites. |
| **Claude Code, Cursor & Other MCP Clients** | Standard MCP (`stdio` / Streamable HTTP + OAuth) | `UNVERIFIED` | Pending live interoperability validation against `sas-ram-mcp`. |
| **`ram_get_query_result`** | Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId` | `BLOCKED_PENDING_LIVE_VALIDATION` | Excluded from v1.0 because the upstream `GET /query` filter grammar is undocumented and has not been independently observed; does not block v1.0. |

## SAS Viya Contract Baseline

MCPRAM uses **SAS Viya 2026.11** as its validated SAS Retrieval Agent Manager v1 contract baseline, pinned by SHA-256 against the official specification published on the [SAS Developer Portal](https://developer.sas.com/rest-apis/SASRetrievalAgentManager) (see [spec/README.md](spec/README.md)).

Compatibility with earlier or later SAS Viya releases should be established through contract comparison and automated tests rather than assumed.

## Evidence Methodology

Compatibility claims in this repository are classified by the strongest verified evidence available:

- **Contract test evidence (`CONTRACT_TESTED`)**: Deterministic verification against the SHA-256-pinned SAS RAM OpenAPI specification (`spec/SASRetrievalAgentManager-v1-openapi.yml`) and published OAuth/MCP RFC contracts (`tests/contract/`).
- **Unit test evidence (`UNIT_TESTED`)**: Deterministic verification through offline unit tests, ASGI/HTTP integration tests, and deployment manifest checks (`tests/unit/`).
- **Live interoperability evidence (`LIVE_VALIDATED` / `LIVE_VALIDATED_CONDITIONAL`)**: End-to-end execution against a live SAS Viya / SAS Retrieval Agent Manager deployment with real MCP clients and verified TLS. Conditional items explicitly document external prerequisites such as outbound HTTPS egress.
- **Unverified / unsupported evidence (`UNVERIFIED` / `UNSUPPORTED_IN_OBSERVED_TEST`)**: Clients or transports not yet tested live, or observed to lack required protocol support in tested configurations.
- **Design compatibility (`DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING`)**: Architecture and static manifest checks confirm no incompatible assumptions, but live platform testing has not yet been executed.

## Known Boundaries

- **`DESTRUCTIVE` operations excluded from v1.0**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not exposed.
- **`WRITE` disabled by default**: `SAS_RAM_MCP_ENABLE_WRITE=false` is the fail-closed default; enabling it exposes 5 opt-in `WRITE` tools server-wide.
- **Single-replica `oauth-proxy` persistence**: Persistent `FileTreeStore` state requires `replicas: 1` and `strategy: Recreate` on a `ReadWriteOnce` volume. Multi-replica active/active shared storage (for example, Redis) is out of scope for v1.0.
- **VS Code native CIMD egress**: Native CIMD requires outbound HTTPS from the server pod to the client metadata host; strict egress-blocked environments must either permit that host or use a local bridge.
- **OpenShift live validation pending**: Base manifests are UID/GID/`fsGroup`-neutral by design (the `oauth-proxy` overlay sets `fsGroup: 10001`), and live OpenShift validation is pending.
- **`ram_get_query_result` blocked**: Excluded from v1.0 pending authoritative observation of the upstream `GET /query` filter grammar.
- **Browser landing page (`GET /ram-mcp`)**: Static HTML informational page (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true` by default; set `false` to opt out) for human operators and client setup; not an MCP protocol endpoint and does not alter client compatibility classifications.
