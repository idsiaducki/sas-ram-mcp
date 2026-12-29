# MCPRAM

**MCPRAM** (`sas-ram-mcp`) is a Model Context Protocol (MCP) server built with [FastMCP](https://github.com/jlowin/fastmcp) that exposes **SAS Retrieval Agent Manager (SAS RAM)** REST API capabilities (`/SASRetrievalAgentManager/api/v1`) to MCP-compatible clients. It is designed to be secure by default: destructive operations are not shipped in v1.0, the default tool surface is read-only and query-oriented, and write capabilities require an explicit server-side opt-in.

## Features

- **16 default tools**: core status, discovery, agent/collection querying (`persistent=false` by default), query history, observability, and read-only source inspection.
- **5 opt-in `WRITE` tools** (`21` total when `SAS_RAM_MCP_ENABLE_WRITE=true`): tag management, bounded in-call text file upload, and local source creation, disabled by default.
- **Local `stdio` transport**: subprocess execution using a local credential chain (`SAS_RAM_ACCESS_TOKEN`, `~/.sas-ram-mcp/credentials.json`, `~/.sas/credentials.json`) and interactive `sas-ram-mcp-login`.
- **Remote Streamable HTTP transport**: supports `oauth-proxy` (recommended for SAS Viya / SASLogon) and `resource-server` (for RFC 8414 + DCR-compliant Authorization Servers).
- **Request-scoped upstream token isolation**: remote mode forwards only the caller's verified upstream bearer token over a shared cookie-free, credential-free HTTP client and never falls back to local credentials.
- **Bounded, paginated responses**: single-page pagination (`has_more`), response byte caps, query character/concurrency limits, default content omission on query history and observability endpoints, and bounded in-call uploads.
- **Public-safe error and log handling**: unconditional source secret redaction, URI userinfo stripping, uvicorn access-log query-string redaction, and sanitized MCP error messages.
- **Browser landing page**: static HTML overview at `GET /ram-mcp` (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true` by default; set `false` to opt out; strictly separate from the MCP protocol endpoint configured by `SAS_RAM_MCP_HTTP_PATH`).
- **Generic Kubernetes deployment assets**: cloud- and distribution-neutral non-root manifests under [`deploy/kubernetes/`](deploy/kubernetes/README.md) and [`deploy/kubernetes/overlays/oauth-proxy/`](deploy/kubernetes/overlays/oauth-proxy/README.md).
- **Security-first risk gates**: conditional tool registration with call-time `PolicyDisabledError` defense in depth and zero automatic retries on queries or write operations.

## Tool Safety Model

MCPRAM enforces server-side risk gates uniformly across all connected clients:

- **`READ_ONLY` and `EXECUTION` (default)**: `16` tools are registered by default (`SAS_RAM_MCP_ENABLE_WRITE=false`). Query tools default to `synchronous=true` and `persistent=false`; query history and observability tools default to `include_content=false`.
- **`WRITE` (explicit opt-in)**: `5` additional tools (`21` total) are registered only when `SAS_RAM_MCP_ENABLE_WRITE=true`. Every write tool also enforces a call-time gate check, performs zero automatic retries, and emits sanitized `write_audit` log records.
- **`DESTRUCTIVE` (not shipped in v1.0)**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are excluded (`0` destructive tools shipped). Administrative triggers and agent-to-agent query variants are also excluded.
- **Client/IDE tool toggles**: Client-local server switches and per-tool toggles provide useful session-level defense in depth, but they are not a security boundary; server-side gates remain authoritative for all clients.

See [docs/tool-catalog.md](docs/tool-catalog.md) for per-tool parameters, limits, and examples, and [docs/openapi-coverage.md](docs/openapi-coverage.md) for the generated OpenAPI coverage matrix.

## Transports

- **Local `stdio`**: Runs as a local subprocess managed by an MCP host. Resolves credentials at request time from `SAS_RAM_ACCESS_TOKEN`, `~/.sas-ram-mcp/credentials.json` (written by `sas-ram-mcp-login`), or `~/.sas/credentials.json`.
- **Streamable HTTP — `oauth-proxy` (recommended for SAS Viya / SASLogon)**: Uses stock FastMCP `OAuthProxy` (Authorization Code + PKCE `S256`, RFC 7591 DCR, and native CIMD) with path-scoped routes under `/sas-ram-mcp`. Forwards only the upstream SASLogon access token to SAS RAM (never FastMCP's reference JWT).
- **Streamable HTTP — `resource-server` (supported for RFC 8414 + DCR-compliant Authorization Servers)**: Publishes RFC 9728 Protected Resource Metadata and verifies `RS256` JWTs directly via JWKS without a signing key or callback route. **Not recommended for SASLogon**, because SASLogon does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`.

## Getting Started Guides

Step-by-step installation and implementation guides for workstation users (`stdio`) and platform administrators (remote Streamable HTTP / Kubernetes):

- **Quickstarts (one-page copy-ready recipes)**: [Local `stdio`](docs/quickstart/01-local-stdio.md) and [Kubernetes Streamable HTTP](docs/quickstart/02-kubernetes-streamable-http.md).
- [Installation & Implementation Guides](docs/guides/README.md) — [English](docs/guides/en/README.md) (canonical), [Português (Brasil)](docs/guides/pt-BR/README.md), and [Español](docs/guides/es/README.md).

## Quick Start

### Local Development & `stdio`

Create a virtual environment and install the package in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Authenticate interactively against a SAS Viya endpoint (writes owner-only `~/.sas-ram-mcp/credentials.json`):

```bash
.venv/bin/sas-ram-mcp-login --endpoint https://viya.example.com
# If automatic browser opening is unavailable (for example, in WSL):
.venv/bin/sas-ram-mcp-login --endpoint https://viya.example.com --no-browser
```

Inspect credential status or clear the MCPRAM cache:

```bash
.venv/bin/sas-ram-mcp auth status
.venv/bin/sas-ram-mcp auth logout
```

Start the MCP server over `stdio`:

```bash
SAS_RAM_BASE_URL=https://viya.example.com/SASRetrievalAgentManager/api/v1 \
.venv/bin/sas-ram-mcp --transport stdio
```

You can also invoke it as `.venv/bin/python -m sas_ram_mcp`. See [examples/README.md](examples/README.md) for placeholder MCP client configuration and [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for common diagnostics.

### Container Image (GHCR)

Public container images are distributed via GitHub Container Registry using immutable `@sha256:` digests (never `:latest` or mutable tags) via the manual, clearance-gated [release workflow](.github/workflows/release-ghcr.yml) (see [docs/ci-cd-security.md](docs/ci-cd-security.md) for CI gates, SBOM/provenance attestations, and Cosign signature verification):

- **Repository**: `https://github.com/idsiaducki/sas-ram-mcp`
- **GitHub Release (`v1.0.0`)**: `https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`
- **Container Registry**: `ghcr.io/idsiaducki/sas-ram-mcp`
- **Immutable Image Reference (`v1.0.0`)**: `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` *(always deploy by exact `@sha256:` digest — never `:latest` — or build locally with `docker build -t sas-ram-mcp:local .`)*

### Remote Streamable HTTP

For remote deployment against SAS Viya / SASLogon (`oauth-proxy` at `/sas-ram-mcp`), see:

- [docs/remote-oauth-registration.md](docs/remote-oauth-registration.md) — SASLogon OIDC discovery, public OAuth client contract, and signing key setup
- [docs/architecture.md](docs/architecture.md) — transport boundaries, token isolation, and persistent OAuth state
- [deploy/kubernetes/overlays/oauth-proxy/README.md](deploy/kubernetes/overlays/oauth-proxy/README.md) — generic Kubernetes `oauth-proxy` overlay

Note that Kubernetes `READY 1/1` does not prove upstream OAuth readiness: the upstream SASLogon public client `sas-ram-mcp` (callback `https://<VIYA_HOST>/sas-ram-mcp/auth/callback`) must exist separately from FastMCP downstream DCR/CIMD. Run `scripts/install_k8s.py` with `SAS_ADMIN_TOKEN` to verify it (and optionally `--apply --register-oauth-client` to register if missing) without manual SAS Environment Manager configuration.

## Configuration

Configuration is loaded from environment variables (see [`.env.example`](.env.example)). Never commit credentials, `.env` files, or signing keys.

| Variable | Default | Description |
| --- | --- | --- |
| `SAS_RAM_BASE_URL` | `None` | Full SAS RAM API base URL including `/SASRetrievalAgentManager/api/v1` (for example, `https://viya.example.com/SASRetrievalAgentManager/api/v1`) |
| `SAS_RAM_VERIFY_SSL` | `true` | Enforce TLS certificate verification (`false` must not be used in production) |
| `SAS_RAM_CA_BUNDLE` | `None` | Optional path to a custom PEM CA bundle |
| `SAS_RAM_MCP_ENABLE_WRITE` | `false` | Server-wide opt-in gate for the `5` `WRITE` tools |
| `SAS_RAM_MCP_MAX_UPLOAD_BYTES` | `1048576` | Maximum decoded upload size in bytes for `ram_upload_source_file` (`1024..1048576`) |
| `SAS_RAM_MCP_MAX_QUERY_CHARS` | `16000` | Maximum Unicode character length for query prompts |
| `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES` | `4` | Maximum concurrent in-flight `POST /query` calls per process |
| `SAS_RAM_MCP_MAX_RESPONSE_BYTES` | `1048576` | Maximum upstream HTTP response body size before JSON parsing (`65536..16777216`) |
| `SAS_RAM_MCP_MAX_FIELD_CHARS` | `2000` | Per-field truncation limit when `include_content=true` (`200..20000`) |
| `SAS_RAM_MCP_AUTH_MODE` | `resource-server` | Remote auth mode: `oauth-proxy` (recommended for SASLogon) or `resource-server` |
| `SAS_RAM_MCP_BASE_URL` | `None` | Public HTTPS base URL of the remote server (for example, `https://viya.example.com/sas-ram-mcp`) |
| `SAS_RAM_MCP_HTTP_PATH` | `/mcp` | Streamable HTTP endpoint path (use `/sas-ram-mcp` on shared SAS Viya hosts) |
| `SAS_RAM_MCP_LANDING_PAGE_ENABLED` | `true` | Static HTML browser landing page at fixed `GET /ram-mcp` (remote HTTP only; set `false` to opt out; requires restart; serves static metadata only, never SAS user data) |
| `SAS_RAM_MCP_OAUTH_CLIENT_ID` | `sas-ram-mcp` | Public SASLogon OAuth client ID for `oauth-proxy` mode |
| `SAS_RAM_MCP_JWT_SIGNING_KEY` | `None` | Server secret (`>=32` chars) for FastMCP `OAuthProxy` state and reference tokens (`oauth-proxy` only; not a SASLogon client secret) |
| `SAS_RAM_MCP_TOKEN_ISSUER` | Required (remote) | Exact OIDC `issuer` from SASLogon discovery |
| `SAS_RAM_MCP_JWKS_URI` | Required (remote) | Exact HTTPS `jwks_uri` from SASLogon discovery |
| `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` | `2592000` | Bounded lifetime in seconds for DCR client registrations in `oauth-proxy` mode (`3600..31536000`, default 30 days) |

See [`.env.example`](.env.example), [docs/architecture.md](docs/architecture.md), and [docs/remote-oauth-registration.md](docs/remote-oauth-registration.md) for the complete list of timeout, diagnostic, and auth variables.

## Compatibility & Clients

MCPRAM uses **SAS Viya 2026.11** as its validated **SAS Retrieval Agent Manager API v1** contract baseline, referencing the official specification published on the SAS Developer Portal and pinned by SHA-256 (see [spec/README.md](spec/README.md)).

See [COMPATIBILITY.md](COMPATIBILITY.md) for the full evidence-backed compatibility matrix and [docs/client-compatibility.md](docs/client-compatibility.md) for client-specific setup notes.

At a high level:

- **Google Antigravity**: `LIVE-VALIDATED` in local `stdio` mode and remote `oauth-proxy` mode via a pinned DCR-capable bridge (`mcp-remote@0.17.1`).
- **Visual Studio Code**: `LIVE-VALIDATED-CONDITIONAL` for native remote MCP via OAuth Client ID Metadata Documents (CIMD), contingent on outbound HTTPS egress from the server to the client metadata host.
- **Other MCP clients**: Standard MCP clients (including Claude Code) are `UNVERIFIED` pending live validation.

## Security

- TLS certificate verification (`SAS_RAM_VERIFY_SSL=true`) is enabled by default, and HTTP redirects are disabled (`follow_redirects=False`).
- Remote mode enforces per-request caller token isolation and never falls back to `SAS_RAM_ACCESS_TOKEN` or local credential caches.
- `WRITE` tools are disabled by default (`SAS_RAM_MCP_ENABLE_WRITE=false`), and `DESTRUCTIVE` operations are not shipped in v1.0.
- Responses, query prompts, concurrent queries, observability fields, and in-call file uploads are strictly bounded; source secrets and access-log query strings are redacted.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [docs/threat-model.md](docs/threat-model.md) for the full threat model and security controls.

## Deployment

Generic, cloud- and distribution-neutral container and Kubernetes deployment assets live in:

- [deploy/README.md](deploy/README.md) and [deploy/kubernetes/README.md](deploy/kubernetes/README.md) — base `resource-server` profile
- [deploy/kubernetes/overlays/oauth-proxy/README.md](deploy/kubernetes/overlays/oauth-proxy/README.md) — recommended `oauth-proxy` profile for SAS Viya / SASLogon
- [docs/container-and-kubernetes.md](docs/container-and-kubernetes.md) and [docs/remote-deployment-runbook.md](docs/remote-deployment-runbook.md) — container hardening, persistent OAuth state, and operational procedures

## Contributing

Contributions are welcome. Please review [CONTRIBUTING.md](CONTRIBUTING.md) and [ContributorAgreement.txt](ContributorAgreement.txt) before opening a pull request.

## License & Disclaimer

Copyright 2026 Igor Dsiaducki. MCPRAM is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

> **Independence & Trademark Disclaimer**: This project (`https://github.com/idsiaducki/sas-ram-mcp`) is an independent open-source integration built against publicly documented SAS Retrieval Agent Manager REST APIs. It is not officially affiliated with, endorsed by, or supported by SAS Institute Inc., and does not claim ownership of SAS products, SAS-authored OpenAPI specifications, or third-party libraries. `SAS`, `SAS Viya`, `SASLogon`, and `SAS Retrieval Agent Manager` are trademarks or registered trademarks of SAS Institute Inc.

## Known Limitations

- **`ram_get_query_result` excluded from v1.0**: Proposed MCPRAM convenience helper over `GET /query` (`operationId: getQueries`), not a SAS RAM `operationId`. Excluded (`BLOCKED_PENDING_LIVE_VALIDATION`) because the upstream filter grammar is undocumented and has not been independently observed.
- **Single-replica persistent OAuth state**: `oauth-proxy` persistence uses a single-replica (`replicas: 1`, `strategy: Recreate`) encrypted `FileTreeStore` on a `ReadWriteOnce` PVC. Multi-replica active/active shared storage (for example, Redis) is out of scope for v1.0.
- **OpenShift live validation pending**: Generic Kubernetes manifests are UID/GID/`fsGroup`-neutral and require no permissive SCC by design, but live OpenShift validation has not yet been performed.
- **VS Code native CIMD egress prerequisite**: Native CIMD requires outbound HTTPS from the `sas-ram-mcp` pod to the client metadata host; strict egress-blocked environments must permit that host or use a local bridge.
- **`DESTRUCTIVE` operations excluded**: `deleteTag`, `deleteSource`, and `deleteSourceFile` are not shipped in v1.0.
