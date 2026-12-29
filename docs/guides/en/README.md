# MCPRAM Installation & Implementation Guide

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-en-home`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-29

This guide walks you from zero prior MCPRAM knowledge to a working, validated connection between an MCP (Model Context Protocol) client and **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

## Choose Your Journey

MCPRAM supports two distinct operating journeys. Pick the one that matches your role.

### Journey A — Workstation User (Local `stdio`)

Choose this path if you want to run MCPRAM on your own laptop or workstation for your own SAS Viya account:

1. [01 — Installation](01-installation.md): install Python, clone the repository, create a virtual environment, and verify `sas-ram-mcp`.
2. [02 — Local `stdio` Setup](02-local-stdio.md): configure `SAS_RAM_BASE_URL`, sign in to SAS Viya, and start MCPRAM locally.
3. [03 — Google Antigravity Setup](03-antigravity.md): connect Google Antigravity to your local MCPRAM server and verify `ram_status` and the 16 default tools.

### Journey B — Platform Administrator (Shared Remote Streamable HTTP)

Choose this path if you deploy MCPRAM as a shared HTTPS service in Kubernetes for multiple users:

1. [01 — Installation](01-installation.md): review prerequisites and obtain the repository.
2. [04 — Remote Streamable HTTP Architecture](04-remote-http.md): understand `oauth-proxy` vs `resource-server`, SASLogon registration, PKCE, DCR, CIMD, persistent OAuth state, and the browser landing page.
3. [05 — Kubernetes Deployment](05-kubernetes.md): build or select an immutable container image, configure ConfigMap, Secret, PVC, Deployment, Service, Ingress/HTTPProxy, and NetworkPolicy, then validate and plan rollback.
4. [03 — Google Antigravity Setup](03-antigravity.md) (Option B) and [06 — Visual Studio Code Setup](06-vscode.md): connect remote MCP clients and verify `ram_status`.

### Quick Decision Tree

- **I want MCPRAM on my workstation** -> [01-installation.md](01-installation.md) -> [02-local-stdio.md](02-local-stdio.md) -> [03-antigravity.md](03-antigravity.md)
- **I operate shared MCPRAM remotely** -> [01-installation.md](01-installation.md) (prerequisites) -> [04-remote-http.md](04-remote-http.md) -> [05-kubernetes.md](05-kubernetes.md) -> [03-antigravity.md](03-antigravity.md) / [06-vscode.md](06-vscode.md)
- **Something failed or looks wrong** -> [07-troubleshooting.md](07-troubleshooting.md)

## Placeholder Convention

Throughout these guides, angle-bracket tokens represent values you must replace with your own environment values. Literal commands and configuration keys are shown in backticks or code blocks without angle brackets.

| Placeholder | Meaning | Example Value (Example Only) |
| --- | --- | --- |
| `<MCPRAM_REPOSITORY_URL>` | Git clone URL provided by your team or distribution channel | `https://git.example.com/org/mcpram.git` |
| `<VIYA_URL>` | Base HTTPS origin of your SAS Viya environment | `https://viya.example.com` |
| `<SAS_RAM_BASE_URL>` | Full SAS RAM API v1 base URL | `https://viya.example.com/SASRetrievalAgentManager/api/v1` |
| `<MCPRAM_HOST>` | Public HTTPS hostname serving remote MCPRAM | `mcp.example.com` |
| `<MCPRAM_URL>` | Full public HTTPS MCP protocol endpoint URL | `https://mcp.example.com/sas-ram-mcp` |
| `<NAMESPACE>` | Target Kubernetes namespace approved by your cluster administrator | `sas-ram-mcp` |
| `<STORAGE_CLASS>` | Administrator-approved RWO filesystem StorageClass | `standard-rwo` |
| `<IMAGE_DIGEST>` | Immutable container image reference pinned by SHA-256 digest | `registry.example.com/mcpram/sas-ram-mcp@sha256:0000...` |
| `<CLIENT_METADATA_HOST>` | External HTTPS host serving an OAuth CIMD document (for example, VS Code) | `vscode.example.com` |

> **Note**: `https://viya.example.com` and `https://mcp.example.com` are public documentation examples only. Always substitute your real verified HTTPS URLs when running commands.

## Understanding `/ram-mcp` vs the MCP Protocol Endpoint

Remote HTTP deployments have two separate URLs with different purposes:

- **MCP protocol endpoint** (configurable via `SAS_RAM_MCP_HTTP_PATH`, default `/mcp`; validated shared-host example: `https://mcp.example.com/sas-ram-mcp`): this is the URL you put into your MCP client configuration. The `/sas-ram-mcp` path is a validated shared-host convention, not mandatory in every deployment—you can configure another path if your ingress design requires one.
- **Browser landing page** (fixed at `/ram-mcp`, example: `https://mcp.example.com/ram-mcp`): a JavaScript-free static HTML information page for human users. It is enabled by default (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`; set `false` to opt out) and is **never** an MCP protocol endpoint.

## Current v1.0 Product Surface

- **Default tools**: `16` read-only and query tools (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- **Opt-in `WRITE` tools**: `5` additional tools (`21` total when `SAS_RAM_MCP_ENABLE_WRITE=true`).
- **`DESTRUCTIVE` tools**: `0` shipped in v1.0.
- **Excluded helper**: `ram_get_query_result` is excluded from v1.0 (`BLOCKED_PENDING_LIVE_VALIDATION`).

## Related Reference Documentation

- [Local `stdio` Quickstart](../../quickstart/01-local-stdio.md) and [Kubernetes Streamable HTTP Quickstart](../../quickstart/02-kubernetes-streamable-http.md) — one-page copy-ready setup recipes
- [COMPATIBILITY.md](../../../COMPATIBILITY.md) — evidence-backed compatibility matrix across clients, transports, and Kubernetes platforms
- [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md) — detailed technical troubleshooting reference
- [SECURITY.md](../../../SECURITY.md) — vulnerability reporting policy
- [docs/threat-model.md](../../threat-model.md) — threat model, security controls, and residual risks
- [spec/README.md](../../../spec/README.md) — official SAS RAM API v1 OpenAPI source, SAS Viya `2026.11` contract baseline, and SHA-256 verification
