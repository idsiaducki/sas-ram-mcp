# 04 — Remote Streamable HTTP Architecture

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-04-remote-http`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-29

This guide explains how MCPRAM works as a shared remote HTTPS service so a platform administrator understands every component before deploying to Kubernetes in [05 — Kubernetes Deployment](05-kubernetes.md).

## 1. Architecture Overview

MCPRAM supports two transports:

- **Local `stdio`**: runs on one user's workstation as a subprocess and reads local cached credentials (`~/.sas-ram-mcp/credentials.json` or `~/.sas/credentials.json`).
- **Remote Streamable HTTP** (`--transport streamable-http`): runs as a shared network service (typically in Kubernetes) behind a TLS-terminating ingress or gateway.

In remote Streamable HTTP mode:

- Every caller authenticates individually via OAuth 2.1 over verified HTTPS.
- MCPRAM creates a per-request SAS RAM client carrying only that caller's verified upstream bearer token over a cookie-free HTTP pool.
- Remote mode **never** falls back to `SAS_RAM_ACCESS_TOKEN` or local credential cache files.

## 2. Public MCPRAM URL

`SAS_RAM_MCP_BASE_URL` is the public HTTPS URL that MCP clients reach through your ingress or reverse proxy.

- Example (documentation example only): `https://mcp.example.com/sas-ram-mcp`
- Placeholder: `<MCPRAM_URL>`

MCPRAM uses `SAS_RAM_MCP_BASE_URL` to construct OAuth metadata, callback URLs, and (if enabled) landing-page URLs. It ignores untrusted `Host` and `X-Forwarded-*` headers.

## 3. MCP Path

`SAS_RAM_MCP_HTTP_PATH` controls the HTTP path where MCPRAM serves the Streamable HTTP MCP protocol:

- Product default: `/mcp`
- Validated shared-host example: `/sas-ram-mcp` (for example, `https://mcp.example.com/sas-ram-mcp`)

On shared SAS Viya hosts, `/mcp` is often already used by another MCP service. Setting `SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp` avoids collisions. The path is configurable; `/sas-ram-mcp` is a validated convention, not mandatory in every deployment.

## 4. Authentication Modes

Remote Streamable HTTP supports two authentication modes configured by `SAS_RAM_MCP_AUTH_MODE`:

| Mode | Recommended For | How It Works |
| --- | --- | --- |
| **`oauth-proxy`** | **SAS Viya / SASLogon (recommended)** | Runs stock FastMCP `OAuthProxy` to provide RFC 8414 metadata, RFC 7591 Dynamic Client Registration (DCR), and OAuth Client ID Metadata Documents (CIMD) in front of SASLogon. Forwards only the upstream SASLogon access token to SAS RAM (never FastMCP's reference JWT). |
| **`resource-server`** | RFC 8414 + DCR-compliant Authorization Servers | Publishes RFC 9728 Protected Resource Metadata and verifies `RS256` JWTs directly via JWKS without a signing key or PVC. |

**Why `oauth-proxy` is recommended for SASLogon**: SASLogon does not publish RFC 8414 Authorization Server metadata at the path MCP clients expect and does not expose a `registration_endpoint` for DCR. `oauth-proxy` bridges that gap cleanly while keeping SASLogon's OAuth client configuration minimal.

## 5. SASLogon Requirements

Before deploying in `oauth-proxy` mode, retrieve your SAS Viya environment's authoritative OIDC discovery document over verified HTTPS:

```bash
curl --fail --silent --show-error \
  "<VIYA_URL>/SASLogon/.well-known/openid-configuration" | jq '{
    issuer,
    authorization_endpoint,
    token_endpoint,
    jwks_uri,
    code_challenge_methods_supported,
    id_token_signing_alg_values_supported,
    scopes_supported
  }'
```

**Expected result**:

- `issuer`: exact string to copy verbatim into `SAS_RAM_MCP_TOKEN_ISSUER` (never guess or derive it from `token_endpoint`).
- `jwks_uri`: exact HTTPS URL to copy into `SAS_RAM_MCP_JWKS_URI`.
- `code_challenge_methods_supported`: includes `"S256"`.
- `id_token_signing_alg_values_supported`: includes `"RS256"`.
- `scopes_supported`: includes `"openid"`.

**If this fails**:

- Confirm `<VIYA_URL>` is reachable over HTTPS with a trusted certificate. Never disable TLS certificate verification.

## 6. Public OAuth Client

In `oauth-proxy` mode, register one **public** OAuth client in SASLogon (no SASLogon `client_secret` is created or stored):

```json
{
  "client_id": "sas-ram-mcp",
  "scope": ["openid"],
  "authorized_grant_types": ["authorization_code", "refresh_token"],
  "redirect_uri": ["https://mcp.example.com/sas-ram-mcp/auth/callback"],
  "autoapprove": true,
  "allowpublic": true,
  "access_token_validity": 36000
}
```

Replace `https://mcp.example.com/sas-ram-mcp/auth/callback` (example URL) with `<MCPRAM_URL>/auth/callback`.

Key rules:

- Register **only** `<MCPRAM_URL>/auth/callback` on the SASLogon client.
- **Never** register `http://localhost` redirect URIs in SASLogon.
- Use `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none` (validated live default).
- Check `GET <VIYA_URL>/SASLogon/oauth/clients/sas-ram-mcp` before creating; never overwrite an existing production client blindly.

For the full registration procedure, see [docs/remote-oauth-registration.md](../../remote-oauth-registration.md).

## 7. PKCE `S256`

**PKCE** (Proof Key for Code Exchange) protects the OAuth Authorization Code flow against code interception without requiring a client secret. MCPRAM requires the `S256` challenge method on both the client-to-`OAuthProxy` leg and the `OAuthProxy`-to-SASLogon leg.

## 8. DCR (Dynamic Client Registration)

**DCR** (RFC 7591 Dynamic Client Registration) lets an MCP client or bridge (such as `mcp-remote@0.17.1`) register itself dynamically against MCPRAM's `/sas-ram-mcp/register` endpoint and bind its ephemeral local callback (`http://localhost:<port>/oauth/callback`) inside MCPRAM's `OAuthProxy`.

- Dynamic registrations are bounded by `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` seconds / 30 days, allowed range `3600..31536000`).
- Active clients renew automatically on each successful token exchange or refresh.
- Idle registrations expire and are removed automatically.

## 9. CIMD (OAuth Client ID Metadata Documents)

**CIMD** (OAuth Client ID Metadata Documents) is an alternative to DCR used by clients such as native Visual Studio Code remote MCP. Instead of calling `/register`, the client sends an HTTPS URL as its `client_id`.

- FastMCP fetches and validates that HTTPS metadata document using built-in SSRF (Server-Side Request Forgery) protections.
- **Prerequisite**: the MCPRAM server must have outbound HTTPS egress to `<CLIENT_METADATA_HOST>`. If your firewall or `NetworkPolicy` blocks that host, native CIMD cannot complete (see [06 — Visual Studio Code Setup](06-vscode.md)).

## 10. Persistent OAuth State

In `oauth-proxy` mode, FastMCP stores encrypted DCR registrations and upstream token mappings in a `FileTreeStore` under `FASTMCP_HOME` (`/var/lib/sas-ram-mcp`), encrypted with a key derived from `SAS_RAM_MCP_JWT_SIGNING_KEY`.

- **Single-replica boundary**: MCPRAM v1.0 uses `replicas: 1`, `strategy: Recreate`, and a `ReadWriteOnce` (**RWO**) **PVC** (PersistentVolumeClaim) so only one pod writes to the state directory at a time.
- **Signing key separation**: `SAS_RAM_MCP_JWT_SIGNING_KEY` (`>=32` random characters) is stored only in a Kubernetes `Secret`, never in a `ConfigMap` or Git. It is **not** a SASLogon `client_secret`.
- **Key rotation or state reset**: rotating `SAS_RAM_MCP_JWT_SIGNING_KEY` or clearing the PVC invalidates prior encrypted state; clients will need to clear cached registration state (for example, `~/.mcp-auth`) and sign in once.
- **No backups on OAuth PVC**: do not enable automated backups or snapshots on the OAuth state PVC.

## 11. TLS

- Keep `SAS_RAM_VERIFY_SSL=true` at all times in production.
- Never disable certificate verification in MCPRAM, `curl`, `wget`, or your ingress controller.
- If SAS Viya uses a private or enterprise CA, mount the PEM trust bundle read-only into the container and set `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt`.
- Terminate client-facing HTTPS at your ingress or reverse proxy with a valid certificate matching `<MCPRAM_HOST>`.

## 12. Required Configuration

Minimum environment variables for remote `oauth-proxy` mode (non-secret values belong in `ConfigMap`; `SAS_RAM_MCP_JWT_SIGNING_KEY` belongs only in `Secret`):

| Variable | Example Value | Store In |
| --- | --- | --- |
| `SAS_RAM_BASE_URL` | `https://viya.example.com/SASRetrievalAgentManager/api/v1` | `ConfigMap` |
| `SAS_RAM_VERIFY_SSL` | `true` | `ConfigMap` |
| `SAS_RAM_MCP_HOST` | `0.0.0.0` | `ConfigMap` |
| `SAS_RAM_MCP_PORT` | `8000` | `ConfigMap` |
| `SAS_RAM_MCP_HTTP_PATH` | `/sas-ram-mcp` | `ConfigMap` |
| `SAS_RAM_MCP_BASE_URL` | `https://mcp.example.com/sas-ram-mcp` | `ConfigMap` |
| `SAS_RAM_MCP_AUTH_MODE` | `oauth-proxy` | `ConfigMap` |
| `SAS_RAM_MCP_OAUTH_CLIENT_ID` | `sas-ram-mcp` | `ConfigMap` |
| `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD` | `none` | `ConfigMap` |
| `SAS_RAM_MCP_TOKEN_ISSUER` | `<exact issuer from SASLogon discovery>` | `ConfigMap` |
| `SAS_RAM_MCP_JWKS_URI` | `https://viya.example.com/SASLogon/token_keys` | `ConfigMap` |
| `SAS_RAM_MCP_ENABLE_WRITE` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_ENABLE_DESTRUCTIVE` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_ALLOW_RAW_BEARER` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_LANDING_PAGE_ENABLED` | `true` | `ConfigMap` |
| `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` | `2592000` | `ConfigMap` |
| `SAS_RAM_MCP_JWT_SIGNING_KEY` | `<random 32+ byte secret>` | `Secret` |

Example local verification command (for development only; do not run with production secrets on a shell command line):

```bash
.venv/bin/sas-ram-mcp --transport streamable-http --host 127.0.0.1 --port 8000 --path /sas-ram-mcp
```

## 13. Browser Landing Page (`/ram-mcp`)

MCPRAM includes an optional, JavaScript-free static HTML browser landing page at the fixed path `/ram-mcp` (example: `https://mcp.example.com/ram-mcp`).

- **Product default**: `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true` (set `SAS_RAM_MCP_LANDING_PAGE_ENABLED=false` to opt out and return HTTP `404`).
- **Restart required**: changing `SAS_RAM_MCP_LANDING_PAGE_ENABLED` requires restarting or rolling out the MCPRAM pod.
- **Strictly separate from MCP protocol**: `/ram-mcp` is for human browsers only. It is **never** the MCP protocol endpoint (the protocol endpoint stays at `SAS_RAM_MCP_HTTP_PATH`, such as `/sas-ram-mcp`).
- **What it displays when enabled**:
  - Configured MCP protocol endpoint URL
  - Authentication mode (`oauth-proxy` or `resource-server`)
  - Active tool count (`16` default or `21` when `WRITE` is enabled)
  - `WRITE` gate state (`disabled` or `enabled`)
  - Client compatibility quick notes
- **What it does NOT verify**: `/ram-mcp` serves static metadata only and performs zero SAS RAM calls. Seeing `/ram-mcp` load does **not** prove SASLogon OAuth or SAS RAM connectivity is working—always validate functional connectivity with `ram_status` from an MCP client.

## 14. Validation

After deploying remote HTTP (in [05 — Kubernetes Deployment](05-kubernetes.md)), validate in this order:

1. Internal health probes (`/health/live` and `/health/ready`) return HTTP `200`.
2. Protected Resource Metadata (`/.well-known/oauth-protected-resource/sas-ram-mcp`) returns HTTP `200`.
3. In `oauth-proxy` mode, Authorization Server Metadata (`/.well-known/oauth-authorization-server/sas-ram-mcp`) returns HTTP `200` with matching `issuer`.
4. Unauthenticated `POST` to `/sas-ram-mcp` returns HTTP `401` with a `WWW-Authenticate` header.
5. If enabled, `GET /ram-mcp` returns HTTP `200` HTML showing the expected endpoint and tool count.
6. An authenticated MCP client runs `ram_status` (`Status: ok`, `API version: 1`) and sees `16` default tools.

Kubernetes `READY 1/1` confirms container health only and does not verify upstream SASLogon OAuth client registration (`sas-ram-mcp`); for automated installer verification (`scripts/install_k8s.py`, `SASLOGON_CLIENT_VERIFICATION`), see [docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md).

## 15. Known Boundaries

- **Single-replica `oauth-proxy` state**: `replicas: 1` and `strategy: Recreate` on an RWO PVC are required in v1.0. Multi-replica active/active shared storage (such as Redis) is out of scope for v1.0.
- **`WRITE` disabled by default**: keep `SAS_RAM_MCP_ENABLE_WRITE=false` unless an explicit operational need requires the 5 opt-in `WRITE` tools (`21` total). `DESTRUCTIVE` tools are not shipped (`0` exposed).
- **Google Antigravity remote**: use pinned `mcp-remote@0.17.1`; native `serverUrl` OAuth is not supported with the validated SASLogon/DCR architecture.
- **VS Code native CIMD**: `LIVE-VALIDATED-CONDITIONAL`, requiring outbound HTTPS egress to `<CLIENT_METADATA_HOST>`.
- **OpenShift**: `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING`.
- **`ram_get_query_result`**: excluded from v1.0 (`BLOCKED_PENDING_LIVE_VALIDATION`).

Next step: continue to [05 — Kubernetes Deployment](05-kubernetes.md).
