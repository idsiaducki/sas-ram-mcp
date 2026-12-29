# Remote OAuth Registration & Protocol Contract

This document defines the OAuth 2.0 / OIDC contract and SASLogon client registration requirements for deploying `sas-ram-mcp` in remote **Streamable HTTP** mode (`--transport streamable-http`) against a SAS Viya environment.

> **Security Rule**: Never disable TLS verification (`curl -k`, `verify=False`, or `SAS_RAM_VERIFY_SSL=false` are strictly prohibited). Never commit real hostnames, admin bearer tokens, client secrets, or MCP signing keys to source control.

---

## 1. Prerequisites

- Target SAS Viya HTTPS origin (`https://<SAS_VIYA_HOST>`) reachable over verified TLS using the system or enterprise CA trust store.
- Dedicated public HTTPS resource URL for MCPRAM: `https://<SAS_VIYA_HOST>/sas-ram-mcp` (path-scoped to avoid colliding with root OAuth or `/mcp` routes on shared hosts).
- SAS Viya administrator privileges for one-time SASLogon OAuth client registration.
- Kubernetes `Secret` (or equivalent secret manager) for `SAS_RAM_MCP_JWT_SIGNING_KEY` outside source control.

---

## 2. Read-Only SASLogon OIDC Discovery Verification

Retrieve the authoritative OIDC discovery document over verified TLS (unauthenticated, no cookies):

```bash
curl --fail --silent --show-error \
  https://<SAS_VIYA_HOST>/SASLogon/.well-known/openid-configuration | jq '{
    issuer,
    authorization_endpoint,
    token_endpoint,
    jwks_uri,
    code_challenge_methods_supported,
    token_endpoint_auth_methods_supported,
    scopes_supported,
    response_types_supported,
    grant_types_supported,
    id_token_signing_alg_values_supported
  }'
```

Configure exact discovered values explicitly — remote CLI startup (`sas-ram-mcp --transport streamable-http`) requires both `SAS_RAM_MCP_TOKEN_ISSUER` and `SAS_RAM_MCP_JWKS_URI` to be set explicitly (they are **not** auto-fetched at CLI startup and must never be inferred or derived):

| Discovery Field | Usage in `sas-ram-mcp` |
| --- | --- |
| `issuer` | Set verbatim as `SAS_RAM_MCP_TOKEN_ISSUER` (exact-match JWT `iss` verification; never derived from `token_endpoint`) |
| `jwks_uri` | Set as `SAS_RAM_MCP_JWKS_URI` (HTTPS JWKS endpoint for `RS256` verification) |
| `authorization_endpoint` | Upstream OAuth authorization URL used by FastMCP `OAuthProxy` |
| `token_endpoint` | Upstream OAuth token URL used by FastMCP `OAuthProxy` |
| `code_challenge_methods_supported` | Must include `"S256"` for PKCE |
| `token_endpoint_auth_methods_supported` | SASLogon typically advertises `["client_secret_basic", "client_secret_post", "private_key_jwt"]`; `allowpublic: true` enables public/PKCE clients without a client secret |
| `id_token_signing_alg_values_supported` | Must include `"RS256"` (`sas-ram-mcp` restricts JWT verification to `RS256`) |
| `scopes_supported` | Confirms `"openid"` |

---

## 3. Metadata & Path-Scoped OAuth Endpoints

When deployed under `/sas-ram-mcp` in `oauth-proxy` mode:

- **Protected Resource URL (`SAS_RAM_MCP_BASE_URL`)**: `https://<SAS_VIYA_HOST>/sas-ram-mcp` (`SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp`, no path rewrite). When `SAS_RAM_MCP_BASE_URL` already ends with `SAS_RAM_MCP_HTTP_PATH`, MCPRAM preserves that exact path without duplicating `/sas-ram-mcp` in Protected Resource Metadata and constructs the callback URI as `<SAS_RAM_MCP_BASE_URL>/auth/callback`. For origin-only `SAS_RAM_MCP_BASE_URL` values, the resource URL is `<SAS_RAM_MCP_BASE_URL><SAS_RAM_MCP_HTTP_PATH>`.
- **RFC 9728 Protected-Resource Metadata**: `/.well-known/oauth-protected-resource/sas-ram-mcp` (no rewrite; `authorization_servers[0] == AS.issuer == https://<SAS_VIYA_HOST>/sas-ram-mcp`).
- **RFC 8414 Authorization-Server Metadata**: `/.well-known/oauth-authorization-server/sas-ram-mcp` (rewritten by ingress to `/.well-known/oauth-authorization-server`).
- **Path-Scoped OAuth Endpoints** (rewritten by ingress to FastMCP `OAuthProxy` internal paths):
  - `/sas-ram-mcp/authorize` -> `/authorize`
  - `/sas-ram-mcp/token` -> `/token`
  - `/sas-ram-mcp/register` -> `/register` (RFC 7591 Dynamic Client Registration)
  - `/sas-ram-mcp/consent` -> `/consent`
  - `/sas-ram-mcp/auth/callback` -> `/auth/callback` (SASLogon HTTPS `redirect_uri`)

See [`deploy/kubernetes/overlays/oauth-proxy/README.md`](../deploy/kubernetes/overlays/oauth-proxy/README.md) for ingress rewrite rules and timeout settings. If a target MCP client does not support RFC 8414 §3 path-inserted discovery, deploy `sas-ram-mcp` on a dedicated hostname.

---

## 4. Public SASLogon OAuth Client Contract

This contract is unit-tested, contract-tested, and live-validated against SASLogon using stock FastMCP `OAuthProxy` (`allowpublic: true`, PKCE `S256`, no SASLogon `client_secret`):

| Field | Value | Notes |
| --- | --- | --- |
| `client_id` | `"sas-ram-mcp"` | Matches `SAS_RAM_MCP_OAUTH_CLIENT_ID` |
| `scope` | `["openid"]` | Minimum required scope |
| `authorized_grant_types` | `["authorization_code", "refresh_token"]` | No `password` or `client_credentials` grants |
| `redirect_uri` | `["https://<SAS_VIYA_HOST>/sas-ram-mcp/auth/callback"]` | HTTPS callback only; never register `localhost` callbacks in SASLogon (local bridges register ephemeral `localhost` callbacks via DCR inside MCPRAM's `OAuthProxy`) |
| `autoapprove` | `true` | FastMCP consent screen provides the user approval boundary |
| `allowpublic` | `true` | Enables public/PKCE token exchange without a client secret |
| `access_token_validity` | `36000` | Adjust per environment policy |
| `client_secret` | *(omitted)* | Public client; no SASLogon client secret |

### Token Endpoint Auth Method (`SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD`)

MCPRAM restricts `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD` to two public-client values with **no silent fallback**:

- `none` *(default, live-validated)*: Sends `client_id` in the POST form body with no `Authorization: Basic` header and no `client_secret`.
- `client_secret_basic` *(controlled fallback)*: Sends HTTP Basic with an empty secret (`base64("sas-ram-mcp:")`); no real client secret is created, stored, or logged.

### Registration Payload

```json
{
  "client_id": "sas-ram-mcp",
  "scope": ["openid"],
  "authorized_grant_types": ["authorization_code", "refresh_token"],
  "redirect_uri": ["https://<SAS_VIYA_HOST>/sas-ram-mcp/auth/callback"],
  "autoapprove": true,
  "allowpublic": true,
  "access_token_validity": 36000
}
```

### First-Create-Only Registration Procedure

1. **Obtain an admin token safely**: Authenticate interactively over verified TLS (never `curl -k`) without printing tokens.
2. **Pre-check (`GET`)**: Call `GET https://<SAS_VIYA_HOST>/SASLogon/oauth/clients/sas-ram-mcp`.
   - If HTTP `200`, stop and inspect the existing client definition; never delete and recreate an existing production client automatically.
   - If HTTP `404`, proceed to step 3.
3. **Create (`POST`)**: `POST https://<SAS_VIYA_HOST>/SASLogon/oauth/clients` with the payload above (replacing `<SAS_VIYA_HOST>` with the target host).
4. **Verify (`GET`)**: Call `GET https://<SAS_VIYA_HOST>/SASLogon/oauth/clients/sas-ram-mcp` and confirm every field matches the contract above.

---

## 5. DCR, CIMD & Redirect URI Rules

- **RFC 7591 Dynamic Client Registration (DCR)**: Clients such as pinned `mcp-remote@0.17.1` register dynamically against `/sas-ram-mcp/register` and bind their local callback URI inside MCPRAM's `OAuthProxy`. SASLogon's redirect URI allowlist stays restricted to `https://<SAS_VIYA_HOST>/sas-ram-mcp/auth/callback`.
- **OAuth Client ID Metadata Documents (CIMD)**: Clients such as Visual Studio Code present an HTTPS URL `client_id`. FastMCP fetches and validates the metadata document with built-in SSRF protections and caches CIMD client metadata in memory. Deployments with strict egress policies must allow outbound HTTPS to the client metadata host or instruct users to use a local bridge.

---

## 6. Token Boundary, Signing Key & Persistent State

- **JWT / reference-token boundary**: In `oauth-proxy` mode, FastMCP issues signed MCP reference tokens to MCP clients and maps them internally to the user's upstream SASLogon access token. Only the upstream SASLogon access token is forwarded to SAS RAM via request-scoped `RequestBearerAuthProvider` over a cookie-free HTTP pool; FastMCP's reference JWT is **never** sent to SAS RAM.
- **MCP server signing key (`SAS_RAM_MCP_JWT_SIGNING_KEY`)**: A server-only secret (minimum `32` characters; generate with `secrets.token_urlsafe(48)`) used exclusively by FastMCP `OAuthProxy` to sign MCP reference tokens and derive Fernet encryption keys for persistent state. It is **not** a SASLogon `client_secret` and must be stored only in a Kubernetes `Secret` (never in a `ConfigMap`, `.env.example`, Git, or logs):
  ```bash
  python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
  ```
- **Persistent state & key rotation**: Mounting a `ReadWriteOnce` PVC at `/var/lib/sas-ram-mcp` (`FASTMCP_HOME=/var/lib/sas-ram-mcp`, `replicas: 1`, `strategy: Recreate`) persists Fernet-encrypted `FileTreeStore` records across pod restarts (live-validated). Rotating `SAS_RAM_MCP_JWT_SIGNING_KEY` fails closed and invalidates prior encrypted state; clients simply re-authenticate.
- **Bounded DCR registration TTL**: `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` / 30 days, range `3600..31536000`) bounds dynamically registered client lifetimes in `oauth-proxy` mode (live-validated; legacy pre-TTL client migration is unit-tested). Active clients renew automatically on each successful token exchange or refresh, abandoned registrations expire and are culled by FastMCP, and CIMD clients are unaffected.
- **Migration / cache implications**: Moving from ephemeral storage (`emptyDir`) to a persistent PVC—or rotating `SAS_RAM_MCP_JWT_SIGNING_KEY`—causes one re-authentication. If `mcp-remote` reports `"Client Not Registered"`, clear `~/.mcp-auth` and reconnect.

---

## 7. Remote Mode Selection (`oauth-proxy` vs `resource-server`)

- **`SAS_RAM_MCP_AUTH_MODE=oauth-proxy` (recommended for SAS Viya / SASLogon)**: Bridges RFC 8414 + DCR + CIMD for SASLogon using the public client contract above and `SAS_RAM_MCP_JWT_SIGNING_KEY`.
- **`SAS_RAM_MCP_AUTH_MODE=resource-server` (for RFC 8414 + DCR-compliant Authorization Servers)**: Not recommended for SASLogon because SASLogon does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`. Requires no `SAS_RAM_MCP_JWT_SIGNING_KEY` and no callback route, verifying `RS256` JWKS signature, exact `iss`, `exp`, `nbf`, and `sub`. `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` is optional (when unset, `resource-server` runs in issuer-trust compatibility mode), but recommended for strict client identity allowlisting in hardened deployments.

---

## 8. Configuration vs Secret Separation

- **Non-secret (`ConfigMap`)**: `SAS_RAM_BASE_URL`, `SAS_RAM_VERIFY_SSL=true`, `SAS_RAM_REQUEST_TIMEOUT=30`, `SAS_RAM_QUERY_TIMEOUT=120`, `SAS_RAM_MCP_ENABLE_WRITE=false`, `SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false`, `SAS_RAM_MCP_HOST=0.0.0.0`, `SAS_RAM_MCP_PORT=8000`, `SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp`, `SAS_RAM_MCP_BASE_URL=https://<SAS_VIYA_HOST>/sas-ram-mcp`, `SAS_RAM_MCP_AUTH_MODE=oauth-proxy`, `SAS_RAM_MCP_OAUTH_CLIENT_ID=sas-ram-mcp`, `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none`, `SAS_RAM_MCP_TOKEN_ISSUER`, `SAS_RAM_MCP_JWKS_URI`, `SAS_RAM_MCP_ALLOW_RAW_BEARER=false`, `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS=2592000`.
- **Secret (`Secret`)**: `SAS_RAM_MCP_JWT_SIGNING_KEY` only.
- **Excluded**: `SAS_RAM_ACCESS_TOKEN`, local credential caches, SAS CLI credentials, and any SASLogon `client_secret`.
