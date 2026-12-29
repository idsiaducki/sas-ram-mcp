# Troubleshooting Guide

This guide covers common authentication, client, deployment, and runtime issues when running `sas-ram-mcp`.

## 1. Before You Start

Before investigating or reporting an issue, collect the following non-sensitive context:

- `sas-ram-mcp` version (`sas-ram-mcp --version`)
- Transport (`stdio` or `streamable-http`)
- MCP client name and version (and whether a bridge such as `mcp-remote` is used)
- Remote authentication mode (`oauth-proxy` or `resource-server`), if applicable

**Never** paste access tokens, refresh tokens, `Authorization` headers, cookies, authorization codes, PKCE verifiers, `SAS_RAM_MCP_JWT_SIGNING_KEY`, or sensitive prompts/answers into logs, tickets, or issue comments.

## 2. Unauthorized During `initialize`

**Symptom**: The MCP client receives HTTP `401 Unauthorized` when sending `initialize` (for example, `Error: calling initialize: sending initialize: Unauthorized`).

**Common causes** (not every `401` has the same root cause):

1. **Missing OAuth / DCR handshake**: The client fetched Protected Resource Metadata (`/.well-known/oauth-protected-resource<mcp-path>`) and Authorization Server metadata, but did not complete RFC 7591 Dynamic Client Registration (DCR) or interactive OAuth sign-in. Native transports that do not implement DCR require a DCR-capable bridge (such as a pinned `mcp-remote` release) or a CIMD-capable client.
2. **Token rejection**: The client sent a bearer token that failed signature, issuer (`SAS_RAM_MCP_TOKEN_ISSUER`), expiry, or `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` validation (or failed upstream SAS RAM verification).

**What to check**:

- Verify `https://<host>/.well-known/oauth-protected-resource<mcp-path>` returns HTTP `200` and points to the expected authorization server.
- In `oauth-proxy` mode, verify `https://<host>/.well-known/oauth-authorization-server<mcp-path>` returns HTTP `200` with matching `issuer`.
- Check server logs for allowlist rejections or expired-token errors (never log raw tokens).

## 3. DCR / Client Cache Mismatch

**Symptom**: Authorization or token refresh fails with HTTP `400` or `401 invalid_client` after a server change.

**Why it happens**: In `oauth-proxy` mode, both the MCP client and the server store the dynamically registered OAuth `client_id`. They drift out of sync when:

- Server OAuth state is wiped or migrated between ephemeral storage and a persistent volume;
- `SAS_RAM_MCP_JWT_SIGNING_KEY` is rotated (rendering prior encrypted state unreadable by design); or
- An idle DCR registration exceeds `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` seconds / 30 days) and is reaped.

**Resolution**: Clear the MCP client's cached OAuth registration and reconnect to trigger a fresh DCR registration and login.

## 4. `Client Not Registered`

**Symptom**: The client or browser reports `"Client Not Registered"` during sign-in or reconnect.

**Cause**: The client is presenting a cached DCR `client_id` that no longer exists in the server's OAuth state store.

**Resolution**: Reset the affected MCP client's local OAuth cache so it performs a new `POST /register` request and interactive login. For `mcp-remote` users, follow Section 5 below.

## 5. `mcp-remote` Cache Reset

If you connect through `mcp-remote` and encounter `"Client Not Registered"` or stale DCR state:

1. Close or disconnect the MCP client session using `mcp-remote`.
2. Remove the local `mcp-remote` authentication cache directory:
   ```bash
   rm -rf ~/.mcp-auth
   ```
3. Reconnect from your MCP client.

Clearing `~/.mcp-auth` forces a clean Dynamic Client Registration (`POST /register`) and interactive SASLogon sign-in.

## 6. OAuth Callback / Redirect Mismatch

**Symptom**: SASLogon rejects the authorization request with an invalid `redirect_uri` error, or the callback returns `404`.

**Distinguish the two callbacks**:

- **Upstream SASLogon callback**: Must match `<SAS_RAM_MCP_BASE_URL>/auth/callback` (for example, `https://<host><mcp-path>/auth/callback`). Register only this HTTPS callback URI on the SASLogon public OAuth client.
- **Local client callback**: Bridges such as `mcp-remote` register an ephemeral `http://localhost:<port>/oauth/callback` via DCR against `sas-ram-mcp`'s `OAuthProxy` — **never** register `localhost` callbacks in SASLogon.

**What to check**:

- Confirm `SAS_RAM_MCP_BASE_URL` matches the exact public HTTPS URL (for example, `https://mcp.example.invalid<mcp-path>`).
- Confirm your Ingress / reverse proxy rewrites `<mcp-path>/auth/callback` to `/auth/callback` on the `sas-ram-mcp` service.

## 6a. `"The application is not authorized to use SAS Logon Manager."`

**Symptom**: Browser OAuth sign-in displays `"The application is not authorized to use SAS Logon Manager."` even though Kubernetes reports `READY 1/1` and `/ram-mcp` or `.well-known` metadata endpoints return HTTP `200`.

**Cause**: Kubernetes `READY 1/1` validates container health only — it does **not** prove upstream SASLogon OAuth client registration. The upstream public SASLogon client `sas-ram-mcp` is missing (HTTP `404`) or does not match the required contract (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`, `redirect_uri: ["https://<VIYA_HOST>/sas-ram-mcp/auth/callback"]`).

> Keep the two OAuth layers distinct: **upstream SASLogon client registration** registers `sas-ram-mcp` in SASLogon once per Viya host, whereas **FastMCP downstream DCR / CIMD** handles individual MCP clients (such as `mcp-remote` or VS Code) against MCPRAM's `OAuthProxy`.

**Resolution** *(no manual SAS Environment Manager configuration required)*:

1. Run a read-only verification with an authorized `SAS_ADMIN_TOKEN`:
   ```bash
   export SAS_ADMIN_TOKEN="<EPHEMERAL_SAS_ADMIN_TOKEN>"
   python3 scripts/install_k8s.py
   ```
2. Check the reported `SASLOGON_CLIENT_VERIFICATION` state:
   - `VERIFIED`: Upstream client matches the contract and is preserved.
   - `SKIPPED`: `SAS_ADMIN_TOKEN` was absent; upstream client was not checked.
   - `MISSING`: Client does not exist in SASLogon (`HTTP 404`). Register it explicitly:
     ```bash
     python3 scripts/install_k8s.py --apply --register-oauth-client && unset SAS_ADMIN_TOKEN
     ```
   - `INVALID`: Existing client failed contract validation (the installer reports the exact mismatched property and never overwrites existing clients). Correct the client in SASLogon and re-run.
   - `REGISTERED`: Missing client was created and verified via a subsequent `GET`.
3. Immediately `unset SAS_ADMIN_TOKEN` after verification or registration, then reconnect your MCP client.

## 7. VS Code Native CIMD Fails

**Symptom**: Visual Studio Code native remote MCP fails during OAuth discovery or client metadata validation.

**Cause**: Native VS Code remote MCP uses OAuth Client ID Metadata Documents (CIMD). The `sas-ram-mcp` server must make an outbound HTTPS request to fetch the client metadata document (protected by FastMCP's built-in SSRF checks). Strict egress `NetworkPolicy` or firewall rules can block this outbound request.

**Resolution**:

- Either explicitly allow outbound HTTPS egress to the required client metadata host (using an FQDN egress policy if supported by your CNI); or
- Connect through a DCR-capable local bridge such as a pinned `mcp-remote` version instead of native CIMD.

## 8. Persistent OAuth Store Startup Failure

**Symptom**: In `oauth-proxy` mode with persistent storage configured (`FASTMCP_HOME=/var/lib/sas-ram-mcp`), the pod fails startup before accepting traffic.

**Cause**: `sas-ram-mcp` runs a fail-closed startup probe verifying that the persistent OAuth state directory is writable and free of symlink escapes.

**What to check**:

- Verify the `ReadWriteOnce` PersistentVolumeClaim is bound and mounted at `/var/lib/sas-ram-mcp`.
- Verify the runtime UID/GID has write access to the mounted volume. On platforms where CSI volumes mount root-owned without automatic group assignment, materialize an environment-specific `fsGroup` in your deployment overlay.
- Verify the mount path does not traverse symlinks outside the persistent root.
- Verify `SAS_RAM_MCP_JWT_SIGNING_KEY` is injected from a stable Kubernetes `Secret` (`>=32` characters) and does not change unintentionally across restarts.

## 9. Kubernetes RWO Volume `waiting for detach`

**Symptom**: During pod replacement or node rescheduling, Kubernetes events briefly report `waiting for detach` for the `ReadWriteOnce` OAuth state volume.

**Cause**: Persistent `oauth-proxy` deployments run with `replicas: 1` and `strategy: Recreate` so the previous pod terminates and releases the single-writer volume before the replacement pod mounts it.

**Resolution**: A brief detach/attach delay during pod moves is expected behavior for `ReadWriteOnce` block storage. Verify `replicas: 1` and `strategy.type: Recreate` remain intact and allow the volume controller to finish detaching before intervening.

## 10. Tool List Is Stale After Changing Risk Gates

**Symptom**: After changing `SAS_RAM_MCP_ENABLE_WRITE` in configuration, the MCP client still shows the old tool count (`16` tools instead of `21`, or `21` instead of `16`).

**Resolution**:

1. Restart or roll out the `sas-ram-mcp` process/pod so the updated environment variable takes effect.
2. Refresh or reconnect the MCP client session so it re-executes `tools/list`.
3. Confirm expected counts: `16` tools when `SAS_RAM_MCP_ENABLE_WRITE=false` (default), or `21` tools when `SAS_RAM_MCP_ENABLE_WRITE=true` (`0` `DESTRUCTIVE` tools in v1.0).

## 11. `WRITE` Calls and Retry Safety

**Symptom**: A `WRITE` tool call (`ram_create_tag`, `ram_tag_source_file`, `ram_untag_source_file`, `ram_upload_source_file`, or `ram_create_local_source`) fails with a timeout or transport error indicating the outcome is unknown.

**Behavior**: By design, `sas-ram-mcp` performs **zero automatic retries** on `WRITE` operations (and `POST /query`) to avoid duplicate mutations.

**Resolution**: Before retrying manually, verify current state using the corresponding read/list tool (for example, `ram_list_sources`, `ram_list_source_files`, or `ram_list_tags` with `<source-id>`).

## 12. Per-Client Tool Disabling

**Symptom**: A user disabled `WRITE` or observability tools in their IDE/client, yet another client can still invoke those tools.

**Explanation**: Client-side or IDE-side tool toggles are **local defense in depth only** and do not enforce server-wide policy. The authoritative security boundary is the server-side configuration gate (`SAS_RAM_MCP_ENABLE_WRITE=false` by default). Always close the server-side gate when write access is not required.

## 13. TLS / Certificate Failures

**Symptom**: Upstream requests to SASLogon or SAS RAM fail with TLS certificate verification errors.

**Resolution**:

- Keep `SAS_RAM_VERIFY_SSL=true` (the mandatory default; never disable certificate verification in production).
- For private or enterprise Certificate Authorities, provide the trusted CA PEM bundle via `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt` (mounted into the container in Kubernetes deployments).
- Confirm the certificate chain matches `<host>` in `SAS_RAM_BASE_URL` and `SAS_RAM_MCP_JWKS_URI`.

## 14. Browser Landing Page (`GET /ram-mcp`)

- **`GET /ram-mcp` returns `404`**: `SAS_RAM_MCP_LANDING_PAGE_ENABLED` defaults to `true` (serving the informational HTML-only landing page at `GET /ram-mcp`). It returns `404` when explicitly disabled with `SAS_RAM_MCP_LANDING_PAGE_ENABLED=false` or when your Ingress / `HTTPProxy` does not route `/ram-mcp` to `sas-ram-mcp:8000` without rewriting.
- **Displayed MCP endpoint URL is unexpected**: Verify `SAS_RAM_MCP_BASE_URL` ends with the configured `SAS_RAM_MCP_HTTP_PATH` (including any external gateway prefix). MCPRAM derives URLs solely from trusted configuration and ignores untrusted `Host` / `X-Forwarded-*` headers.
- **Displayed `WRITE` gate status looks stale after a configuration change**: Restart or roll out the `sas-ram-mcp` pod so startup configuration reloads (`Cache-Control: no-store` prevents browser caching).
- **Navigating to `/mcp` opens another page on a shared SAS Viya host**: Keep the three routes distinct — `/ram-mcp` is MCPRAM's informational HTML-only landing page, `/sas-ram-mcp` is MCPRAM's MCP protocol endpoint, and `/mcp` belongs to the separate official SAS Viya MCP Server.

## 15. Getting Help

- **Security vulnerabilities**: Do not open a public issue. Follow [SECURITY.md](SECURITY.md) to submit a private vulnerability report.
- **Bugs and general questions**: Open a GitHub Issue or Pull Request with sanitized reproduction details (version, transport, auth mode, and non-sensitive error messages).
- **Additional references**: See [COMPATIBILITY.md](COMPATIBILITY.md), [docs/threat-model.md](docs/threat-model.md), and [docs/remote-deployment-runbook.md](docs/remote-deployment-runbook.md).
