# 07 — Troubleshooting

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-07-troubleshooting`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-01

This guide maps common beginner and operator symptoms to likely causes, safe checks, fixes, and actions to avoid. For deeper technical diagnostics, see the root [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).

> **Security rule**: Never paste bearer tokens, refresh tokens, `Authorization` headers, cookies, authorization codes, PKCE verifiers, or `SAS_RAM_MCP_JWT_SIGNING_KEY` into logs, chat messages, or issue trackers.

---

## Unauthorized during initialize

- **What it means**: The MCP client received HTTP `401 Unauthorized` when sending the initial MCP `initialize` request. Either the client did not complete OAuth / Dynamic Client Registration (DCR) sign-in (for example, using unsupported native `serverUrl` in Google Antigravity), or the presented token was rejected.
- **Safe checks**:
  1. Confirm `https://<MCPRAM_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp` returns HTTP `200`.
  2. In `oauth-proxy` mode, confirm `https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp` returns HTTP `200` with matching `issuer`.
  3. Confirm Google Antigravity is using pinned `mcp-remote@0.17.1`, not native `serverUrl`.
- **How to fix**: Switch Google Antigravity to pinned `mcp-remote@0.17.1` (see [03 — Google Antigravity Setup](03-antigravity.md)), or verify `SAS_RAM_MCP_TOKEN_ISSUER` and `SAS_RAM_MCP_JWKS_URI` match SASLogon OIDC discovery exactly.
- **What NOT to do**: Do not enable `SAS_RAM_MCP_ALLOW_RAW_BEARER=true` as a workaround, and do not paste a static bearer token into client configuration.
- **Detailed reference**: [TROUBLESHOOTING.md §2](../../../TROUBLESHOOTING.md#2-unauthorized-during-initialize).

---

## Client Not Registered

- **What it means**: Your MCP client sent a cached DCR `client_id` that no longer exists in MCPRAM's OAuth state store (for example, after migrating to a persistent PVC, rotating `SAS_RAM_MCP_JWT_SIGNING_KEY`, or after 30 days of inactivity).
- **Safe checks**: Confirm whether the server recently migrated storage, rotated `SAS_RAM_MCP_JWT_SIGNING_KEY`, or expired an idle registration (`SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`, default `2592000`).
- **How to fix**: Close your MCP client session, clear the local `mcp-remote` cache (`rm -rf ~/.mcp-auth`), and reconnect to complete a fresh DCR registration and SASLogon sign-in.
- **What NOT to do**: Do not delete the Kubernetes OAuth state PVC to fix one user's client cache—that logs out every user on the server.
- **Detailed reference**: [TROUBLESHOOTING.md §4–5](../../../TROUBLESHOOTING.md#4-client-not-registered).

---

## Browser login keeps coming back

- **What it means**: Your local credential expired (in `stdio` mode), or the remote server is losing OAuth state across restarts (for example, running `oauth-proxy` without persistent PVC storage or with a changing `SAS_RAM_MCP_JWT_SIGNING_KEY`).
- **Safe checks**:
  1. In `stdio` mode, run `.venv/bin/sas-ram-mcp auth status` and check `expires_at` and `Endpoint compatibility`.
  2. In Kubernetes `oauth-proxy` mode, verify `PersistentVolumeClaim/sas-ram-mcp-oauth-state` is `Bound`, mounted at `/var/lib/sas-ram-mcp`, and `FASTMCP_HOME=/var/lib/sas-ram-mcp` is set.
- **How to fix**: Re-authenticate with `sas-ram-mcp-login` (local `stdio`), or ensure the Kubernetes `oauth-proxy` overlay mounts the RWO PVC and uses a stable `Secret/sas-ram-mcp-secrets` key across restarts.
- **What NOT to do**: Do not paste long-lived tokens into shell profiles or client JSON files to avoid logging in.
- **Detailed reference**: [TROUBLESHOOTING.md §3 & §8](../../../TROUBLESHOOTING.md#3-dcr--client-cache-mismatch).

---

## OAuth callback or redirect URI mismatch

- **What it means**: SASLogon rejected the authorization request with an invalid `redirect_uri`, or the callback URL returned HTTP `404`.
- **Safe checks**:
  1. Confirm SASLogon's `sas-ram-mcp` client has `redirect_uri` set strictly to `<MCPRAM_URL>/auth/callback` (example: `https://mcp.example.com/sas-ram-mcp/auth/callback`).
  2. Confirm `SAS_RAM_MCP_BASE_URL` matches `<MCPRAM_URL>` exactly.
  3. Confirm your ingress rewrites `/sas-ram-mcp/auth/callback` to `/auth/callback` on `sas-ram-mcp:8000`.
- **How to fix**: Align `SAS_RAM_MCP_BASE_URL`, the SASLogon `redirect_uri`, and the ingress rewrite rule so all three use the exact same public HTTPS origin and path.
- **What NOT to do**: Never register `http://localhost` redirect URIs or wildcard redirect URIs in SASLogon.
- **Detailed reference**: [TROUBLESHOOTING.md §6](../../../TROUBLESHOOTING.md#6-oauth-callback--redirect-mismatch).

### "The application is not authorized to use SAS Logon Manager."

- **What it means**: The upstream SASLogon public OAuth client `sas-ram-mcp` is missing (HTTP `404`) or does not match the required contract (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`, callback `https://<MCPRAM_HOST>/sas-ram-mcp/auth/callback`). Kubernetes `READY 1/1` confirms container health only and does **not** prove upstream SASLogon OAuth readiness.
- **Two OAuth layers**: **Upstream SASLogon client registration** creates `sas-ram-mcp` in SASLogon once per SAS Viya host; **downstream FastMCP DCR / CIMD** registers individual MCP clients (such as `mcp-remote` or Visual Studio Code) against MCPRAM's `OAuthProxy`.
- **Safe checks**: A SAS Viya administrator must supply an ephemeral `SAS_ADMIN_TOKEN` (SASLogon client lookup and registration require administrative privileges). If you installed via the automated installer ([docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md)), run a read-only dry-run with `VIYA_HOST`, `IMAGE_REF`, `NS`, and `SAS_ADMIN_TOKEN` set, and check `SASLOGON_CLIENT_VERIFICATION`:
  - `VERIFIED`: Existing `sas-ram-mcp` client matches the contract and is preserved.
  - `REGISTERED`: Missing client was created with `--apply --register-oauth-client` and verified by `GET`.
  - `MISSING`: Client returned HTTP `404` (use `--apply --register-oauth-client` only when `MISSING` on the automated installer path; it never overwrites an existing client).
  - `INVALID`: Existing client failed contract validation or SASLogon returned an unexpected status; fails closed without overwriting.
  - `SKIPPED`: `SAS_ADMIN_TOKEN` was not set; upstream OAuth client was not verified.
- **How to fix**: Verify or register `sas-ram-mcp` (automated installer with `--apply --register-oauth-client` when `MISSING`, or per [docs/remote-oauth-registration.md](../../remote-oauth-registration.md) for manual Kustomize), immediately run `unset SAS_ADMIN_TOKEN`, reconnect your MCP client, complete browser sign-in and FastMCP consent, and verify `ram_status` returns `status: ok` and API `version: 1`.
- **What NOT to do**: Never paste `SAS_ADMIN_TOKEN` into logs, configs, or CLI arguments, never leave `SAS_ADMIN_TOKEN` exported after verification, and never run `scripts/install_k8s.py --apply` over a separate manual Kustomize installation.
- **Detailed reference**: [TROUBLESHOOTING.md §6a](../../../TROUBLESHOOTING.md#6a-the-application-is-not-authorized-to-use-sas-logon-manager).

---

## mcp-remote stopped working after a deployment

- **What it means**: A deployment switched from ephemeral storage to a persistent PVC, rotated `SAS_RAM_MCP_JWT_SIGNING_KEY`, or changed the public path, leaving `~/.mcp-auth` out of sync with the server.
- **Safe checks**: Verify the pod is `Ready 1/1` and `https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp` returns HTTP `200`.
- **How to fix**: Close the MCP client, run `rm -rf ~/.mcp-auth`, and reconnect using pinned `mcp-remote@0.17.1`.
- **What NOT to do**: Do not switch to an unpinned `mcp-remote@latest` tag.
- **Detailed reference**: [TROUBLESHOOTING.md §5](../../../TROUBLESHOOTING.md#5-mcp-remote-cache-reset).

---

## VS Code native CIMD does not complete authentication

- **What it means**: Visual Studio Code started native CIMD login, but MCPRAM could not fetch the client metadata document from `<CLIENT_METADATA_HOST>` over outbound HTTPS.
- **Safe checks**: Check Kubernetes `NetworkPolicy/sas-ram-mcp-egress` and cluster firewall rules to see whether outbound TCP `443` to `<CLIENT_METADATA_HOST>` is blocked.
- **How to fix**: Either explicitly permit outbound HTTPS egress to `<CLIENT_METADATA_HOST>` in your egress policy (using an FQDN egress policy if supported by your CNI), or connect VS Code through pinned `mcp-remote@0.17.1`.
- **What NOT to do**: Do not disable FastMCP's SSRF protection, and do not delete your `NetworkPolicy` globally as a shortcut.
- **Detailed reference**: [06 — Visual Studio Code Setup](06-vscode.md) and [TROUBLESHOOTING.md §7](../../../TROUBLESHOOTING.md#7-vs-code-native-cimd-fails).

---

## MCPRAM cannot verify the SAS Viya certificate

- **What it means**: SAS Viya uses an internal or enterprise Certificate Authority (CA) that is not in the default system trust store, or the certificate hostname does not match `SAS_RAM_BASE_URL`.
- **Safe checks**: Confirm the certificate chain for `<VIYA_URL>` and verify `SAS_RAM_CA_BUNDLE` points to a readable PEM bundle containing the trusted CA certificates.
- **How to fix**: Keep `SAS_RAM_VERIFY_SSL=true` and set `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt` (mounted read-only in Kubernetes deployments).
- **What NOT to do**: Never disable TLS certificate verification in production (never set `SAS_RAM_VERIFY_SSL` to false, and never bypass certificate checks in `curl` or `wget`).
- **Detailed reference**: [TROUBLESHOOTING.md §13](../../../TROUBLESHOOTING.md#13-tls--certificate-failures).

---

## Landing page /ram-mcp returns 404

- **What it means**: The browser landing page was explicitly disabled (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=false`; the product default is `true`), the pod was not restarted after changing it, or ingress does not route `/ram-mcp`.
- **Safe checks**:
  1. Check `SAS_RAM_MCP_LANDING_PAGE_ENABLED` in `ConfigMap/sas-ram-mcp-config`.
  2. Check that your `HTTPProxy` / Ingress routes `/ram-mcp` (without rewriting) to `sas-ram-mcp:8000`.
- **How to fix**: Set `SAS_RAM_MCP_LANDING_PAGE_ENABLED="true"` in the `ConfigMap`, roll out or restart the pod, and ensure `/ram-mcp` is routed to `sas-ram-mcp:8000`.
- **What NOT to do**: Do not rewrite `/ram-mcp` to `/sas-ram-mcp` or `/mcp`.
- **Detailed reference**: [TROUBLESHOOTING.md §14](../../../TROUBLESHOOTING.md#14-browser-landing-page-get-ram-mcp).

---

## Landing page works but MCP client does not

- **What it means**: `/ram-mcp` serves static HTML metadata only and makes zero SAS RAM or OAuth calls. A working landing page proves the pod and `/ram-mcp` route are up, not that OAuth or `/sas-ram-mcp` works.
- **Safe checks**:
  1. Confirm your MCP client is configured with `<MCPRAM_URL>` (example: `https://mcp.example.com/sas-ram-mcp`), **not** `/ram-mcp`.
  2. Check `/.well-known/oauth-protected-resource/sas-ram-mcp` and `/.well-known/oauth-authorization-server/sas-ram-mcp`.
  3. Test `ram_status` after OAuth login.
- **How to fix**: Point your MCP client to the MCP protocol endpoint (`/sas-ram-mcp`) and resolve any OAuth metadata or ingress rewrite mismatch.
- **What NOT to do**: Never configure `/ram-mcp` as the MCP endpoint URL in an MCP client.
- **Detailed reference**: [TROUBLESHOOTING.md §14](../../../TROUBLESHOOTING.md#14-browser-landing-page-get-ram-mcp).

---

## I see 16 tools but expected 21

- **What it means**: `SAS_RAM_MCP_ENABLE_WRITE` is `false` (the safe default), or the server was not restarted and the client did not refresh `tools/list` after enabling it.
- **Safe checks**: Confirm whether your team actually needs the 5 opt-in `WRITE` tools, then check `SAS_RAM_MCP_ENABLE_WRITE` in the server environment or `ConfigMap`.
- **How to fix**: Only if operationally required, set `SAS_RAM_MCP_ENABLE_WRITE=true`, restart or roll out the server, and reconnect the MCP client so it re-fetches `tools/list` (`21` tools total; `0` `DESTRUCTIVE` tools).
- **What NOT to do**: Do not leave `WRITE` permanently enabled when only read/query workflows are needed, and never attempt to enable `DESTRUCTIVE` tools (not shipped in v1.0).
- **Detailed reference**: [TROUBLESHOOTING.md §10](../../../TROUBLESHOOTING.md#10-tool-list-is-stale-after-changing-risk-gates).

---

## I see 21 tools and want to disable WRITE again

- **What it means**: `SAS_RAM_MCP_ENABLE_WRITE=true` is currently active on the server, exposing the 5 opt-in `WRITE` tools alongside the 16 default tools.
- **Safe checks**: Inspect `SAS_RAM_MCP_ENABLE_WRITE` in your local MCP client `env` block or Kubernetes `ConfigMap/sas-ram-mcp-config`.
- **How to fix**: Set `SAS_RAM_MCP_ENABLE_WRITE=false`, restart or roll out the MCPRAM process/pod, and reconnect your MCP client. Confirm the tool list returns to `16` tools.
- **What NOT to do**: Do not rely solely on IDE/client per-tool toggles to disable `WRITE`—client toggles are local convenience only, not a server-side security boundary.
- **Detailed reference**: [TROUBLESHOOTING.md §10 & §12](../../../TROUBLESHOOTING.md#12-per-client-tool-disabling).

---

## A WRITE tool timed out

> **Warning**: A timeout or transport error after calling a `WRITE` tool (`ram_create_tag`, `ram_tag_source_file`, `ram_untag_source_file`, `ram_upload_source_file`, or `ram_create_local_source`) means the **result is unknown**. SAS RAM may have already completed the mutation even though the client timed out.

- **What it means**: MCPRAM intentionally performs **zero automatic retries** on `WRITE` tools (and `POST /query`) to prevent duplicate mutations.
- **Safe checks**: Before doing anything else, inspect current SAS RAM state using the corresponding read-only tool:
  - `ram_list_tags` (after `ram_create_tag`)
  - `ram_list_sources` or `ram_get_source` (after `ram_create_local_source`)
  - `ram_list_source_files` or `ram_get_source_file` (after `ram_upload_source_file`, `ram_tag_source_file`, or `ram_untag_source_file`)
- **How to fix**: Only issue a new `WRITE` call if the read-only check confirms the change did not take effect.
- **What NOT to do**: Never retry a timed-out `WRITE` tool blindly without checking current state first.
- **Detailed reference**: [TROUBLESHOOTING.md §11](../../../TROUBLESHOOTING.md#11-write-calls-and-retry-safety).

---

## Kubernetes pod is waiting for PVC detach

- **What it means**: During a pod restart or node move, the storage controller is detaching the `ReadWriteOnce` (**RWO**) volume `sas-ram-mcp-oauth-state` from the previous node before attaching it to the new node.
- **Safe checks**:
  ```bash
  kubectl -n "<NAMESPACE>" describe pod -l app.kubernetes.io/name=sas-ram-mcp
  kubectl -n "<NAMESPACE>" get deployment sas-ram-mcp -o jsonpath='{.spec.replicas}{" "}{.spec.strategy.type}{"\n"}'
  ```
- **How to fix**: Confirm `replicas` is `1` and `strategy.type` is `Recreate`, then wait for the volume controller to complete detach/attach (a brief pause is expected for RWO block storage).
- **What NOT to do**: Do not increase `replicas` above `1`, do not switch to `RollingUpdate`, and do not delete the PVC while waiting.
- **Detailed reference**: [TROUBLESHOOTING.md §9](../../../TROUBLESHOOTING.md#9-kubernetes-rwo-volume-waiting-for-detach).

---

## Pod starts but readiness fails

- **What it means**: The container started, but `/health/ready` is failing—or in `oauth-proxy` mode, the fail-closed startup probe detected that `/var/lib/sas-ram-mcp` is not writable or `SAS_RAM_MCP_JWT_SIGNING_KEY` is missing/too short (`<32` characters).
- **Safe checks**:
  ```bash
  kubectl -n "<NAMESPACE>" logs deployment/sas-ram-mcp
  kubectl -n "<NAMESPACE>" get pvc sas-ram-mcp-oauth-state
  ```
- **How to fix**:
  1. Ensure `sas-ram-mcp-oauth-state` is `Bound` and writable by the container user (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml` sets `fsGroup: 10001`; adapt `fsGroup` in an environment overlay for OpenShift `restricted` / `restricted-v2` SCCs if required).
  2. Ensure `Secret/sas-ram-mcp-secrets` exists with a `>=32` character `SAS_RAM_MCP_JWT_SIGNING_KEY`.
  3. Ensure `SAS_RAM_BASE_URL`, `SAS_RAM_MCP_TOKEN_ISSUER`, and `SAS_RAM_MCP_JWKS_URI` are valid HTTPS URLs with no leftover `<PLACEHOLDER>` values.
- **What NOT to do**: Do not run the container as `root` or grant permissive OpenShift SCCs (`anyuid` / `privileged`) to bypass volume permissions.
- **Detailed reference**: [TROUBLESHOOTING.md §8](../../../TROUBLESHOOTING.md#8-persistent-oauth-store-startup-failure).

---

## Contract tests say the SAS RAM OpenAPI is not bootstrapped

- **What it means**: You ran `tests/contract/` or `scripts/generate_openapi_coverage.py` in a checkout that does not yet have a local verified copy of `spec/SASRetrievalAgentManager-v1-openapi.yml`. Unit tests (`tests/unit/`) run without it, while contract tests intentionally fail closed until you bootstrap the official specification.
- **Safe checks**:
  ```bash
  ls -la spec/
  ```
- **How to fix**: Download the official SAS RAM API v1 OpenAPI specification over verified HTTPS from the SAS Developer Portal and verify its SHA-256 digest against `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` following [spec/README.md](../../../spec/README.md):
  ```bash
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 \
    https://developer.sas.com/api/apis/SASRetrievalAgentManager-v1/specifications/openapi.yml \
    -o spec/SASRetrievalAgentManager-v1-openapi.yml
  sha256sum -c spec/SASRetrievalAgentManager-v1-openapi.yml.sha256
  ```
- **What NOT to do**: Never disable TLS verification during download, and never overwrite `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` automatically if a checksum mismatch occurs.
- **Detailed reference**: [spec/README.md](../../../spec/README.md).
