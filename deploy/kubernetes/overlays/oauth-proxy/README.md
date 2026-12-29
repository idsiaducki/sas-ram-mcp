# Recommended Overlay for SAS Viya / SASLogon: `oauth-proxy` Mode (Path-Scoped Under `/sas-ram-mcp`)

Use this Kustomize overlay for SAS Viya / SASLogon deployments and any environment where MCP clients require an OAuth 2.1 + RFC 8414 + Dynamic Client Registration (DCR) intermediary. It uses stock FastMCP `OAuthProxy` paired with Contour `pathRewritePolicy`.

## Route, Rewrite, and Timeout Table

All routes target internal `ClusterIP` Service `sas-ram-mcp:8000`. Health endpoints (`/health/live`, `/health/ready`) remain internal-only.

| External Path | Contour `pathRewritePolicy` Target | `timeoutPolicy` (`response` / `idle`) | Purpose |
| --- | --- | --- | --- |
| `/sas-ram-mcp` | *(none — no rewrite)* | `infinity` / `240s` | MCPRAM Streamable HTTP MCP protocol endpoint (`SAS_RAM_QUERY_TIMEOUT=120s` bounds `POST /query`, and `idle: 240s` accommodates standard cloud load-balancer TCP idle limits) |
| `/ram-mcp` | *(none — no rewrite)* | `15s` / `30s` | MCPRAM informational HTML-only browser landing page (enabled by default via `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`; returns `404` when explicitly set to `false`) |
| `/.well-known/oauth-protected-resource/sas-ram-mcp` | *(none — no rewrite)* | `15s` / `30s` | RFC 9728 Protected Resource Metadata (`authorization_servers[0] == https://<viya-host>/sas-ram-mcp`) |
| `/.well-known/oauth-authorization-server/sas-ram-mcp` | `/.well-known/oauth-authorization-server` | `15s` / `30s` | RFC 8414 path-inserted AS metadata (`issuer == https://<viya-host>/sas-ram-mcp`, matches PRM) |
| `/sas-ram-mcp/authorize` | `/authorize` | `30s` / `60s` | OAuth 2.1 authorization endpoint (PKCE `S256`, scope `openid`) |
| `/sas-ram-mcp/token` | `/token` | `30s` / `60s` | OAuth 2.1 token endpoint |
| `/sas-ram-mcp/register` | `/register` | `30s` / `60s` | RFC 7591 Dynamic Client Registration (DCR) |
| `/sas-ram-mcp/consent` | `/consent` | `30s` / `60s` | FastMCP user consent screen |
| `/sas-ram-mcp/auth/callback` | `/auth/callback` | `30s` / `60s` | SASLogon OAuth callback URI |

### Root Routes NOT Claimed by MCPRAM

MCPRAM preserves existing root `HTTPProxy` `spec.includes` entries and claims zero shared root routes on the ingress:

- `/mcp` *(separate official SAS Viya MCP Server — MCPRAM must not overwrite or interfere with this route)*
- `/.well-known/oauth-protected-resource/mcp`
- `/.well-known/oauth-authorization-server`
- `/.well-known/openid-configuration`
- `/authorize`, `/token`, `/register`, `/consent`, `/auth/callback`

## Runtime Contract, Persistence & Operator Materialization

- **Token forwarding**: Only the upstream SASLogon access token is sent to SAS RAM; FastMCP's reference JWT is never sent upstream.
- **Signing key Secret**: Requires Kubernetes `Secret/sas-ram-mcp-secrets` containing `SAS_RAM_MCP_JWT_SIGNING_KEY` (`>=32` random bytes; see [../../secret.example.yaml](../../secret.example.yaml)), injected via `secretKeyRef` (never `envFrom.secretRef`).
- **Persistent OAuth state (`replicas: 1`, `strategy: Recreate`, `ReadWriteOnce` PVC)**:
  - Provisions a cloud-neutral `ReadWriteOnce` (`1Gi`) PVC (`sas-ram-mcp-oauth-state` in [pvc.yaml](pvc.yaml)) mounted at `/var/lib/sas-ram-mcp` with `FASTMCP_HOME=/var/lib/sas-ram-mcp`, `fsGroup: 10001` (matching the image's non-root GID `10001`), and `fsGroupChangePolicy: OnRootMismatch`, keeping `/tmp` on `emptyDir` (`64Mi`) and `readOnlyRootFilesystem: true`.
  - MCPRAM leaves `OAuthProxy(client_storage=None)` so stock FastMCP manages `FernetEncryptionWrapper(FileTreeStore)`, key-fingerprint directory isolation, and expired-entry culling. Startup runs a fail-closed writability and symlink-escape check against `/var/lib/sas-ram-mcp` (relying on filesystem writability, never numeric UID/GID inspection).
  - **Storage portability contract**: Use a Kubernetes RWO filesystem-backed StorageClass with atomic rename/fsync semantics appropriate for FastMCP `FileTreeStore`. `storageClassName` is omitted in the generic PVC; production operators should materialize an explicit approved StorageClass per environment.
  - **`fsGroup` & OpenShift adaptation**: The base manifests (`deploy/kubernetes/base/`) omit fixed `runAsUser`, `runAsGroup`, and `fsGroup` (`fsGroup`-neutral), whereas this `oauth-proxy` overlay (`deployment-patch.yaml`) explicitly sets `fsGroup: 10001` and `fsGroupChangePolicy: OnRootMismatch` so the RWO OAuth state PVC is writable by the non-root container (`10001:10001`) in standard Kubernetes deployments. `tolerations` and `nodeAffinity` are omitted for portability. In OpenShift `restricted`/`restricted-v2` SCC environments where the namespace's allocated `fsGroup` range excludes `10001`, adapt or remove fixed `fsGroup: 10001` via an environment overlay rather than disabling security controls or granting permissive SCCs; OpenShift compatibility is design-only (`LIVE-VALIDATION-PENDING`).
  - **Bounded DCR registration TTL**: `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` / 30 days, range `3600..31536000`) bounds dynamically registered client lifetimes and renews automatically on token exchange or refresh; CIMD clients are cached in-memory and unaffected.
  - **Backups, migration & scaling**: Do not enable automated backups or snapshots on the OAuth-state PVC. Migrating from ephemeral storage to the PVC (or rotating `SAS_RAM_MCP_JWT_SIGNING_KEY`) causes one re-authentication (clear `~/.mcp-auth` if `mcp-remote` reports `"Client Not Registered"`). This PVC is single-replica only (`replicas: 1`, `strategy: Recreate`); multi-replica active/active requires a future non-file shared store (for example, Redis).

## Optional `NetworkPolicy` Hardening

[deploy/kubernetes/networkpolicy.yaml](../../networkpolicy.yaml) (excluded from `kustomization.yaml`) provides `sas-ram-mcp-ingress` and `sas-ram-mcp-egress`. See [docs/remote-deployment-runbook.md](../../../../docs/remote-deployment-runbook.md), [docs/container-and-kubernetes.md](../../../../docs/container-and-kubernetes.md), [docs/remote-oauth-registration.md](../../../../docs/remote-oauth-registration.md), and [docs/client-compatibility.md](../../../../docs/client-compatibility.md) for deployment and client guidance.
