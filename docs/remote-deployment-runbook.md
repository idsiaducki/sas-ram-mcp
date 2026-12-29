# Remote Deployment

## Scope

This guide documents generic remote deployment of `sas-ram-mcp` over **Streamable HTTP** (`--transport streamable-http`) in Kubernetes:

- **`oauth-proxy` (recommended for SAS Viya / SASLogon)**: Bridges RFC 8414 Authorization Server metadata, RFC 7591 Dynamic Client Registration (DCR), and OAuth Client ID Metadata Documents (CIMD) using stock FastMCP `OAuthProxy` (`SAS_RAM_MCP_AUTH_MODE=oauth-proxy`). Uses a single-replica (`replicas: 1`, `strategy: Recreate`) encrypted `FileTreeStore` on a `ReadWriteOnce` (RWO) PersistentVolumeClaim.
- **`resource-server` (supported for RFC 8414 + DCR-compliant Authorization Servers)**: Acts strictly as an OAuth 2.0 Resource Server (`SAS_RAM_MCP_AUTH_MODE=resource-server`) publishing RFC 9728 Protected Resource Metadata and verifying `RS256` JWTs directly via JWKS without a signing key or PVC. Not recommended for SASLogon because SASLogon does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`.

See [COMPATIBILITY.md](../COMPATIBILITY.md) for evidence classifications across transports, clients, and platforms.

---

## Prerequisites

- A Kubernetes cluster with Pod Security Standards (`restricted` compatible) and an ingress controller or reverse proxy capable of path-scoped routing and prefix rewrites (for example, Contour `HTTPProxy` or an equivalent TLS-terminating gateway).
- A reachable SAS Viya / SAS Retrieval Agent Manager HTTPS endpoint (`https://<SAS_VIYA_HOST>/SASRetrievalAgentManager/api/v1`) with trusted TLS certificates.
- For `oauth-proxy`: a registered public SASLogon OAuth client (see [docs/remote-oauth-registration.md](remote-oauth-registration.md)), a cryptographically random `SAS_RAM_MCP_JWT_SIGNING_KEY` (`>=32` bytes) stored in a Kubernetes `Secret`, and an administrator-approved RWO filesystem `StorageClass`.
- Container registry access from the cluster using immutable `@sha256:` image digests (never `:latest` or mutable tags).

---

## Deployment Modes

### `oauth-proxy` (Recommended for SAS Viya / SASLogon)

- Uses stock FastMCP `OAuthProxy` (`client_storage=None`) with a public SASLogon client (`allowpublic: true`, PKCE `S256`, `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none`, no SASLogon `client_secret`).
- Persists Fernet-encrypted `FileTreeStore` state on a `ReadWriteOnce` (`1Gi`) PVC at `/var/lib/sas-ram-mcp` (`FASTMCP_HOME=/var/lib/sas-ram-mcp`) with `replicas: 1` and `strategy: Recreate`.
- Keeps `SAS_RAM_MCP_JWT_SIGNING_KEY` strictly in Kubernetes `Secret/sas-ram-mcp-secrets` (`secretKeyRef`).
- Bounds DCR client registrations via `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` / 30 days).
- Overlay manifests: [`deploy/kubernetes/overlays/oauth-proxy/README.md`](../deploy/kubernetes/overlays/oauth-proxy/README.md).

### `resource-server` (RFC 8414 + DCR-Compliant Authorization Servers)

- Zero Kubernetes `Secret`s required and no persistent `OAuthProxy` PVC required.
- Routes `/sas-ram-mcp`, `/.well-known/oauth-protected-resource/sas-ram-mcp`, and `/ram-mcp` (informational HTML landing page, enabled by default via `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`). Leaves `/mcp` untouched.
- **Temporary Issuer-Trust Compatibility Mode**: When `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` is unset, `resource-server` validates `RS256` JWKS signature, exact `iss`, `exp`, `nbf`, and `sub` while logging a startup warning. During bounded onboarding, operators may temporarily enable `SAS_RAM_MCP_LOG_CLIENT_IDENTITY=true` to observe verified `(client_id, azp)` pairs (zero tokens, JWTs, or `sub` logged).
- **Hardened Production Allowlist Transition**: Immediately after observing verified client IDs, populate `SAS_RAM_MCP_ALLOWED_CLIENT_IDS=<observed-client-ids>` and reset `SAS_RAM_MCP_LOG_CLIENT_IDENTITY=false`.
- Base manifests: [`deploy/kubernetes/README.md`](../deploy/kubernetes/README.md).

---

## Configuration

Configuration templates are maintained in [`.env.example`](../.env.example) and [`deploy/kubernetes/base/configmap.yaml`](../deploy/kubernetes/base/configmap.yaml). Key security defaults:

- `SAS_RAM_VERIFY_SSL=true`, `SAS_RAM_MCP_ALLOW_RAW_BEARER=false`
- `SAS_RAM_MCP_ENABLE_WRITE=false`, `SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false`
- `SAS_RAM_MCP_MAX_QUERY_CHARS=16000`, `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES=4`
- `SAS_RAM_MCP_LOG_CLIENT_IDENTITY=false`, `SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS=false`

Do not invent unverified client IDs and never commit secrets, tokens, or real hostnames.

---

## TLS

- `SAS_RAM_VERIFY_SSL=true` is the mandatory default. Never disable TLS verification in production.
- For enterprise or private Certificate Authorities, mount a read-only PEM trust bundle and set `SAS_RAM_CA_BUNDLE` to its path.
- Upstream HTTP redirects remain disabled (`follow_redirects=False`).

---

## Kubernetes Storage

- `oauth-proxy` persistence mounts a `ReadWriteOnce` (`1Gi`) PVC (`sas-ram-mcp-oauth-state`) at `/var/lib/sas-ram-mcp` while keeping `/tmp` on `emptyDir` (`64Mi`) and `readOnlyRootFilesystem: true`.
- Use a Kubernetes RWO filesystem-backed StorageClass with atomic rename/fsync semantics appropriate for FastMCP `FileTreeStore`.
- The base manifests (`deploy/kubernetes/base/`) omit `storageClassName` and fixed `runAsUser`/`runAsGroup`/`fsGroup` values (`fsGroup`-neutral), whereas the `oauth-proxy` overlay (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`) explicitly sets `fsGroup: 10001` and `fsGroupChangePolicy: OnRootMismatch` to make the `ReadWriteOnce` OAuth state PVC writable in standard Kubernetes deployments. Operators should explicitly materialize an approved `StorageClass` and, in OpenShift `restricted`/`restricted-v2` SCC environments where the namespace's allocated `fsGroup` range excludes `10001`, adapt or remove fixed `fsGroup: 10001` in an environment overlay (never disable security controls or grant permissive SCCs).
- OpenShift `restricted`/`restricted-v2` SCC compatibility is design-only and **not** equivalent to live validation (`LIVE-VALIDATION-PENDING`; see [docs/container-and-kubernetes.md](container-and-kubernetes.md)).
- Do **not** enable automated backups or snapshots on the OAuth-state PVC.

---

## Routing / OAuth Paths

When serving on a shared host under `/sas-ram-mcp`, preserve existing root `HTTPProxy` `spec.includes` entries and never overwrite or interfere with `/mcp`:

- `/sas-ram-mcp` (no rewrite): MCPRAM Streamable HTTP MCP protocol endpoint.
- `/ram-mcp` (no rewrite): MCPRAM informational HTML-only browser landing page (enabled by default via `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`; returns `404` when explicitly set to `false`; never an MCP protocol endpoint).
- `/mcp` *(not claimed by MCPRAM)*: Separate official SAS Viya MCP Server — MCPRAM must not overwrite or interfere with this route.
- `/.well-known/oauth-protected-resource/sas-ram-mcp` (no rewrite): RFC 9728 Protected Resource Metadata.
- `oauth-proxy` only (prefix-rewritten to FastMCP internal paths):
  - `/.well-known/oauth-authorization-server/sas-ram-mcp` -> `/.well-known/oauth-authorization-server`
  - `/sas-ram-mcp/authorize` -> `/authorize`
  - `/sas-ram-mcp/token` -> `/token`
  - `/sas-ram-mcp/register` -> `/register`
  - `/sas-ram-mcp/consent` -> `/consent`
  - `/sas-ram-mcp/auth/callback` -> `/auth/callback`
- Health endpoints (`/health/live`, `/health/ready`) remain internal-only on port `8000`.
- **Edge body-size & rate limiting**: Configure HTTP request body-size limits at the edge/WAF/gateway (`128 KiB` recommended; acceptable range `128 KiB`–`256 KiB`, aligned with `SAS_RAM_MCP_MAX_UPLOAD_BYTES` if `WRITE` is enabled). Note that Contour `HTTPProxy` does **not** expose a per-route `maxRequestBodySize` field, so Contour deployments enforce this at the upstream gateway/WAF layer. Configure coarse IP/route rate limiting at the edge and **NEVER key on raw bearer tokens**.

---

## NetworkPolicy

Optional manifests in [`deploy/kubernetes/networkpolicy.yaml`](../deploy/kubernetes/networkpolicy.yaml) (excluded from default `kustomization.yaml`) restrict pod traffic after initial connectivity is verified:

- **Ingress (`sas-ram-mcp-ingress`)**: Allow TCP `8000` only from the ingress controller pods in `<ingress-namespace>`.
- **Egress (`sas-ram-mcp-egress`)**: Allow UDP/TCP `53` to cluster DNS (`kube-dns`) and TCP `443` to the SAS Viya endpoint (`<viya-public-ip>/32` or an FQDN-aware policy where supported by the cluster CNI).
- **Optional CIMD egress**: Native OAuth Client ID Metadata Documents (for example, Visual Studio Code native remote MCP) require outbound HTTPS from the pod to the client metadata host; strict egress policies must either permit that host or direct clients to use a local bridge such as pinned `mcp-remote`.

---

## Rollout

### Deployment Preflight Checklist

1. Replace all `<PLACEHOLDER>` values (`<NAMESPACE>`, `<SAS_VIYA_HOST>`, `<IMAGE_REFERENCE>` pinned by `@sha256:` digest, `<EXACT_OIDC_ISSUER_FROM_SASLOGON_DISCOVERY>`).
2. Confirm SASLogon OIDC discovery values and public OAuth client registration (`oauth-proxy` mode).
3. Create `Secret/sas-ram-mcp-secrets` outside Git (`oauth-proxy` mode) and materialize any environment-specific `StorageClass`, `fsGroup`, or node-placement overlays.
4. Snapshot live manifests before changes and validate both rollout and rollback with `kubectl replace --dry-run=server` (or `kubectl apply --dry-run=server`).

### Rollout Procedure

1. Apply updated `ConfigMap`, `PVC` (`oauth-proxy`), and `Deployment` referencing the immutable `@sha256:` image digest.
2. Wait for `kubectl -n <NAMESPACE> rollout status deployment/sas-ram-mcp` (expect brief unavailability under `strategy: Recreate` while the RWO volume detaches and reattaches).
3. Verify the running pod's `imageID` digest and `/health/live` + `/health/ready` status.
4. Apply or update ingress routing and verify external OAuth discovery over verified TLS.
5. Apply optional `NetworkPolicy` manifests and re-verify external MCP connectivity.

---

## Rollback

### Rollback Strategy

1. Restore the previous snapshot (`Deployment` immutable `@sha256:` digest and `ConfigMap`) validated with `--dry-run=server`.
2. Preserve the `sas-ram-mcp-oauth-state` PVC and `SAS_RAM_MCP_JWT_SIGNING_KEY` across ordinary rollbacks so active OAuth sessions remain intact (rotate the key or clear the PVC only when deliberate session invalidation or corruption recovery is required).
3. If `NetworkPolicy` causes an outage (for example, after an upstream IP change), delete `NetworkPolicy/sas-ram-mcp-egress` or `sas-ram-mcp-ingress` without restarting the pod while updating the rule.

---

## Validation Checklist

- Pod `Ready 1/1`; `/health/live` and `/health/ready` return `200` internally.
- Unauthenticated `POST /sas-ram-mcp` returns `401` with `WWW-Authenticate` `resource_metadata`.
- RFC 9728 metadata (`/.well-known/oauth-protected-resource/sas-ram-mcp`) and, in `oauth-proxy` mode, RFC 8414 metadata (`/.well-known/oauth-authorization-server/sas-ram-mcp`) return `200` with matching issuer URLs.
- Tool surface exposes exactly `16` tools by default (`SAS_RAM_MCP_ENABLE_WRITE=false`), or `21` tools only when `SAS_RAM_MCP_ENABLE_WRITE=true` (`0` `DESTRUCTIVE` tools).
- For `oauth-proxy`, the RWO PVC is bound and writable, and ordinary pod deletion/recreation preserves active client sessions without a new login when the PVC and `SAS_RAM_MCP_JWT_SIGNING_KEY` are unchanged.
- `NetworkPolicy` permits ingress-to-pod and pod-to-SAS-Viya HTTPS while blocking arbitrary external destinations.
- Browser landing page (`GET /ram-mcp`): enabled by default (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`), returning `200 text/html; charset=utf-8` with security headers, zero user data, and the configured `/sas-ram-mcp` MCP endpoint while `/sas-ram-mcp`, OAuth flows, and shared-host `/mcp` remain unchanged (returns `404` when explicitly disabled with `SAS_RAM_MCP_LANDING_PAGE_ENABLED=false`).

### Minimal Production Observability Requirements

Monitor pod readiness/restarts, `uvicorn.access` status codes (with query strings redacted as `path?[redacted]`), `overload_error` rate, upstream `401`/`5xx` error rates, and sanitized `write_audit` events (when `WRITE` is enabled). Never log bearer tokens, refresh tokens, signing keys, cookies, or full query prompts.

---

## Known Boundaries

### Portability Boundary

`sas-ram-mcp` depends only on standard HTTPS, OIDC/JWKS, MCP Streamable HTTP, and Kubernetes primitives; cloud-specific StorageClasses, `fsGroup` overlays, node-pool taints/affinities, and ingress controllers are operator-materialized outside the generic manifests.

See:

- [COMPATIBILITY.md](../COMPATIBILITY.md) — evidence-backed compatibility matrix and limitations
- [TROUBLESHOOTING.md](../TROUBLESHOOTING.md) — operational troubleshooting guide
- [docs/threat-model.md](threat-model.md) — security architecture, controls, and residual risks
