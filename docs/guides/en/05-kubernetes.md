# 05 — Kubernetes Deployment

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-05-kubernetes`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-01

This sequential administrator guide walks through deploying MCPRAM (`sas-ram-mcp`) in Kubernetes using the generic manifests under `deploy/kubernetes/` and the recommended `oauth-proxy` overlay (`deploy/kubernetes/overlays/oauth-proxy/`).

> **Warning**: Never apply rendered manifests blindly without inspecting them first. Always follow the safe workflow in this guide: **snapshot -> render -> diff -> `--dry-run=server` -> apply -> rollout status -> validate**.

## 1. What Kubernetes Resources MCPRAM Uses

For the recommended `oauth-proxy` profile (`deploy/kubernetes/overlays/oauth-proxy/`), MCPRAM uses:

| Resource | Name | Purpose |
| --- | --- | --- |
| `ConfigMap` | `sas-ram-mcp-config` | Non-secret runtime configuration (`SAS_RAM_BASE_URL`, OIDC discovery values, timeouts, safety gates) |
| `Secret` | `sas-ram-mcp-secrets` | `SAS_RAM_MCP_JWT_SIGNING_KEY` only (created outside Git; never committed) |
| `PersistentVolumeClaim` | `sas-ram-mcp-oauth-state` | `1Gi` `ReadWriteOnce` (**RWO**) **PVC** storing encrypted FastMCP `OAuthProxy` state |
| `Deployment` | `sas-ram-mcp` | Single-replica (`replicas: 1`, `strategy: Recreate`) non-root container on port `8000` |
| `Service` | `sas-ram-mcp` | Internal `ClusterIP` service on TCP port `8000` |
| `HTTPProxy` (or Ingress) | `sas-ram-mcp` | Path-scoped external HTTPS routing for `/sas-ram-mcp`, OAuth routes, and optional `/ram-mcp` |
| `NetworkPolicy` (optional) | `sas-ram-mcp-ingress`, `sas-ram-mcp-egress` | Post-validation traffic restriction (excluded from default `kustomization.yaml`) |

No custom `ServiceAccount` or RBAC manifests are required (`automountServiceAccountToken: false`).

## 2. Choose a Namespace

Decide with your cluster administrator whether to deploy into a dedicated namespace (for example, `sas-ram-mcp`) or an approved existing SAS Viya namespace (see [deploy/kubernetes/namespace-or-existing-namespace.md](../../../deploy/kubernetes/namespace-or-existing-namespace.md)).

Verify your `kubectl` context and target namespace before making any changes:

```bash
kubectl config current-context
kubectl get namespace "<NAMESPACE>"
```

**Expected result**:

- `kubectl config current-context` prints the intended cluster.
- `kubectl get namespace "<NAMESPACE>"` shows status `Active`.

**If this fails**:

- Switch to the correct `kubectl` context or ask your cluster administrator to create `<NAMESPACE>`.

## 3. Prepare the Container Image by Immutable Digest

Always deploy MCPRAM using an immutable `@sha256:` image digest (`<IMAGE_DIGEST>`), never `:latest` or a mutable tag. The published `v1.0.0` container image is available on GitHub Container Registry (`https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`):

```bash
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"
```

To build locally from the repository `Dockerfile` (which pins `python:3.12-slim-trixie` by digest and installs hash-verified `requirements.lock` packages):

```bash
docker build -t sas-ram-mcp:local .
```

Push the verified image through your organization's container build pipeline, record the resulting immutable digest (example: `registry.example.com/mcpram/sas-ram-mcp@sha256:<digest>`), and validate the digest format (`64` lowercase hex chars) with `scripts/validate_image_digest.py` before deployment.

> **Security rule**: Prefer OIDC or federated workload identity for container registry authentication over static long-lived registry credentials whenever your platform supports it. Never pass secrets via `--build-arg`.

## 4. Prepare the ConfigMap

Review `deploy/kubernetes/base/configmap.yaml` and `deploy/kubernetes/overlays/oauth-proxy/configmap-patch.yaml`.

Create a local, untracked working copy (or private environment overlay outside this repository) and replace every placeholder:

- `SAS_RAM_BASE_URL`: `<SAS_RAM_BASE_URL>` (example: `https://viya.example.com/SASRetrievalAgentManager/api/v1`)
- `SAS_RAM_MCP_BASE_URL`: `<MCPRAM_URL>` (example: `https://mcp.example.com/sas-ram-mcp`)
- `SAS_RAM_MCP_HTTP_PATH`: `/sas-ram-mcp` (or your chosen path)
- `SAS_RAM_MCP_TOKEN_ISSUER`: exact `issuer` copied from `<VIYA_URL>/SASLogon/.well-known/openid-configuration`
- `SAS_RAM_MCP_JWKS_URI`: exact `jwks_uri` copied from `<VIYA_URL>/SASLogon/.well-known/openid-configuration`
- `SAS_RAM_VERIFY_SSL`: `"true"` (mandatory for production)
- `SAS_RAM_MCP_ENABLE_WRITE`: `"false"` (keep disabled unless operationally required)
- `SAS_RAM_MCP_ENABLE_DESTRUCTIVE`: `"false"`
- `SAS_RAM_MCP_LANDING_PAGE_ENABLED`: `"true"` (enabled by default; set `"false"` to disable the `/ram-mcp` browser page)

If SAS Viya uses an enterprise CA, also mount your CA PEM bundle read-only and set `SAS_RAM_CA_BUNDLE`.

## 5. Prepare the Signing Key Secret

> **Warning**: Create `Secret/sas-ram-mcp-secrets` directly in Kubernetes (or via your external secret manager). Never commit `SAS_RAM_MCP_JWT_SIGNING_KEY` to Git or place it in a `ConfigMap`.

Generate a random signing key (`>=32` characters) and create the Kubernetes `Secret` without writing it to a tracked file:

```bash
KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
kubectl -n "<NAMESPACE>" create secret generic sas-ram-mcp-secrets \
  --from-literal=SAS_RAM_MCP_JWT_SIGNING_KEY="$KEY"
unset KEY
```

**Expected result**:

- `secret/sas-ram-mcp-secrets created`

Verify the Secret exists (metadata only—do not print secret values):

```bash
kubectl -n "<NAMESPACE>" get secret sas-ram-mcp-secrets
```

**If this fails**:

- Confirm you have RBAC permission to create `Secret` objects in `<NAMESPACE>`.
- If the Secret already exists, inspect whether it is already active before replacing it; replacing `SAS_RAM_MCP_JWT_SIGNING_KEY` invalidates existing encrypted OAuth sessions.

## 6. Prepare Persistent OAuth Storage

The `oauth-proxy` overlay includes `deploy/kubernetes/overlays/oauth-proxy/pvc.yaml`, which requests a `1Gi` `ReadWriteOnce` (**RWO**) **PVC** named `sas-ram-mcp-oauth-state` mounted at `/var/lib/sas-ram-mcp` (`FASTMCP_HOME=/var/lib/sas-ram-mcp`).

Important operator considerations:

- **Operator-provided `StorageClass`**: `storageClassName` is intentionally omitted in the generic PVC. Materialize an approved RWO filesystem-backed `<STORAGE_CLASS>` in your environment overlay that supports atomic rename and `fsync` semantics.
- **Why `replicas: 1` and `strategy: Recreate` are required**: RWO volumes can only be mounted by one node at a time, and `FileTreeStore` is single-writer. `strategy: Recreate` stops the old pod and releases the volume before starting the new pod.
- **Why detach/attach may take time**: when a pod moves to another node, the cloud or storage controller must cleanly detach the RWO volume from the old node before attaching it to the new node. A brief pause is normal.
- **`fsGroup` configuration**: the base manifests (`deploy/kubernetes/base/`) are `fsGroup`-neutral (omitting fixed `runAsUser`, `runAsGroup`, and `fsGroup`), whereas the `oauth-proxy` overlay (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`) explicitly sets `fsGroup: 10001` and `fsGroupChangePolicy: OnRootMismatch` so the `ReadWriteOnce` OAuth state PVC is writable by the non-root container (`10001:10001`):

```yaml
spec:
  template:
    spec:
      securityContext:
        fsGroup: 10001
```

- **OpenShift note**: `deploy/kubernetes/base/` is UID/GID/`fsGroup`-neutral by design, while the `oauth-proxy` overlay sets `fsGroup: 10001` for standard Kubernetes RWO PVC writability. OpenShift `restricted` / `restricted-v2` SCC environments may require adapting or removing fixed `fsGroup: 10001` in an environment overlay to match the namespace's allocated `fsGroup` range (never disable security controls or grant `anyuid` / `privileged` SCCs). Design compatibility is not equivalent to live validation (`LIVE-VALIDATION-PENDING`); validate arbitrary-UID admission, `0600` file persistence across restarts, and SELinux/MCS relabeling in a non-production OpenShift cluster before production rollout.
- **Do not back up this PVC**: OAuth state holds encrypted session records recoverable via re-login.

## 7. Configure the Deployment

Review `deploy/kubernetes/base/deployment.yaml` and `deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`:

- Set `image` to `<IMAGE_DIGEST>` (immutable `@sha256:` reference).
- Keep `replicas: 1` and `strategy.type: Recreate`.
- Keep all security hardening intact: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `automountServiceAccountToken: false`.
- Keep `/tmp` mounted as `emptyDir` (`64Mi`) and `/var/lib/sas-ram-mcp` mounted from `sas-ram-mcp-oauth-state`.
- Keep `SAS_RAM_MCP_JWT_SIGNING_KEY` injected via `secretKeyRef` (not `envFrom.secretRef`).

## 8. Configure the Service

`deploy/kubernetes/base/service.yaml` defines an internal `ClusterIP` Service named `sas-ram-mcp` on TCP port `8000`. Keep it internal—external traffic must enter through your TLS-terminating ingress or gateway.

## 9. Configure Ingress / `HTTPProxy`

`deploy/kubernetes/overlays/oauth-proxy/httpproxy-patch.yaml` defines path-scoped Contour `HTTPProxy` routes for `/sas-ram-mcp`, the 6 OAuth/metadata rewrite paths, and optional `/ram-mcp` (no rewrite).

- If your cluster uses a parent root `HTTPProxy` (for example, `sas-httpproxy-root`), inspect `spec.includes` before adding `sas-ram-mcp`:

```bash
kubectl -n "<NAMESPACE>" get httpproxy sas-httpproxy-root -o jsonpath='{.spec.includes}'
```

- If your cluster uses NGINX Ingress, Gateway API, or OpenShift Route instead of Contour, configure equivalent path rewrites matching the table in [deploy/kubernetes/overlays/oauth-proxy/README.md](../../../deploy/kubernetes/overlays/oauth-proxy/README.md).
- Health endpoints (`/health/live`, `/health/ready`) must remain internal-only.

## 10. Prepare NetworkPolicy (Post-Validation Hardening)

`deploy/kubernetes/networkpolicy.yaml` is intentionally excluded from `kustomization.yaml`. Prepare a local copy with your verified `<ingress-namespace>` and `<viya-public-ip>/32` (or CNI FQDN egress rule), and apply it **after** baseline OAuth and SAS RAM connectivity succeed.

- If your users connect with native VS Code CIMD, ensure egress permits TCP `443` to `<CLIENT_METADATA_HOST>` (see [06 — Visual Studio Code Setup](06-vscode.md)).
- Do not remove `NetworkPolicy` as a casual troubleshooting shortcut once hardened; diagnose the specific blocked destination or selector instead.

## 11. Render, Review, and Server-Side Dry-Run

> **Warning**: Never run `kubectl apply -k` directly against unreviewed manifests. Render to a file, inspect the YAML, snapshot any existing live resources, and run `--dry-run=server` first.

1. Snapshot existing resources (if updating an existing deployment):

```bash
mkdir -p /tmp/mcpram-snapshot
kubectl -n "<NAMESPACE>" get configmap sas-ram-mcp-config -o yaml > /tmp/mcpram-snapshot/configmap.yaml 2>/dev/null || true
kubectl -n "<NAMESPACE>" get deployment sas-ram-mcp -o yaml > /tmp/mcpram-snapshot/deployment.yaml 2>/dev/null || true
kubectl -n "<NAMESPACE>" get httpproxy sas-ram-mcp -o yaml > /tmp/mcpram-snapshot/httpproxy.yaml 2>/dev/null || true
```

2. Render your materialized overlay to a file and inspect it carefully (confirm zero `<PLACEHOLDER>` strings remain):

```bash
kubectl kustomize "<PATH_TO_YOUR_OVERLAY>" > /tmp/mcpram-rendered.yaml
grep -n '<[A-Z_]*>' /tmp/mcpram-rendered.yaml || echo "No placeholders found"
```

3. Preview the diff against the live cluster:

```bash
kubectl -n "<NAMESPACE>" diff -f /tmp/mcpram-rendered.yaml
```

4. Run a server-side dry-run:

```bash
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-rendered.yaml
```

**Expected result**:

- Every resource prints `(server dry run)` with zero validation errors.

**If this fails**:

- Fix the reported schema, namespace, or admission error in your overlay and re-run steps 2–4 before applying.

## 12. Apply in Safe Order

Apply the verified rendered manifests:

```bash
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-rendered.yaml
```

**Expected result**:

- `configmap/sas-ram-mcp-config`, `persistentvolumeclaim/sas-ram-mcp-oauth-state`, `service/sas-ram-mcp`, `deployment.apps/sas-ram-mcp`, and `httpproxy/sas-ram-mcp` are created or configured.

## 13. Watch the Rollout

Watch the Deployment rollout until the pod is ready:

```bash
kubectl -n "<NAMESPACE>" rollout status deployment/sas-ram-mcp --timeout=180s
kubectl -n "<NAMESPACE>" get pods,pvc -l app.kubernetes.io/name=sas-ram-mcp
```

**Expected result**:

- `deployment "sas-ram-mcp" successfully rolled out`
- Pod shows `1/1` `Running` and PVC `sas-ram-mcp-oauth-state` shows `Bound`.

Kubernetes `READY 1/1` confirms pod health only and does **not** prove upstream SASLogon OAuth readiness. Verify the upstream public OAuth client `sas-ram-mcp` in Step 15 before expecting external MCP sign-in to succeed.

**If this fails**:

- Inspect events with `kubectl -n "<NAMESPACE>" describe pod -l app.kubernetes.io/name=sas-ram-mcp` and logs with `kubectl -n "<NAMESPACE>" logs deployment/sas-ram-mcp`. See [07 — Troubleshooting](07-troubleshooting.md).

## 14. Validate Health Probes

Confirm internal health probes are passing on the running pod:

```bash
kubectl -n "<NAMESPACE>" get pod -l app.kubernetes.io/name=sas-ram-mcp \
  -o jsonpath='{.items[0].status.containerStatuses[0].ready}{"\n"}'
```

**Expected result**:

- Prints `true` (meaning `/health/ready` and `/health/live` on port `8000` are succeeding).

## 15. Validate OAuth Metadata

Verify both RFC 9728 Protected Resource Metadata and RFC 8414 Authorization Server Metadata over verified HTTPS (replace `<MCPRAM_HOST>` with your host; example: `mcp.example.com`):

```bash
curl --fail --silent --show-error \
  "https://<MCPRAM_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp" | jq .

curl --fail --silent --show-error \
  "https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp" | jq .
```

**Expected result**:

- Both requests return HTTP `200` JSON.
- `authorization_servers[0]` in the first document matches `issuer` in the second document (both equal `<MCPRAM_URL>`).

**If this fails**:

- Check your ingress rewrite rules for `/.well-known/oauth-authorization-server/sas-ram-mcp`.

### Upstream SASLogon OAuth Client vs. FastMCP Downstream DCR/CIMD

Keep the two OAuth layers distinct:

- **Upstream SASLogon client registration**: Public client `sas-ram-mcp` must exist in SASLogon with callback `https://<MCPRAM_HOST>/sas-ram-mcp/auth/callback` (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`; see [docs/remote-oauth-registration.md](../../remote-oauth-registration.md)). No manual SAS Environment Manager configuration is required.
- **FastMCP downstream DCR / CIMD**: MCP clients (such as `mcp-remote` via DCR or Visual Studio Code via CIMD) register against MCPRAM's `OAuthProxy`, never directly in SASLogon.

Keep the two Kubernetes installation workflows separate — do **not** combine them:

- **Automated installation (`scripts/install_k8s.py`)**: Follow [docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md). The installer manages preflight, server-side dry-run, `--apply`, upstream OAuth client verification (`SAS_ADMIN_TOKEN`), and optional `--register-oauth-client`. It requires `VIYA_HOST` and `IMAGE_REF`, uses `NS` (default `viya`) and `KUBECONFIG` as needed, and preserves `READ_ONLY` default, `WRITE` explicit opt-in, and `DESTRUCTIVE` disabled. Its `SASLOGON_CLIENT_VERIFICATION` states are `VERIFIED`, `REGISTERED`, `MISSING`, `INVALID`, and `SKIPPED`.
- **Manual Kustomize installation (this guide)**: Do **not** run `scripts/install_k8s.py --apply` after Step 12, as it would re-render and apply the stock overlay. Instead, verify the upstream SASLogon client `sas-ram-mcp` directly over verified HTTPS using an ephemeral `SAS_ADMIN_TOKEN` (and register it per [docs/remote-oauth-registration.md](../../remote-oauth-registration.md) if HTTP `404` is returned):

```bash
export SAS_ADMIN_TOKEN="<EPHEMERAL_SAS_ADMIN_TOKEN>"
curl --fail --silent --show-error \
  -H "Authorization: Bearer ${SAS_ADMIN_TOKEN}" \
  -H "Accept: application/json" \
  "<VIYA_URL>/SASLogon/oauth/clients/sas-ram-mcp" | jq .
unset SAS_ADMIN_TOKEN
```

Kubernetes `READY 1/1` does not prove OAuth authentication is functional; successful installation requires completing an authenticated MCP tool call (`ram_status` in Step 17). If browser sign-in fails with `"The application is not authorized to use SAS Logon Manager."` while the pod is `READY 1/1`, see [07 — Troubleshooting](07-troubleshooting.md).

## 16. Validate `/ram-mcp` (If Enabled)

By default (`SAS_RAM_MCP_LANDING_PAGE_ENABLED="true"`), open `https://<MCPRAM_HOST>/ram-mcp` in a browser or check headers with `curl`:

```bash
curl --fail --silent --show-error --head "https://<MCPRAM_HOST>/ram-mcp"
```

**Expected result**:

- HTTP `200` with `content-type: text/html; charset=utf-8` by default (or HTTP `404` when explicitly opted out with `SAS_RAM_MCP_LANDING_PAGE_ENABLED="false"`).
- Opening `https://mcp.example.com/ram-mcp` (example URL) confirms the configured MCP endpoint, authentication mode, active tool count (`16` default), `WRITE` state, and client compatibility notes.

> **Note**: Do **not** treat `/ram-mcp` as proof that SASLogon OAuth or SAS RAM connectivity works. Always complete Step 17 and run `ram_status` from an MCP client.

## 17. Validate the MCP Endpoint

Verify that an unauthenticated request to the MCP protocol endpoint is rejected with HTTP `401`:

```bash
curl --silent --show-error --include --request POST \
  "https://<MCPRAM_HOST>/sas-ram-mcp" \
  --header "Content-Type: application/json" \
  --data '{}'
```

**Expected result**:

- HTTP `401 Unauthorized` with a `WWW-Authenticate` header referencing Protected Resource Metadata.

Then connect an MCP client (see [03 — Google Antigravity Setup](03-antigravity.md) Option B or [06 — Visual Studio Code Setup](06-vscode.md)), complete OAuth login, and run `ram_status` (`Status: ok`, `API version: 1`) and confirm `16` default tools.

Once baseline connectivity is validated, apply your prepared `NetworkPolicy` manifests (`kubectl -n "<NAMESPACE>" apply --dry-run=server -f <networkpolicy.yaml>`, then `apply`) and re-run `ram_status` to confirm traffic still succeeds.

## 18. Rollback

If a deployment change causes a regression, roll back cleanly while **preserving** the OAuth state PVC (`sas-ram-mcp-oauth-state`) and `Secret/sas-ram-mcp-secrets` so active user sessions remain intact:

1. Validate the previous snapshot (`ConfigMap`, `Deployment` with previous immutable `@sha256:` digest, and `HTTPProxy`) with server-side dry-run:

```bash
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/configmap.yaml
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/deployment.yaml
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/httpproxy.yaml
```

2. Apply the previous snapshot:

```bash
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/configmap.yaml
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/deployment.yaml
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/httpproxy.yaml
```

3. Watch the rollback rollout and re-validate probes, OAuth metadata, and `ram_status`:

```bash
kubectl -n "<NAMESPACE>" rollout status deployment/sas-ram-mcp --timeout=180s
```

> **Warning**: Never delete `PersistentVolumeClaim/sas-ram-mcp-oauth-state` or rotate `SAS_RAM_MCP_JWT_SIGNING_KEY` during an ordinary rollback. Only reset OAuth state deliberately when recovering from state corruption or performing a planned security key rotation.
