# Container & Kubernetes Deployment Guide (`sas-ram-mcp`)

This guide documents the container build, generic Kubernetes deployment templates, path-scoped `/sas-ram-mcp` routing, pod security hardening, persistent `oauth-proxy` storage, and network isolation for running `sas-ram-mcp` over **Streamable HTTP**.

> **Safety Rule**: Replace all `<PLACEHOLDER>` values before applying manifests, complete the preflight checks in [docs/remote-deployment-runbook.md](remote-deployment-runbook.md), and for `oauth-proxy` register the public SASLogon OAuth client ([docs/remote-oauth-registration.md](remote-oauth-registration.md)) and create the Kubernetes `Secret` outside source control. Never disable TLS verification (`SAS_RAM_VERIFY_SSL=true`).

---

## 1. Deployment Profiles & Path-Scoped Route (`/sas-ram-mcp`)

`sas-ram-mcp` is ingress- and cloud-neutral across customer-managed SAS Viya, on-premises, private cloud, and public cloud Kubernetes clusters. The manifests under `deploy/kubernetes/` are generic deployment templates, not hard-coded platform dependencies.

### Recommended Profile for SAS Viya / SASLogon: `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/`)

Uses stock FastMCP `OAuthProxy` paired with path-scoped ingress rewrites under `/sas-ram-mcp`. It requires `Secret/sas-ram-mcp-secrets` (`SAS_RAM_MCP_JWT_SIGNING_KEY`, injected via `secretKeyRef`) and claims zero shared root OAuth routes. See [`deploy/kubernetes/overlays/oauth-proxy/README.md`](../deploy/kubernetes/overlays/oauth-proxy/README.md) for the complete route, rewrite, and timeout table.

### Base Profile for RFC 8414 + DCR-Compliant Authorization Servers: `resource-server` (`deploy/kubernetes/`)

Supported for Authorization Servers that publish RFC 8414 discovery at the expected path and provide a `registration_endpoint` (not recommended for SASLogon). Requires zero OAuth callback routes, zero signing-key secrets, and no PVC:

| Property | `resource-server` Value |
| --- | --- |
| Public MCP Resource URL (`SAS_RAM_MCP_BASE_URL`) | `https://<SAS_VIYA_HOST>/sas-ram-mcp` |
| FastMCP HTTP Path (`SAS_RAM_MCP_HTTP_PATH`) | `/sas-ram-mcp` |
| RFC 9728 Protected-Resource Metadata | `/.well-known/oauth-protected-resource/sas-ram-mcp` |
| OAuth Callback Route | Not required |
| Server-side Signing Secret | Not required |
| Internal Container / ClusterIP Service Port | `0.0.0.0:8000` -> Service `sas-ram-mcp:8000` |

### Root `HTTPProxy` Inclusion (Contour Environments)

Where a parent root `HTTPProxy` owns the FQDN and TLS certificate, inspect `spec.includes` before adding `sas-ram-mcp` via a targeted JSON patch rather than replacing the root object:

```bash
kubectl -n <NAMESPACE> get httpproxy sas-httpproxy-root -o jsonpath='{.spec.includes}'
kubectl -n <NAMESPACE> patch httpproxy sas-httpproxy-root --type=json \
  -p='[{"op":"add","path":"/spec/includes/-","value":{"name":"sas-ram-mcp"}}]'
```

---

## 2. Container Image Build & Supply-Chain Hygiene

- **Multi-stage Distroless build**: `Dockerfile` pins the `builder` stage to `python:3.12-slim-trixie` and the `runtime` stage to `gcr.io/distroless/cc-debian13:nonroot` by immutable multi-arch (`linux/amd64`, `linux/arm64`) SHA-256 digests. The `builder` stage installs hash-verified dependencies from [`requirements.lock`](../requirements.lock) (`pip install --require-hashes --no-deps`) and builds an isolated `--no-deps` wheel into `/opt/venv` (stripping `pip`); the `runtime` stage copies only pruned CPython `3.12.16`, `/opt/venv`, required shared libraries, and complete `/var/lib/dpkg/status.d/` metadata for Trivy and SBOM scanning — leaving no shell (`/bin/sh`), `apt`, `dpkg`, or `pip` in the runtime image while preserving the system TLS trust store.
- **Non-root image default**: `Dockerfile` declares numeric non-root `USER 10001:10001` as a portable image-level default. Generic Kubernetes manifests do not pin a fixed UID/GID so admission controllers may assign an arbitrary non-root UID.
- **Entrypoint & environment**: Exec-form `ENTRYPOINT ["sas-ram-mcp", "--transport", "streamable-http"]`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `EXPOSE 8000`, `HOME=/tmp`, `TMPDIR=/tmp`.
- **Build context hygiene (`.dockerignore`)**: Excludes `.git`, `.venv`, `.env`, `.env.*`, caches, local credentials (`credentials.json`, `.sas`, `.sas-ram-mcp`), `kubeconfig`, `tests/`, `docs/`, `deploy/`, `examples/`, and `spec/`.
- **Immutable image references**: Always pin `<IMAGE_REFERENCE>` in `Deployment` manifests to an immutable `@sha256:<digest>` rather than `:latest` or mutable tags. See [docs/dependency-management.md](dependency-management.md) and [docs/ci-cd-security.md](ci-cd-security.md).

Local container build (never pass secrets via `--build-arg`):

```bash
docker build -t sas-ram-mcp:local .
```

---

## 3. Namespace, Configuration & Secret Separation

- **Namespace**: Deploy into a dedicated namespace or an administrator-approved existing SAS Viya namespace (see [deploy/kubernetes/namespace-or-existing-namespace.md](../deploy/kubernetes/namespace-or-existing-namespace.md)).
- **Non-secret configuration (`ConfigMap`)**: [`deploy/kubernetes/base/configmap.yaml`](../deploy/kubernetes/base/configmap.yaml) holds non-secret defaults (`SAS_RAM_VERIFY_SSL=true`, `SAS_RAM_MCP_ENABLE_WRITE=false`, `SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false`, `SAS_RAM_MCP_ALLOW_RAW_BEARER=false`, timeouts, query/concurrency bounds, and OIDC discovery values).
- **Secret configuration (`Secret`, `oauth-proxy` only)**: [`deploy/kubernetes/secret.example.yaml`](../deploy/kubernetes/secret.example.yaml) is excluded from `kustomization.yaml`. Create `Secret/sas-ram-mcp-secrets` outside source control:
  ```bash
  KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
  kubectl -n <NAMESPACE> create secret generic sas-ram-mcp-secrets \
    --from-literal=SAS_RAM_MCP_JWT_SIGNING_KEY="$KEY"
  unset KEY
  ```
- **Never mounted in pods**: No `SAS_RAM_ACCESS_TOKEN`, local credential caches, or SASLogon `client_secret`.

---

## 4. Pod Security, Probes, Resources & Persistent OAuth State

- **UID/GID/`fsGroup`-neutral security context** ([`deploy/kubernetes/base/deployment.yaml`](../deploy/kubernetes/base/deployment.yaml)):
  - Pod `securityContext`: `runAsNonRoot: true`, `seccompProfile.type: RuntimeDefault` (no fixed `runAsUser`, `runAsGroup`, or `fsGroup`).
  - Container `securityContext`: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` (`/tmp` via `64Mi` `emptyDir`), `capabilities.drop: ["ALL"]` (no fixed `runAsUser` or `runAsGroup`).
  - Compatible by design with Kubernetes Pod Security Standards `restricted` and OpenShift `restricted`/`restricted-v2` SCCs without requiring `anyuid`, `privileged` SCC, or `hostPath`. Do **not** assume universal OpenShift production readiness until live validation is completed on the target platform.
- **ServiceAccount & RBAC**: `automountServiceAccountToken: false`; zero `ServiceAccount` or RBAC manifests are required.
- **Health probes**: Internal-only `GET /health/live` (liveness) and `GET /health/ready` (startup/readiness) on port `8000`, returning minimal `{"status": "ok"}` without calling upstream services or exposing configuration.
- **Browser landing page (`GET /ram-mcp`)**: Enabled by default (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true` in `configmap.yaml`, serving pre-rendered static HTML on `sas-ram-mcp:8000` via a dedicated `/ram-mcp` prefix route without rewrite in `httpproxy.yaml` and `overlays/oauth-proxy/httpproxy-patch.yaml`). When explicitly disabled (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=false`), `GET /ram-mcp` is not served (`404`). Keep the three routes distinct: `/ram-mcp` is HTML only, `/sas-ram-mcp` is MCPRAM's MCP protocol endpoint, and `/mcp` belongs to the separate official SAS Viya MCP Server (never overwritten by MCPRAM).
- **Resource defaults**: `requests: { cpu: 250m, memory: 256Mi }`, `limits: { cpu: 500m, memory: 512Mi }`.
- **Persistent `oauth-proxy` state (`replicas: 1`, `strategy: Recreate`)**:
  - The `oauth-proxy` overlay ([`pvc.yaml`](../deploy/kubernetes/overlays/oauth-proxy/pvc.yaml), [`deployment-patch.yaml`](../deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml)) mounts a cloud-neutral `ReadWriteOnce` (`1Gi`) PVC (`sas-ram-mcp-oauth-state`) at `/var/lib/sas-ram-mcp` with `FASTMCP_HOME=/var/lib/sas-ram-mcp`, explicitly sets `fsGroup: 10001` (matching the image's non-root GID `10001`) and `fsGroupChangePolicy: OnRootMismatch` so the RWO OAuth state PVC is writable in standard Kubernetes deployments, and keeps `/tmp` on `emptyDir` (`64Mi`) with `readOnlyRootFilesystem: true`. The base `resource-server` manifests (`deploy/kubernetes/base/`) remain PVC- and `fsGroup`-neutral.
  - **Filesystem ownership & OpenShift `fsGroup` adaptation**: Startup runs `verify_oauth_proxy_state_home` (writability, `fsync`/cleanup, and symlink-escape check; never numeric UID/GID inspection) and fails closed if `/var/lib/sas-ram-mcp` is not writable. In OpenShift `restricted`/`restricted-v2` SCC environments where the namespace's allocated `fsGroup` range excludes `10001`, adapt or remove the fixed `fsGroup: 10001` via an environment overlay (never disable security controls or grant `anyuid`/`privileged` SCCs). OpenShift design compatibility is not equivalent to live validation (`LIVE-VALIDATION-PENDING`).
  - **Storage portability contract**: Use a Kubernetes RWO filesystem-backed StorageClass with atomic rename/fsync semantics appropriate for FastMCP `FileTreeStore`. `storageClassName` is intentionally omitted in the generic PVC; production operators should materialize an approved StorageClass per environment (for example, cloud block-storage CSI RWO drivers or administrator-approved Ceph RBD on OpenShift).
  - **OpenShift live validation checklist (pending)**:
    1. Arbitrary UID admission under `restricted`/`restricted-v2` SCC (no `anyuid` or custom permissive SCC).
    2. Pod recreation UID stability with existing `0600` `FileTreeStore` files on the PVC.
    3. PVC writability and fail-closed startup probe verification.
    4. SELinux/MCS relabeling on mounted RWO volumes.
    5. RWO volume detach/reattach across nodes under `strategy: Recreate`.
    6. OpenShift `Route` / Ingress path rewrites for `/sas-ram-mcp` and the OAuth/AS-metadata paths.
    7. End-to-end OAuth session persistence across pod recreation and rollouts.
  - **Backups, TTL & scaling**: Do not enable automated backups or snapshots on the OAuth-state PVC. DCR registrations are bounded by `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (default `2592000` / 30 days). The RWO PVC is single-replica only (`replicas: 1`, `strategy: Recreate`); multi-replica active/active requires a future non-file shared store (for example, Redis).

### Node Placement (Operator Concern)

Node-pool taints, tolerations, and affinities are environment-specific and intentionally omitted from generic manifests. Operators wishing to keep `sas-ram-mcp` off cluster system node pools should materialize `tolerations` and `nodeAffinity` via a local overlay while preserving `strategy: Recreate` so the RWO volume detaches cleanly before reattaching on the target node.

---

## 5. NetworkPolicy & Rollback

- [`deploy/kubernetes/networkpolicy.yaml`](../deploy/kubernetes/networkpolicy.yaml) (excluded from default `kustomization.yaml`) provides optional `sas-ram-mcp-ingress` (TCP `8000` from ingress controller pods in `<ingress-namespace>`) and `sas-ram-mcp-egress` (UDP/TCP `53` to `kube-dns` and TCP `443` to `<viya-public-ip>/32`).
- Adapt egress rules if your CNI supports FQDN policies or if native OAuth CIMD requires outbound HTTPS to a client metadata host.
- See [docs/remote-deployment-runbook.md](remote-deployment-runbook.md) for rollout, verification, and rollback steps.
