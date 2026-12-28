# Kubernetes Deployment Templates (`sas-ram-mcp`)

> **Status**: Dual-mode generic Kubernetes/Contour templates. The **`oauth-proxy` overlay** (`overlays/oauth-proxy/`) is recommended for SAS Viya / SASLogon; the base **`resource-server`** profile is supported for RFC 8414 + DCR-compliant Authorization Servers. **Replace all `<PLACEHOLDER>` values before applying.**

## Deployment Profiles

### 1. Recommended Profile for SAS Viya / SASLogon: `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/`)

- [overlays/oauth-proxy/README.md](overlays/oauth-proxy/README.md): Kustomize overlay switching `SAS_RAM_MCP_AUTH_MODE=oauth-proxy` (stock FastMCP `OAuthProxy`), attaching the signing-key Secret (`SAS_RAM_MCP_JWT_SIGNING_KEY`, see [secret.example.yaml](secret.example.yaml)), mounting a cloud-neutral `ReadWriteOnce` PVC (`sas-ram-mcp-oauth-state`), and configuring path-scoped OAuth/AS-metadata rewrites under `/sas-ram-mcp` without claiming shared root OAuth routes.

### 2. Base Profile for RFC 8414 + DCR-Compliant Authorization Servers: `resource-server` (`deploy/kubernetes/base/`)

Not recommended for SASLogon (which does not publish RFC 8414 metadata at the expected path and omits `registration_endpoint`), but supported for compliant Authorization Servers:

- [base/configmap.yaml](base/configmap.yaml): `SAS_RAM_MCP_AUTH_MODE=resource-server`, `SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp`, `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`, `SAS_RAM_VERIFY_SSL=true`, write/destructive/raw-bearer disabled, optional `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`.
- [base/deployment.yaml](base/deployment.yaml): UID/GID/`fsGroup`-neutral non-root (`runAsNonRoot: true`, no fixed `runAsUser`/`runAsGroup`/`fsGroup`; the container image retains numeric non-root `USER 10001:10001` as its image-level default), read-only rootfs, `RuntimeDefault` seccomp, `ALL` capabilities dropped, `allowPrivilegeEscalation: false`, `automountServiceAccountToken: false`, no ServiceAccount/RBAC, no `anyuid`/privileged SCC requirement, **no signing-key Secret or PVC required** in `resource-server` mode, `replicas: 1`, `strategy: Recreate`, `requests: 250m/256Mi`, `limits: 500m/512Mi`, `/health/live` and `/health/ready` probes.
  - Compatible by design with Kubernetes PSS `restricted` and OpenShift `restricted`/`restricted-v2`-style admission (where admission may assign a runtime UID/security context; OpenShift live validation remains pending). Environments that require a specific UID/GID/`fsGroup` may materialize it in an environment-specific overlay.
- [base/service.yaml](base/service.yaml): Internal `ClusterIP` service on port `8000`.
- [base/httpproxy.yaml](base/httpproxy.yaml): Child Contour `HTTPProxy` (`ingressClassName: contour`, no `virtualhost`/TLS) routing **only** `/sas-ram-mcp`, `/.well-known/oauth-protected-resource/sas-ram-mcp`, and `/ram-mcp` (no callback route, no shared root OAuth routes, and no external `/health/*` routes).
- [base/kustomization.yaml](base/kustomization.yaml): Base Kustomize assembly (`configmap.yaml`, `deployment.yaml`, `service.yaml`, `httpproxy.yaml`).

### Optional Post-Deployment Hardening

- [networkpolicy.yaml](networkpolicy.yaml): Excluded from default `kustomization.yaml`; defines `sas-ram-mcp-ingress` and `sas-ram-mcp-egress`. Apply after verifying baseline OAuth and SAS RAM connectivity following [docs/remote-deployment-runbook.md](../../docs/remote-deployment-runbook.md).
- [namespace-or-existing-namespace.md](namespace-or-existing-namespace.md): Guidance on selecting a dedicated namespace or an approved existing namespace.

See [docs/remote-deployment-runbook.md](../../docs/remote-deployment-runbook.md), [docs/container-and-kubernetes.md](../../docs/container-and-kubernetes.md), [docs/remote-oauth-registration.md](../../docs/remote-oauth-registration.md), and [docs/client-compatibility.md](../../docs/client-compatibility.md) for deployment, storage, OAuth registration, and client validation procedures.
