# Deployment Artifacts (`sas-ram-mcp`)

This directory contains generic Kubernetes and Contour deployment templates for running `sas-ram-mcp` remotely over **Streamable HTTP**.

- **Recommended for SAS Viya / SASLogon (`oauth-proxy`)**: [`deploy/kubernetes/overlays/oauth-proxy/`](kubernetes/overlays/oauth-proxy/README.md) — stock FastMCP `OAuthProxy` + path-scoped ingress rewrites under `/sas-ram-mcp` (claims zero shared root OAuth routes).
- **Supported for RFC 8414 + DCR-Compliant Authorization Servers (`resource-server`)**: [`deploy/kubernetes/`](kubernetes/README.md) — base `resource-server` profile (RFC 9728 metadata + direct JWT verification; no signing-key Secret, callback route, or PVC required).
- **Optional Post-Deployment Hardening**: [`deploy/kubernetes/networkpolicy.yaml`](kubernetes/networkpolicy.yaml) (excluded from default `kustomization.yaml`).

See [docs/remote-deployment-runbook.md](../docs/remote-deployment-runbook.md), [docs/container-and-kubernetes.md](../docs/container-and-kubernetes.md), [docs/remote-oauth-registration.md](../docs/remote-oauth-registration.md), and [docs/client-compatibility.md](../docs/client-compatibility.md) for deployment, storage, OAuth registration, and client validation guidance.
