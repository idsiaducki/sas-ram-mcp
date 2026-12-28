# Namespace Guidance

Deploy `sas-ram-mcp` into either a **dedicated namespace** or an **administrator-approved existing namespace** (represented by `<NAMESPACE>` in these manifests) according to your cluster's governance model:

- **Existing SAS Viya namespace**: Simplifies Contour child `HTTPProxy` inclusion, shared enterprise CA bundle alignment, and namespace-scoped `NetworkPolicy` selectors where cluster administrators permit co-location.
- **Dedicated namespace**: Isolates workloads, quotas, and RBAC boundaries when cross-namespace ingress delegation is configured.

Do not hard-code namespace assumptions into generic manifests. Replace `<NAMESPACE>` in `kustomization.yaml` (or pass `-n <NAMESPACE>`) with the approved target namespace before applying.
