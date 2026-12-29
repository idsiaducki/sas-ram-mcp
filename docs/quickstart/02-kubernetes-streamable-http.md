# MCPRAM Quickstart — Kubernetes Streamable HTTP

Deploy MCPRAM as a shared remote Streamable HTTP server on Kubernetes with FastMCP `OAuthProxy` and SASLogon. For single-user workstation use without Kubernetes, see [01-local-stdio.md](01-local-stdio.md). For step-by-step multilingual guides, compatibility notes, and full troubleshooting, see [docs/guides/README.md](../guides/README.md), [COMPATIBILITY.md](../../COMPATIBILITY.md), and [TROUBLESHOOTING.md](../../TROUBLESHOOTING.md).

## Container Distribution (GHCR)

Public MCPRAM container images are distributed via GitHub Container Registry (GHCR) using immutable `@sha256:` digests (see [docs/ci-cd-security.md](../ci-cd-security.md) for release approval gates, SBOM/provenance, and Cosign signature verification):

- **Source Repository**: `https://github.com/idsiaducki/sas-ram-mcp`
- **GitHub Release (`v1.0.0`)**: `https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`
- **Container Registry**: `ghcr.io/idsiaducki/sas-ram-mcp`
- **Immutable Image Reference (`v1.0.0`)**: `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` *(always deploy the exact 64-character lowercase SHA-256 digest from an approved release and never deploy `:latest` or mutable tags)*

## Authentication & Operating Modes

- **`oauth-proxy` (recommended for SAS Viya / SASLogon)**: Bridges RFC 8414 discovery, RFC 7591 Dynamic Client Registration (DCR), and OAuth CIMD using stock FastMCP `OAuthProxy` with encrypted `FileTreeStore` state on a `ReadWriteOnce` PVC.
- **`resource-server` (for RFC 8414 + DCR-compliant Authorization Servers)**: Validates `RS256` JWTs directly via JWKS without a signing secret or PVC (see [docs/remote-deployment-runbook.md](../remote-deployment-runbook.md)).

| Mode | `SAS_RAM_MCP_ENABLE_WRITE` | `SAS_RAM_MCP_ENABLE_DESTRUCTIVE` | Tools |
| --- | --- | --- | --- |
| **READ_ONLY** *(default)* | `false` | `false` | `16` read-only and query tools |
| **READ_ONLY + WRITE** *(opt-in)* | `true` | `false` | `21` tools (`16` read-only + `5` write) |

`READ_ONLY` is available in both modes. `WRITE` tools are exposed only on explicit opt-in, execute under the authenticated user's SAS Viya permissions, and never run automatically. `DESTRUCTIVE` remains disabled in both modes.

- **Browser landing page (default on)**: `https://<VIYA_HOST>/ram-mcp` — static informational HTML only (pass `--disable-landing-page` to opt out).
- **MCP protocol endpoint**: `https://<VIYA_HOST>/sas-ram-mcp` — strictly separate from `/ram-mcp` and from `/mcp`.

## 1. Obtain Source and Set Variables (`RUN ON WORKSTATION / BASTION`)

Clone `main` to get the latest hardened `scripts/install_k8s.py` (with `SASLOGON_CLIENT_VERIFICATION` contract validation); it deploys the same unchanged immutable `v1.0.0` GHCR image built from frozen tag `v1.0.0` (`6ab01a956e80dbfbece3030681744e06f4f6246b`):

```bash
git clone https://github.com/idsiaducki/sas-ram-mcp.git && cd sas-ram-mcp
```

```bash
export KUBECONFIG="/tmp/<YourEnvironment-kubeConfig.txt>"
export NS="viya"
export VIYA_HOST="<VIYA_HOST>"
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"
export ENABLE_WRITE="false"
```

| Variable | Requirement | Default | Purpose |
| --- | --- | --- | --- |
| `KUBECONFIG` | OPTIONAL | *(kubectl default)* | Target Kubernetes cluster kubeconfig (optional when `kubectl` already has a valid default context) |
| `NS` | OPTIONAL | `viya` | Approved Kubernetes namespace |
| `VIYA_HOST` | **REQUIRED** | *(none)* | Target SAS Viya HTTPS FQDN (verified against `sas-httpproxy-root`) |
| `IMAGE_REF` | **REQUIRED** | *(none)* | Immutable `@sha256:` image reference (64 lowercase hex chars; never `:latest`) |
| `ENABLE_WRITE` | OPTIONAL | `false` | `false` (`READ_ONLY`, `16` tools) or `true` (`READ_ONLY + WRITE`, `21` tools) |
| `LANDING_PAGE_ENABLED` | OPTIONAL | `true` | `true` (`/ram-mcp` enabled) or `false` (explicit opt-out) |
| `SAS_ADMIN_TOKEN` | OPTIONAL *(admin)* | *(unset)* | Ephemeral admin bearer token used to verify the upstream SASLogon client `sas-ram-mcp` (and register it when `--register-oauth-client` is passed) |

## 2. Read-Only Dry-Run (`RUN ON WORKSTATION / BASTION`)

Always run the read-only dry-run first. It makes **zero changes** to Kubernetes or SASLogon and validates variable syntax, 64-character `@sha256:` digest (`scripts/validate_image_digest.py`), `HTTPProxy/sas-httpproxy-root` FQDN match, SASLogon OIDC discovery over verified TLS, Kustomize rendering (`deploy/kubernetes/overlays/oauth-proxy`), and `kubectl apply --dry-run=server`:

```bash
python3 scripts/install_k8s.py
```

- **Success**: Prints the Installation Plan with `Server Dry-Run : PASSED`, `OAuth Verification : SASLOGON_CLIENT_VERIFICATION=<STATE>`, and `DRY-RUN COMPLETE: No Kubernetes resources were modified.`
- **Important**: If `SAS_ADMIN_TOKEN` is unset, the installer reports `SASLOGON_CLIENT_VERIFICATION=SKIPPED`. Kubernetes `READY 1/1` does **not** prove upstream OAuth readiness — external MCP authentication may fail until the upstream SASLogon public OAuth client `sas-ram-mcp` is verified or registered.
- **Failure**: Stops immediately before any mutation. Fix the reported cause and re-run.

## 3. Apply Installation (`RUN ON WORKSTATION / BASTION`)

Apply the validated installation with explicit authorization (`--apply`):

```bash
python3 scripts/install_k8s.py --apply
```

To explicitly enable `READ_ONLY + WRITE` (`21` tools):

```bash
python3 scripts/install_k8s.py --apply --enable-write
```

What `--apply` does (preserving existing SAS Viya resources and `/mcp`):

1. Creates `Secret/sas-ram-mcp-secrets` with a generated 48-byte signing key via `stdin` (`kubectl create -f -`) **only if missing** (never passes secrets in CLI arguments).
2. Applies `ConfigMap/sas-ram-mcp-config`, `PersistentVolumeClaim/sas-ram-mcp-oauth-state`, `Service/sas-ram-mcp`, `Deployment/sas-ram-mcp`, and child `HTTPProxy/sas-ram-mcp`.
3. Waits for `deployment/sas-ram-mcp` to report **`READY 1/1`** (`/health/ready` passing).
4. Backs up `sas-httpproxy-root` (`0600`) and appends `{"name":"sas-ram-mcp"}` to `spec.includes` via JSON `add` patch **only if absent**.

### Upstream SASLogon OAuth Client vs. FastMCP Downstream DCR/CIMD

MCPRAM uses two distinct OAuth layers:

- **Upstream SASLogon client registration** *(one-time per SAS Viya host)*: Public client `sas-ram-mcp` (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`, callback `https://<VIYA_HOST>/sas-ram-mcp/auth/callback`). No manual SAS Environment Manager configuration is required.
- **FastMCP downstream DCR / CIMD** *(automatic per MCP client)*: MCP clients such as `mcp-remote` (RFC 7591 DCR) or Visual Studio Code (CIMD) register against MCPRAM's `OAuthProxy` — never in SASLogon.

When `SAS_ADMIN_TOKEN` is set, `scripts/install_k8s.py` verifies the upstream `sas-ram-mcp` client via the SASLogon REST API. Registration remains optional and explicit (`--register-oauth-client`), registers only when absent (never overwriting an existing client), and verifies the created client with a subsequent `GET`.

| `SASLOGON_CLIENT_VERIFICATION` | Meaning |
| --- | --- |
| `VERIFIED` | Existing upstream `sas-ram-mcp` client passed full contract validation and was preserved. |
| `SKIPPED` | `SAS_ADMIN_TOKEN` was not set; upstream OAuth client was not verified (Kubernetes `READY 1/1` does not prove OAuth readiness). |
| `MISSING` | Upstream `sas-ram-mcp` client returned HTTP `404`. Fails closed without `--register-oauth-client`, or plans registration during dry-run with `--register-oauth-client`. |
| `INVALID` | Existing client failed contract validation (exact mismatched property reported) or SASLogon returned an unexpected response; fails closed before Kubernetes apply. |
| `REGISTERED` | Missing client was registered with `--apply --register-oauth-client` and passed post-registration `GET` verification. |

Verify the upstream client without mutating Kubernetes or SASLogon:

```bash
export SAS_ADMIN_TOKEN="<EPHEMERAL_SAS_ADMIN_TOKEN>"
python3 scripts/install_k8s.py && unset SAS_ADMIN_TOKEN
```

### Optional Flags

- **`--register-oauth-client`** *(one-time SAS Viya administrator step)*: Explicitly registers the public SASLogon OAuth client `sas-ram-mcp` (`allowpublic: true`, PKCE `S256`, callback `https://<VIYA_HOST>/sas-ram-mcp/auth/callback`) if absent and verifies it via `GET` (never overwrites an existing client). Load an ephemeral admin bearer token into `SAS_ADMIN_TOKEN` and unset it immediately afterward:
  ```bash
  export SAS_ADMIN_TOKEN="<EPHEMERAL_SAS_ADMIN_TOKEN>"
  python3 scripts/install_k8s.py --apply --register-oauth-client && unset SAS_ADMIN_TOKEN
  ```
- **`--disable-landing-page`**: Disables `GET /ram-mcp` (`HTTP 404`) while keeping `/sas-ram-mcp` active.
- **`--enable-write`** *(or `ENABLE_WRITE="true"`)*: Explicitly enables `READ_ONLY + WRITE` (`21` tools); `DESTRUCTIVE` remains disabled.

## 4. Verify Endpoints

Run over verified TLS (never use `curl -k`):

```bash
curl -sS -o /dev/null -w 'landing=%{http_code}\n' "https://${VIYA_HOST}/ram-mcp"
curl -sS -o /dev/null -w 'metadata=%{http_code}\n' "https://${VIYA_HOST}/.well-known/oauth-protected-resource/sas-ram-mcp"
curl -sS -o /dev/null -w 'mcp_unauth=%{http_code}\n' -X POST "https://${VIYA_HOST}/sas-ram-mcp" -H "Content-Type: application/json" -d '{}'
```

Expected: `landing=200` (or `404` if `--disable-landing-page`), `metadata=200`, `mcp_unauth=401`.

## 5. Connect and Test (`RUN ON MCP CLIENT`)

Add this entry to your MCP client configuration (replace `<VIYA_HOST>`):

```json
{
  "mcpServers": {
    "sas-ram-remote": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote@0.17.1",
        "https://<VIYA_HOST>/sas-ram-mcp"
      ]
    }
  }
}
```

1. Reload MCP servers and complete browser SASLogon sign-in and FastMCP consent.
2. Run `tools/list` — expected: `16` tools (`READ_ONLY`) or `21` tools (`READ_ONLY + WRITE`).
3. Invoke `ram_status` — expected: `status: "ok"` and API `version: "1"`.

## Security Considerations & Common Failures

- **Hardened Distroless runtime (`linux/amd64`, `linux/arm64`)**: The container runs as non-root `10001:10001` on `gcr.io/distroless/cc-debian13:nonroot` with a read-only root filesystem, dropped Linux capabilities, and no shell (`/bin/sh`), `apt`, `dpkg`, `sqlite3`, or `util-linux`. This minimizes OS package attack surface while preserving full Trivy/SBOM visibility via `/var/lib/dpkg/status.d/` metadata (only core runtime libraries such as `libc6`, `libssl3t64`, and `libgcc-s1` remain).
- **Debugging without a shell**: Because the runtime image intentionally contains no shell or package manager, `kubectl exec ... -- sh` is not available. Inspect pods using `kubectl logs -n "${NS}" deploy/sas-ram-mcp`, HTTP probes (`/health/live`, `/health/ready`), `kubectl describe pod`, or Kubernetes ephemeral debug containers (`kubectl debug -it <pod> --image=<approved-debug-image> --target=sas-ram-mcp`).
- Always enforce `SAS_RAM_VERIFY_SSL=true`, pin images by `@sha256:` digest, keep `SAS_RAM_MCP_JWT_SIGNING_KEY` outside Git, and review optional [`deploy/kubernetes/networkpolicy.yaml`](../../deploy/kubernetes/networkpolicy.yaml) and [docs/threat-model.md](../threat-model.md).

| Issue | Likely Cause | Action |
| --- | --- | --- |
| `ImagePullBackOff` on pod | Cluster cannot reach `ghcr.io` or invalid image digest | Confirm cluster egress/registry access to `ghcr.io/idsiaducki/sas-ram-mcp` (or your mirrored registry) and verify the exact `@sha256:` digest; never use `:latest`. |
| `FQDN mismatch` in dry-run | `KUBECONFIG` points to a different cluster than `VIYA_HOST` | Verify `KUBECONFIG` and `VIYA_HOST` before retrying. |
| `"The application is not authorized to use SAS Logon Manager."` or unknown client | Upstream SASLogon public client `sas-ram-mcp` is missing or misconfigured (Kubernetes `READY 1/1` does not validate SASLogon client registration) | Run `scripts/install_k8s.py` with `SAS_ADMIN_TOKEN` to verify; if `MISSING`, run Step 3 once with `--apply --register-oauth-client` and `unset SAS_ADMIN_TOKEN`. |
| `"Client Not Registered"` in `mcp-remote` | Signing key rotated or OAuth PVC reset | Clear local client cache (`rm -rf ~/.mcp-auth`) and reconnect. |
