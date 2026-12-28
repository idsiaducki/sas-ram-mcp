# Public CI/CD Supply-Chain Security Architecture

This document defines the GitHub Actions CI/CD supply-chain security architecture for `sas-ram-mcp` (`https://github.com/idsiaducki/sas-ram-mcp` -> `ghcr.io/idsiaducki/sas-ram-mcp`).

> **Release Clearance Status**: Public GitHub Actions workflows (`.github/workflows/ci.yml` and `.github/workflows/release-ghcr.yml`) are implemented, while public-release container security clearance (`security/v1-container-clearance.json`) remains `READY_FOR_INDEPENDENT_REVIEW` (`granted: false`). No public GHCR image is published until clearance is explicitly granted and a protected semantic version tag is released.

---

## 1. Core Supply-Chain Security Principles

- **Least-privilege GitHub token permissions**: CI runs strictly with `contents: read` (never `pull_request_target`, never `packages: write`). The release workflow sets top-level `permissions: {}` and grants `packages: write` only to `publish-ghcr` and `id-token: write` + `attestations: write` only to `attest-and-sign`. Zero long-lived Personal Access Tokens (PATs) are required.
- **Immutable GitHub Action pinning**: Every third-party `uses:` action in `.github/workflows/*.yml` is pinned by full 40-character commit SHA (never floating tags such as `@v4` or `@main`).
- **Hash-pinned Python dependencies**: [`requirements.lock`](../requirements.lock) is verified (`--require-hashes --no-deps`, `pip check`, `verify_lockfile.sh --validate`).
- **Digest-pinned multi-stage Distroless runtime**: `Dockerfile` pins both the builder (`python:3.12-slim-trixie@sha256:...`) and the Distroless runtime (`gcr.io/distroless/cc-debian13:nonroot@sha256:...`) by immutable multi-arch (`linux/amd64`, `linux/arm64`) `@sha256:` digests (`verify_base_digest.sh Dockerfile`; never `:latest`). Only pruned official CPython 3.12.16, hash-locked `/opt/venv`, and required shared libraries are copied into the runtime stage — removing `/bin/sh`, `apt`, `dpkg`, `perl`, `sqlite3`, `util-linux`, `ncurses`, `libsystemd0`, `libacl1`, and `pip`. Exact `dpkg-query` metadata is copied to `/var/lib/dpkg/status.d/` for every staged library and verified at build time so Trivy scans all remaining packages without blind spots.
- **Build once, promote same artifact**: `_build/image.tar` is built once, checksummed (`_build/image.tar.sha256`), scanned by Trivy, and promoted directly via rootless Skopeo (`scripts/ci/publish_ghcr_release.py`) without rebuilding.

---

## 2. GitHub Actions CI Workflow (`.github/workflows/ci.yml`)

Triggers on `pull_request` (`main`), `push` (`main`), and manual `workflow_dispatch` (validation only). Runs with `permissions: { contents: read }` across four independent jobs:

| Job | Checks & Artifacts | Blocking Policy |
| --- | --- | --- |
| **`static-validation`** | Shell syntax (`bash -n`), base-image digest check, `requirements.lock` hash validation, `compileall`, `ruff check .`, `ruff format --check .`, `mypy src` | Hard fail |
| **`security`** | Full-history `gitleaks` (`fetch-depth: 0`), `bandit -r src -ll -ii`, `ruff check --select S --ignore S105,S106 src/`, `pip-audit -r requirements.lock --strict`, `pip check` | Hard fail |
| **`tests`** | Full offline `pytest -v` on Python 3.12 with isolated writable `HOME` (optional OpenAPI spec tests skip cleanly when local YAML is not bootstrapped) | Hard fail |
| **`container-security`** | Builds `_build/image.tar` once (no publish), generates CycloneDX SBOM (`_build/sbom-image.cdx.json`), runs unfiltered Trivy `CRITICAL,HIGH` scan (no `--ignore-unfixed`, no `.trivyignore`), evaluates fail-closed `evaluate_container_vulnerabilities.py`, generates `_build/provenance.json`, and uploads scan/SBOM/provenance artifacts | Hard fail on `CRITICAL`, fixable `HIGH`, unreviewed `HIGH`, or expired review (`<= 30` days) |

---

## 3. Manual GHCR Release Workflow (`.github/workflows/release-ghcr.yml`)

Triggered **exclusively** via manual `workflow_dispatch` (never on ordinary pushes, never on pull requests, never auto-deploys to Kubernetes).

### Release Approval Gates

1. **Protected semantic version tag**: The workflow must be dispatched on a protected tag ref matching `^v\d+\.\d+\.\d+$` (`github.ref_type == 'tag'` and `github.ref_name == inputs.release_tag`).
2. **Explicit operator authorization**: Requires `inputs.authorize_release == "PUBLISH-GHCR-RELEASE"` (fail-closed manual authorization that works on all GitHub account plans, including personal accounts without Environment Required Reviewers).
3. **GitHub Environment (`ghcr-release`)**: `publish-ghcr` and `attest-and-sign` target the `ghcr-release` environment so Required Reviewers and deployment branch/tag rules can be enforced where supported.
4. **Public-release security clearance (`--mode public-release`)**: `build-and-validate` runs `scripts/ci/validate_vex_clearance.py --mode public-release` against `security/v1-container-clearance.json`, `security/openvex/v1.0.0.json`, and `security/container-vulnerability-policy.json`, failing closed unless `approval_state == "PUBLIC_RELEASE_CLEARANCE_GRANTED"` and `public_release_clearance.granted == true`.

### Build-Once Promotion, Naming, Signing & Verification

1. **`build-and-validate`** (`contents: read`): Runs static, security, and test gates, builds `_build/image.tar` once with `--build-arg SOURCE_COMMIT_SHA=${GITHUB_SHA}`, generates `_build/image.tar.sha256`, CycloneDX SBOM, unfiltered Trivy scan, provenance metadata, and enforces both CVE policy and public-release clearance.
2. **`publish-ghcr`** (`contents: read`, `packages: write`, rootless pinned `SKOPEO_IMAGE`, no Docker daemon):
   - Verifies `_build/image.tar` matches `_build/image.tar.sha256` before authentication.
   - Authenticates to `ghcr.io` using short-lived `GITHUB_TOKEN` via a temporary `0600` authfile inside a `0700` directory (zeroed and deleted in `finally`).
   - Promotes the exact `_build/image.tar` to `ghcr.io/idsiaducki/sas-ram-mcp:sha-${GITHUB_SHA}` and `ghcr.io/idsiaducki/sas-ram-mcp:<vX.Y.Z>` (never `:latest`).
   - Verifies the remote OCI manifest digest (`skopeo inspect --format {{.Digest}}`) against the OCI manifest digest from `skopeo copy --digestfile` (never comparing raw `image.tar` SHA-256 to the OCI manifest digest) and writes `_build/ghcr-published-image.txt` and `_build/ghcr-published-digest.txt`.
3. **`attest-and-sign`** (`contents: read`, `packages: write`, `id-token: write`, `attestations: write`):
   - Publishes a GitHub Artifact Attestation (`actions/attest-build-provenance`) bound strictly to the published OCI manifest digest.
   - Signs `ghcr.io/idsiaducki/sas-ram-mcp@sha256:<DIGEST>` with keyless Cosign OIDC (`gcr.io/projectsigstore/cosign:v2.4.3`) and attaches the CycloneDX SBOM predicate (`cosign attest --type cyclonedx`).

### Verifying a Published Release Image

Once a public release digest is published, verify its signature and provenance before deploying:

```bash
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:<PUBLISHED_SHA256_DIGEST>"

cosign verify "${IMAGE_REF}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\\.com/idsiaducki/sas-ram-mcp/\\.github/workflows/release-ghcr\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$"

gh attestation verify "oci://${IMAGE_REF}" --owner idsiaducki
```

---

## 4. Internal CI Acceptance vs. Public Release Security Clearance

- **Internal CI acceptance** (`security/container-vulnerability-policy.json`): Time-limited `REVIEWED_NO_FIX` entries (`<= 30` days) unblock development CI while upstream OS fixes are unavailable and automatically fail closed (`BLOCK_FIX_AVAILABLE`) when a supported fix appears.
- **Public release security clearance** (`security/v1-container-clearance.json` + `security/openvex/v1.0.0.json`): Internal CI acceptance **never** grants public-release clearance. Public releases require reconciled OpenVEX evidence, non-expired review windows, exact artifact bindings, and explicit `PUBLIC_RELEASE_CLEARANCE_GRANTED`.
