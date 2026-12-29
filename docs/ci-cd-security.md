# Public CI/CD Supply-Chain Security Architecture

This document defines the GitHub Actions CI/CD supply-chain security architecture for `sas-ram-mcp` (`https://github.com/idsiaducki/sas-ram-mcp` -> `ghcr.io/idsiaducki/sas-ram-mcp`).

> **Published Release (`v1.0.0`)**: MCPRAM `v1.0.0` is published on GitHub Releases (`https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`) and GHCR at immutable digest `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` (frozen source commit `6ab01a956e80dbfbece3030681744e06f4f6246b`, approved RC run `52349608829`, promoted without rebuild by `Release Container to GHCR #9` under `MAINTAINER_RISK_ACCEPTED_RELEASE` recorded on `origin/release-approvals:approvals/v1.0.0/`). All public GHCR promotions are gated by `.github/workflows/prepare-release-candidate.yml` and `.github/workflows/release-ghcr.yml` with fail-closed clearance verification.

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

## 3. Three-Stage Build-Once, Review, Promote GHCR Release Architecture

Public GHCR releases use a three-stage architecture that eliminates build-vs-approval circular dependencies and guarantees **no rebuild occurs after independent review**:

### Stage 1 — Prepare Release Candidate (`.github/workflows/prepare-release-candidate.yml`)

- Triggered **exclusively** via manual `workflow_dispatch` on a protected semantic version tag `vX.Y.Z` (`authorize_rc == "PREPARE-RELEASE-CANDIDATE"`).
- Runs with strictly read-only `permissions: { contents: read }` (zero publication or signing credentials).
- Verifies `HEAD == GITHUB_SHA`, runs all static/SAST/Gitleaks/Bandit/`pip-audit`/`pytest` gates, builds `_build/image.tar` **once** (`SOURCE_COMMIT_SHA=${GITHUB_SHA}`), generates CycloneDX SBOM, unfiltered Trivy `CRITICAL,HIGH` report, provenance metadata, and `_build/rc-manifest.json`, evaluates `evaluate_container_vulnerabilities.py`, and uploads `verified-rc-bundle` with **30-day retention** (matching the maximum CVE review window).

### Stage 2 — Independent Security Review (`refs/heads/release-approvals`)

- Release approval metadata lives **outside** the frozen source commit on a dedicated protected orphan branch `refs/heads/release-approvals` under `approvals/vX.Y.Z/clearance.json` and `approvals/vX.Y.Z/openvex.json`.
- A JSON field alone is **never** accepted as proof of independent review: promotion verifies either a trusted GitHub Pull Request `APPROVED` review by a distinct GitHub user or a GitHub-verified signed commit on `release-approvals` (`--approval-evidence`), matching `independent_review.reviewer_identity` and rejecting self-approval.
- Configure branch protection on `release-approvals` (require pull request review, restrict force pushes/deletions) and tag protection on `v*`.

### Stage 3 — Promote Approved Artifact to GHCR (`.github/workflows/release-ghcr.yml`)

Triggered **exclusively** via manual `workflow_dispatch` on protected tag `vX.Y.Z` (or from `main` targeting an existing frozen tag `vX.Y.Z` without moving the tag) with `release_tag`, `rc_run_id`, `approval_mode` (`independent-review` default, or `maintainer-approved` with explicit risk acceptance and GitHub-verified maintainer commit — never represented as independent review), and explicit `authorize_release` (`PUBLISH-GHCR-RELEASE` or `PUBLISH-GHCR-MAINTAINER-APPROVED`). Never runs on pushes/PRs, never auto-deploys to Kubernetes, and **contains zero `docker build` steps**:

1. **`verify-approved-rc`** (`contents: read`, `actions: read`, `pull-requests: read`): Resolves the exact frozen tag commit (`refs/tags/${release_tag}`), checks out `refs/heads/release-approvals`, verifies the originating RC run via GitHub Actions API before download, downloads `verified-rc-bundle` from exact `rc_run_id`, verifies all SHA-256 checksums, collects trusted GitHub PR/signed-commit approval evidence, runs `evaluate_container_vulnerabilities.py`, and enforces `validate_vex_clearance.py --mode public-release --approval-mode --expected-commit --expected-tag --expected-rc-run-id --approval-evidence`.
2. **`publish-ghcr`** (`contents: read`, `actions: read`, `packages: write`, `environment: ghcr-release`, rootless pinned `SKOPEO_IMAGE`, no Docker daemon): Downloads `verified-rc-bundle` from `rc_run_id`, verifies `_build/image.tar` against both `_build/image.tar.sha256` and the `verify-approved-rc` job output checksum, promotes the exact archive to `ghcr.io/idsiaducki/sas-ram-mcp:sha-${RELEASE_SOURCE_COMMIT_SHA}` and `:${release_tag}` (never `:latest`), verifies the remote OCI manifest digest, and writes `_build/ghcr-published-image.txt` and `_build/ghcr-published-digest.txt`.
3. **`attest-and-sign`** (`contents: read`, `packages: write`, `id-token: write`, `attestations: write`, `environment: ghcr-release`): Produces three distinct, non-interchangeable supply-chain verification artifacts for `ghcr.io/idsiaducki/sas-ram-mcp@sha256:<DIGEST>`:
   - **GitHub build provenance attestation** (`actions/attest-build-provenance`): Binds the published OCI digest to the GitHub Actions workflow execution (`gh attestation verify`).
   - **Keyless Cosign OCI signature** (`cosign sign`, pinned `gcr.io/projectsigstore/cosign:v2.4.3`): Cryptographically signs the OCI manifest digest using the GitHub Actions OIDC identity (`cosign verify`).
   - **CycloneDX SBOM attestation** (`cosign attest --type cyclonedx`): Attaches the verified `_build/sbom-image.cdx.json` predicate to the OCI digest (`cosign verify-attestation --type cyclonedx`).

Keep the four release identifiers distinct when auditing a release:

| Identifier | `v1.0.0` Value | Purpose |
| --- | --- | --- |
| **Workflow execution ref** | `refs/heads/main` (`Release Container to GHCR #9`) | Ref that executed `release-ghcr.yml` and appears in the keyless Cosign OIDC certificate identity (`@refs/heads/main` when dispatched from `main`; `@refs/tags/vX.Y.Z` when dispatched on a tag) |
| **Frozen release source commit** | `6ab01a956e80dbfbece3030681744e06f4f6246b` | Immutable Git commit pointed to by tag `v1.0.0` from which the image was built |
| **Approved RC run** | `52349608829` (`prepare-release-candidate.yml`) | Read-only CI run that built `_build/image.tar`, SBOM, Trivy report, and provenance once |
| **Published OCI digest** | `sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` | Immutable GHCR manifest digest promoted by Skopeo without rebuilding |

### Recovery from Expired RC Artifacts or Reviews

If `verified-rc-bundle` expires (> 30 days) or a CVE review window expires, promotion fails closed. Re-run `prepare-release-candidate.yml` to produce a new immutable bundle, complete a fresh review on `release-approvals` bound to the new `rc_run_id` and hashes, and then dispatch `release-ghcr.yml`.

### Verifying a Published Release Image

Verify the Cosign signature, CycloneDX SBOM attestation, and GitHub build provenance attestation of the published `v1.0.0` release image before deploying. Because `Release Container to GHCR #9` promoted frozen tag `v1.0.0` from `refs/heads/main`, the `v1.0.0` signing identity ends with `@refs/heads/main` (tag-dispatched releases end with `@refs/tags/vX.Y.Z`):

```bash
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"

# 1. Keyless Cosign OCI signature verification (v1.0.0 signed by Release Container to GHCR #9 on refs/heads/main)
cosign verify "${IMAGE_REF}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/idsiaducki/sas-ram-mcp/.github/workflows/release-ghcr.yml@refs/heads/main"

# 2. CycloneDX SBOM attestation verification (distinct from image signature and build provenance)
cosign verify-attestation --type cyclonedx "${IMAGE_REF}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/idsiaducki/sas-ram-mcp/.github/workflows/release-ghcr.yml@refs/heads/main"

# 3. GitHub build provenance attestation verification
gh attestation verify "oci://${IMAGE_REF}" --owner idsiaducki
```

---

## 4. Internal CI Acceptance vs. Public Release Authorization Paths

- **Internal CI acceptance** (`security/container-vulnerability-policy.json`): Time-limited `REVIEWED_NO_FIX` entries (`<= 30` days) unblock development CI while upstream OS fixes are unavailable and automatically fail closed (`BLOCK_FIX_AVAILABLE`) when a supported fix appears. Internal CI acceptance **never** grants public-release authorization.
- **Public release authorization (`origin/release-approvals` under `approvals/vX.Y.Z/`)**: `validate_vex_clearance.py --mode public-release` requires reconciled OpenVEX evidence, non-expired review windows (`<= 30` days), exact RC artifact bindings, and one of two explicitly auditable authorization paths:
  - **`PUBLIC_RELEASE_CLEARANCE_GRANTED` (`approval_mode=independent-review`, default)**: Independent third-party security review verified via a distinct GitHub PR `APPROVED` review or GitHub-verified signed commit (self-approval rejected).
  - **`MAINTAINER_RISK_ACCEPTED_RELEASE` (`approval_mode=maintainer-approved`)**: Explicit bounded risk acceptance by the repository maintainer verified via a GitHub-verified commit on `release-approvals` and explicit `PUBLISH-GHCR-MAINTAINER-APPROVED` authorization. Maintainer approval is never represented as independent third-party review (`v1.0.0` used this path; see [docs/security/container-clearance-review.md](security/container-clearance-review.md)).
