# Container Security Clearance Review Package — SAS RAM MCP Server

> **Status**: **`READY_FOR_INDEPENDENT_REVIEW`** (`2026-12-02` Reconciled Evidence; **`PUBLIC_RELEASE_CLEARANCE` — NOT GRANTED**)
>
> **Internal Deployment Policy State**: **`PASS_WITH_REVIEWED_HIGH_RISK`** (`INTERNAL_DEPLOYMENT_APPROVED_WITH_REVIEWED_HIGH_RISK` — controlled internal deployment only)
>
> **Public Release Clearance State**: **`PENDING_INDEPENDENT_SECURITY_REVIEW`** (`public_release_clearance.granted: false`; public-release validator mode intentionally **BLOCKS** until formal independent security sign-off)
>
> **VEX Governance Notice**: Creating [`security/openvex/v1.0.0.json`](../../security/openvex/v1.0.0.json) and [`security/v1-container-clearance.json`](../../security/v1-container-clearance.json) **does NOT grant public-release clearance** and does **NOT** suppress raw Trivy output. Review expiration is bound fail-closed to **`2026-12-26`** (`<= 30` days).
>
> **Reviewed Operational Risk Decision (`2026-11-26`, re-verified `2026-12-02`)**: Container security findings were reviewed with an independent SAS colleague. The agreed operational risk decision for controlled internal deployment is:
> - **Remediate supported fixes**: `CRITICAL` findings and any `HIGH` finding with a supported fixed version remain strictly blocking (`BLOCK_CRITICAL`, `BLOCK_FIX_AVAILABLE`). `CVE-2026-124851` (`libzstd1`) is `REMEDIATED`.
> - **Do not hide unfixable HIGH findings**: All `13` remaining unique unfixed Debian `trixie` OS `HIGH` CVEs remain fully visible in raw Trivy output (`_build/trivy-image.json`, retained `when: always`), documented in [docs/security/container-cve-review.md](container-cve-review.md), and tracked in [`security/container-vulnerability-policy.json`](../../security/container-vulnerability-policy.json) with a **30-day review expiry** (`2026-12-26`).
> - **Fail-closed policy enforcement**: Controlled internal progress may proceed (`PASS_WITH_REVIEWED_HIGH_RISK`) **only** while `0` `CRITICAL` exist, `0` fixable `HIGH` exist, and every active `HIGH` finding has a non-expired `REVIEWED_NO_FIX` disposition. Any new, unreviewed, expired, or newly fixable `HIGH` immediately blocks CI (`scripts/ci/evaluate_container_vulnerabilities.py`).
> - **Scope disclaimer**: This is a reviewed operational risk decision for controlled internal deployment—not a formal security certification, penetration test, exhaustive external audit, regulatory attestation, or claim that unfixed HIGH CVEs are harmless. It does **not** grant `PUBLIC_RELEASE_CLEARANCE`.

---

## 1. Project Clearance States & Vulnerability Disposition Model

| State | Meaning | Authorizes Controlled Internal Deployment? | Authorizes Public Release? |
| --- | --- | --- | --- |
| `BLOCKED_UPSTREAM` | No acceptable fixed official base and no approved reproducible package remediation exists for fixed-version blockers. | **No** | **No** |
| `REMEDIATION_CANDIDATE_READY` | A reproducible candidate fixes the known-fix blocker and passes functional validation, but review package is incomplete. | **No** | **No** |
| `SECURITY_REVIEW_READY` | Known-fix blockers are remediated and verified, review package is complete, and remaining unfixed CVEs await review. | **No** | **No** |
| `INTERNAL_DEPLOYMENT_APPROVED_WITH_REVIEWED_HIGH_RISK` | `0` CRITICAL, `0` fixable HIGH, and all remaining unfixed HIGH CVEs carry active (`<= 30 days`) reviewed risk acceptance in `security/container-vulnerability-policy.json` (visible, never hidden). | **Yes (controlled internal)** | **No** |
| `PUBLIC_RELEASE_CLEARANCE` | Full pre-public independent security review complete; publisher metadata, signing/provenance, and public-release vulnerability posture formally approved. | **Yes** | **Yes (only state that authorizes public release)** |

### Explicit Vulnerability Dispositions (`scripts/ci/evaluate_container_vulnerabilities.py`)

| Disposition | Conditions | CI Outcome |
| --- | --- | --- |
| `BLOCK_CRITICAL` | Any `CRITICAL` vulnerability present | **BLOCK** (exit `1`) |
| `BLOCK_FIX_AVAILABLE` | `HIGH` vulnerability with non-empty `FixedVersion` OR Trivy `Status == "fixed"` (even if previously accepted as `REVIEWED_NO_FIX`) | **BLOCK** (exit `1`) |
| `UNREVIEWED_HIGH` | `HIGH` vulnerability absent from `reviewed_highs`, materially changed, or expired (`today > expires`) | **BLOCK** (exit `1`) |
| `REVIEWED_NO_FIX` | `HIGH` vulnerability with no supported remediation (empty `FixedVersion` and Trivy no-fix status such as `affected`/`fix_deferred`/`will_not_fix`/`end_of_life`), explicitly documented in `container-cve-review.md` and active (`<= 30 days`) in `security/container-vulnerability-policy.json` | Visible in Trivy JSON + `PASS_WITH_REVIEWED_HIGH_RISK` |
| `REMEDIATED` | Prior fixed-version vulnerability remediated (`CVE-2026-124851`); preserved in `remediated_history` and barred from `reviewed_highs` | Historical record; no active block |

---

## 2. Scope & Selected Application Image Candidate

- **Selected Base Image**: `python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b` (`3.12.16-slim-trixie`, Debian `13.8`; `linux/amd64` manifest digest `sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`, created `2026-11-24T04:53:37Z`).
- **Official Refresh Check (`2026-11-26`)**: Verified via `docker buildx imagetools inspect python:3.12-slim-trixie` — no newer official multi-arch digest exists yet.
- **Fixed-Version Blocker Remediation (`CVE-2026-124851`, `libzstd1`)**:
  - **Selected Strategy (Option C — HTTPS Debian Security)**: Surgical, exact-version-pinned install (`libzstd1=1.5.7+dfsg-1+deb13u1`) from official `https://deb.debian.org/debian-security` (`trixie-security/main`, TLS-verified via `ca-certificates`, GPG-verified via `/usr/share/keyrings/debian-archive-keyring.pgp`, `--no-install-recommends`, post-install `dpkg-query` exact-version assertion, temporary sources and `/var/lib/apt/lists/*` removed; **no** `apt-get upgrade` and **zero** insecure APT flags).
  - **Exact Properties Supported by Evidence**: `VERSION-PINNED`, `GPG-VERIFIED`, `NARROWLY SCOPED`, `FAIL-CLOSED`, `MUTABLE-REPOSITORY DEPENDENT` (not `SNAPSHOT-PINNED`, not `ARTIFACT-HASH VERIFIED` by Dockerfile).
  - **Options Evaluated & Rejected**:
    - *Option A (`https://snapshot.debian.org/archive/debian-security/20261124T215723Z`)*: Verified available, but rejected due to severe snapshot throttling (~9 min single `apt-get update`) and short `InRelease` `Valid-Until: 2026-12-01T21:56:49Z` (5-day expiry requiring weakening `Acquire::Check-Valid-Until=false`).
    - *Option B (Direct `.deb` + SHA-256)*: Verified hashes (`amd64`, `arm64`), but rejected because `dpkg -i` bypasses live APT GPG metadata verification, hard-codes per-architecture hashes, and still relies on mutable pool retention.
  - **Cryptographic Verification vs. Residual Reproducibility Limitation**:
    - *Cryptographically verified*: TLS transport to `deb.debian.org` + Debian archive GPG signature chain (`InRelease` -> `Packages` -> `.deb` SHA-256 verified by APT).
    - *What remains mutable*: `deb.debian.org/debian-security` is a live mutable repository. Rebuild reproducibility is **limited operational reproducibility** (conditional on `libzstd1=1.5.7+dfsg-1+deb13u1` remaining published in `trixie-security`); if Debian supersedes it, future rebuilds fail closed rather than silently drifting. Bit-for-bit deterministic rebuilds are **not** claimed.
  - **Package Delta**: Exactly **1** package upgraded (`libzstd1` `1.5.7+dfsg-1` -> `1.5.7+dfsg-1+deb13u1`), `0` newly installed, `0` removed; total OS packages unchanged at `87`.
  - **Temporary Lifecycle & Review Trigger**: Temporary workaround only. Remove the surgical `Dockerfile` layer immediately once an official `python:3.12-slim-trixie` multi-arch digest ships with `libzstd1 >= 1.5.7+dfsg-1+deb13u1` (monitored via [`scripts/ci/check_base_refresh.sh`](../../scripts/ci/check_base_refresh.sh)), or re-review immediately if `1.5.7+dfsg-1+deb13u1` is superseded in `trixie-security`.
- **Final Application Image Comparison (Complete Built Images)**:

| Metric | Committed Baseline (Pre-Fix) | Selected Candidate (`libzstd1` Fix) |
| --- | --- | --- |
| **Debian / Python** | Debian `13.8` / Python `3.12.16` | Debian `13.8` / Python `3.12.16` |
| **OS Packages / Locked Python Deps** | `87` OS / `63` locked runtime (`65` venv dists) | `87` OS / `63` locked runtime (`65` venv dists) |
| **Final Image Size** | `333,031,322` B (~317.6 MiB) | `334,745,493` B (~319.2 MiB) |
| **`libzstd1` Version** | `1.5.7+dfsg-1` | `1.5.7+dfsg-1+deb13u1` |
| **CRITICAL / Python CVEs** | `0` / `0` | `0` / `0` |
| **HIGH Rows / Unique HIGH CVEs** | `54` / `14` | `53` / `13` |
| **Fixed HIGH / Unfixed HIGH** | `1` (`CVE-2026-124851`) / `13` | **`0`** / `13` |
| **CycloneDX SBOM Components** | `155` | `155` |
| **Smoke Contract** | Non-root `10001`, RO rootfs, health, RFC 9728, `401` | All **PASS** |

- **Detailed Per-CVE Applicability Evidence**: See [docs/security/container-cve-review.md](container-cve-review.md) (`1` `REMEDIATED`, `1` `AFFECTED_MITIGATED` [`CVE-2026-54369` / `libacl1`], `12` `NOT_AFFECTED_CANDIDATE`).

---

## 3. Independent Review Package Index (`2026-12-02`)

Before granting `PUBLIC_RELEASE_CLEARANCE_GRANTED`, the independent security reviewer inspects the tracked definitions below alongside the externally retrieved immutable CI evidence (never committed to Git):

### Tracked Repository Files

- [`Dockerfile`](../../Dockerfile) — digest-pinned `python:3.12-slim-trixie`, non-root `10001:10001`, temporary `libzstd1=1.5.7+dfsg-1+deb13u1` remediation (`KEEP`).
- [`requirements.lock`](../../requirements.lock) — 63 hash-pinned Python runtime dependencies (`0` vulnerabilities via `pip-audit==2.9.0`).
- [`deploy/kubernetes/base/deployment.yaml`](../../deploy/kubernetes/base/deployment.yaml) — `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`.
- [`security/openvex/v1.0.0.json`](../../security/openvex/v1.0.0.json) (`SHA-256`: `f4278aaa6bf03d1c13fe2884d28cd495a8575269d16a640a3703f4e0ee7d868d`) — OpenVEX v0.2.0 (`12` `not_affected`, `1` `affected` [`CVE-2026-54369`]).
- [`security/v1-container-clearance.json`](../../security/v1-container-clearance.json) — clearance metadata (`approval_state: READY_FOR_INDEPENDENT_REVIEW`, `expires: 2026-12-26`, `public_release_clearance.granted: false`).
- [`security/container-vulnerability-policy.json`](../../security/container-vulnerability-policy.json) — active internal policy (`13` `REVIEWED_NO_FIX`, `expires: 2026-12-26`).
- [`docs/security/container-cve-review.md`](container-cve-review.md) — reconciled 13-CVE evidence matrix.

### Externally Supplied CI Evidence (Bound by SHA-256 — Not Committed to Git)

- **Artifact Source Commit**: `6127a5c40eb2e9425df0a37d5a953d9ae323989c` (`assessment_repository_commit`: `42a06b3c31c81310bb8b40b7e24c48cbd27c9fb1`; runtime inputs identical; final release-candidate binding will be refreshed before tagging `v1.0.0`)
- **`image.tar` SHA-256**: `a0e894f4bb79e3eba47ff323326d77da792f9c96a1405cac6998055f8d823196` (`ImageID`: `sha256:dc1489e6ebb67dc75c308abd341940fac3561b37f63cdfe6139cfc2b9e86f465`)
- **Trivy JSON (`trivy-image.json`) SHA-256**: `4105226204157b1121b0210fbea3ac691ae1019880a628483c8697a014eaf65a`
- **CycloneDX SBOM (`sbom-image.cdx.json`) SHA-256**: `2333a93bbfe910fa455fe6621623e2cf88242a970ced68f3c9cff967ea4a911c`
- **Provenance (`provenance.json`) SHA-256**: `73410f16e46b2af481105e6c1f4a604121305b8b9e34a900b1a650214dfb26b7`

### Authoritative External Verification Categories (`2026-12-02`)

- **Debian Security Tracker** (`13/13` `open` in `trixie`, `0` fixes available; `CVE-2026-124851` `resolved` at `1.5.7+dfsg-1+deb13u1`).
- **Debian `trixie` & `trixie-security` repositories** (`0` upgrades available for the 7 affected source-package families; `libzstd1=1.5.7+dfsg-1+deb13u1` active in `trixie-security`).
- **Docker Official Images (`python:3.12-slim-trixie`)** (`linux/amd64` manifest digest unchanged at `sha256:4a68d316...`; `0` CVEs removed by base refresh).
- **Isolated `pip-audit==2.9.0` (OSV / PyPI)** (`0` vulnerabilities across `requirements.lock`).

---

## 3.1 Expected CI Evidence Artifacts (Not Committed to Git)

Before signing off on any release candidate, the independent reviewer must inspect the immutable artifacts produced by [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) and [`.github/workflows/release-ghcr.yml`](../../.github/workflows/release-ghcr.yml) for the exact release commit:

1. **CycloneDX SBOM JSON** (`_build/sbom-image.cdx.json` + `.sha256`)
2. **Trivy Image Vulnerability JSON** (`_build/trivy-image.json`, retained `when: always`)
3. **Immutable OCI Image Digest** (`sha256:...` from `container-build` / registry push)
4. **Provenance Metadata** (`_build/provenance.json`)
5. **Exact Git Commit SHA**
6. **Scanner Version & DB Timestamp** (pinned `aquasec/trivy:0.60.0@sha256:91c3a842834563a6860dbaec5af7c1949df5caf988f9632ef5cbb0a5cd59d8f8` + Trivy DB v2 `UpdatedAt`)

---

## 4. Independent Reviewer Checklist

Complete every item before authorizing any VEX statement, risk exception, or promotion to `CLEARANCE_APPROVED`:

- [ ] **1. Verify image digest**: Confirm `Dockerfile` and `.github/workflows/ci.yml` / `.github/workflows/release-ghcr.yml` pin the exact base multi-arch digest and the reviewed CI artifact digest matches the tested image.
- [ ] **2. Verify package inventory**: Cross-check CycloneDX SBOM (`155` components: `87` OS packages + `63` locked Python runtime packages) against `requirements.lock` and `dpkg-query`.
- [ ] **3. Verify fixed CVE remediation**: Confirm `libzstd1=1.5.7+dfsg-1+deb13u1` is installed and `CVE-2026-124851` is absent from `_build/trivy-image.json` (`0` fixed HIGH/CRITICAL CVEs).
- [ ] **4. Verify each advisory source**: Confirm Debian Security Tracker, NVD, and vendor advisories for all `13` remaining unfixed HIGH CVEs remain accurate and unfixed in Debian `trixie`.
- [ ] **5. Verify vulnerable path**: Independently validate the vulnerable binary/library/function for each CVE (`systemd-homed`, OpenSSL QUIC, SQLite FTS5/session, `util-linux` `mount`/`nsenter`, Perl `Archive::Tar`, `libacl`, `ncurses` `infocmp`).
- [ ] **6. Verify runtime reachability**: Confirm `sas-ram-mcp` invokes none of the `NOT_AFFECTED_CANDIDATE` code paths (zero `subprocess`, zero SQLite, zero QUIC/HTTP3, zero Perl, zero `infocmp`).
- [ ] **7. Verify compensating controls**: Confirm non-root UID/GID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, and `automountServiceAccountToken: false`.
- [ ] **8. Challenge `NOT_AFFECTED_CANDIDATE` conclusions**: Actively test whether any transitive dependency or runtime edge case invalidates any of the `12` candidate conclusions.
- [ ] **9. Assess `AFFECTED_MITIGATED` disposition**: Explicitly decide whether `CVE-2026-54369` (`libacl1`, unfixed in Debian `trixie`) receives a time-bounded risk acceptance or blocks release pending Debian point release.
- [ ] **10. Approve/reject each candidate VEX statement**: Record explicit per-CVE approval or rejection (fixed-version CVEs remain strictly ineligible for VEX bypass).
- [ ] **11. Set finite review expiry**: Enforce maximum **30-day** expiry (or shorter) plus automatic invalidation triggers.
- [ ] **12. Sign and date reviewer decision**: Record reviewer role/decision, approval date, and expiry date outside draft text before creating any OpenVEX artifact.

---

## 5. Future OpenVEX Governance Workflow (No VEX Created Yet)

No production OpenVEX JSON file exists in this repository yet. Once independent review approves specific statements, the VEX lifecycle must follow:

1. **DRAFT applicability review** (`docs/security/container-cve-review.md`)
2. **Independent technical review** (Section 4 checklist)
3. **Per-CVE approval/rejection** (explicit disposition per CVE)
4. **OpenVEX JSON creation** (only for approved `not_affected` unfixed CVEs; never for fixed-version CVEs)
5. **OpenVEX schema validation**
6. **Exact image digest binding** (every statement bound to exact CVE, product/image identity, exact OCI digest, technical justification, reviewer identity, approval date, and finite expiry/review date)
7. **Finite expiry enforcement** (max 30 days)
8. **CI consumption** (Section 6)
9. **Automatic re-evaluation & invalidation** whenever any trigger occurs:
   - Base image digest change
   - OS package version change
   - Python runtime version change
   - FastMCP or dependency change affecting reachability
   - `Dockerfile` change affecting runtime layers or privileges
   - Container/Kubernetes securityContext privilege change
   - Introduction of SQLite, QUIC/HTTP3, archive extraction, ACL, or mount-related paths
   - New upstream advisory details or publication of a fixed Debian package version

**Known-Fix Policy**: Any CVE with a supported fixed version in Debian `trixie` / PyPI is **strictly ineligible for VEX bypass** and must be remediated.

---

## 6. Future CI Pipeline VEX Consumption Design (Trivy `0.60.0`)

Inspected directly from `aquasec/trivy:0.60.0` (`trivy image --help`):
- Trivy `0.60.0` supports `--vex <path>` as **`[EXPERIMENTAL]`** (plus `--skip-vex-repo-update`).
- Trivy `0.60.0` does **not** natively enforce custom VEX expiry dates, reject fixed-version CVEs from VEX documents, or guarantee strict exact-digest binding on its own.

Therefore, in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) and [`.github/workflows/release-ghcr.yml`](../../.github/workflows/release-ghcr.yml), container scanning keeps the full unfiltered Trivy scan and enforces a **fail-closed VEX governance validator wrapper**:

1. **Always retain unfiltered report**: Run `trivy image --input "_build/image.tar" --scanners vuln --severity CRITICAL,HIGH --format json --output "_build/trivy-image.json"` (`when: always`) so full raw findings remain auditable.
2. **Pre-scan VEX validation wrapper** (fails closed before Trivy evaluates VEX):
   - Validates OpenVEX JSON schema and required metadata fields.
   - Verifies every VEX statement binds to the **exact built image digest** (`sha256:...`).
   - Verifies every statement has a **finite, non-expired** review expiry date (expired VEX immediately fails CI).
   - Cross-checks `_build/trivy-image.json` and **fails closed** if any VEX statement references a CVE that has a non-empty `FixedVersion` (fixed CVEs cannot be bypassed by VEX).
3. **VEX-evaluated blocking scan**: Run `trivy image --input "_build/image.tar" --scanners vuln --severity CRITICAL,HIGH --vex "<approved-vex.json>" --exit-code 1 --no-progress`.
   - Any unreviewed, new, expired, or fixed `HIGH`/`CRITICAL` CVE still hard-fails the pipeline.
   - **Prohibited permanently**: `.trivyignore` as a primary mechanism, `--ignore-unfixed`, `allow_failure: true`, or lowering severity below `CRITICAL,HIGH`.
4. **Scanner upgrades**: If a newer Trivy release is later adopted for non-experimental VEX support, it must be pinned by exact version + immutable `@sha256:...` digest, covered by regression tests, documented in [docs/ci-cd-security.md](../ci-cd-security.md), and verified live in CI.
