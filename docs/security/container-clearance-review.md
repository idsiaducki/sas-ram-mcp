# Container Security Clearance Evidence Package — SAS RAM MCP Server

> **Clearance Status**: **`DRAFT`** (`2026-12-28` Distroless Release Candidate Reconciliation; **`PUBLIC_RELEASE_CLEARANCE` — NOT GRANTED**)
>
> **Independent Review**: **NOT YET PERFORMED** (`independent_review.decision: null`; `public_release_clearance.granted: false`).
>
> **VEX & Gate Notice**: [`security/openvex/v1.0.0.json`](../../security/openvex/v1.0.0.json) and [`security/v1-container-clearance.json`](../../security/v1-container-clearance.json) do **not** suppress raw Trivy findings and do **not** authorize public GHCR publication. [`scripts/ci/validate_vex_clearance.py`](../../scripts/ci/validate_vex_clearance.py) fails closed whenever required artifact hashes are `null`/pending, mismatched, expired, or unapproved.

---

## 1. Release Candidate & Repository Identity

| Field | Value |
| --- | --- |
| **Target GitHub Repository** | `https://github.com/idsiaducki/sas-ram-mcp` |
| **Target Container Registry** | `ghcr.io/idsiaducki/sas-ram-mcp` *(no public image published yet)* |
| **Branch** | `main` |
| **Source Commit SHA** | `9cda96c8d722ec9639ef37fe2d1af7d138cafbeb` *(GitHub Actions CI Run #4 — all 4 jobs passed)* |
| **Release Candidate Tag** | `PENDING` *(no `vX.Y.Z` release tag created yet)* |

---

## 2. Builder and Runtime Base Image Digests

| Stage | Base Image | Immutable Multi-Arch Digest (`linux/amd64`, `linux/arm64`) |
| --- | --- | --- |
| **Builder** | `python:3.12-slim-trixie` (CPython `3.12.16`, Debian `13.8`) | `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76` |
| **Runtime** | `gcr.io/distroless/cc-debian13:nonroot` (Debian `13.8`) | `sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd` |

---

## 3. Release Artifact Cryptographic Bindings

> Unavailable CI Run #4 / future release-tag artifacts are explicitly marked **`PENDING`** and are never fabricated from local rebuilds.

| Artifact | Value / SHA-256 | Status |
| --- | --- | --- |
| **Container Image ID** | `PENDING` (`null` in `v1-container-clearance.json`) | Awaiting exact release-candidate CI export |
| **`_build/image.tar` SHA-256** | `PENDING` (`null`) | Awaiting exact release-candidate CI export |
| **Published GHCR OCI Manifest Digest** | `PENDING` (`null`) | Not published; blocked pending clearance |
| **CycloneDX SBOM (`_build/sbom-image.cdx.json`) SHA-256** | `PENDING` (`null`) | Awaiting exact release-candidate CI export |
| **Unfiltered Trivy JSON (`_build/trivy-image.json`) SHA-256** | `PENDING` (`null`) | Awaiting exact release-candidate CI export |
| **Provenance (`_build/provenance.json`) SHA-256** | `PENDING` (`null`) | Awaiting exact release-candidate CI export |
| **OpenVEX (`security/openvex/v1.0.0.json`) SHA-256** | `b04e53f914acb4db6504ffd2f22c951a8c6c60ad6f39c64237ee9c963c60c3f5` | Reconciled (`v0.2.0`, version `2`) |

---

## 4. `CVE-2026-146838` Technical Assessment & OpenVEX Statement

- **Baseline Reduction**: Migrating from Debian Slim (`87` OS packages, `16` unique HIGH CVEs) to hardened Distroless `cc-debian13:nonroot` (`18` OS packages, `66` Python packages) eliminated **`15` of `16` unique HIGH CVEs** (`-93.8%`), leaving **`0` CRITICAL**, **`1` unique HIGH**, and **`0` fixable HIGH**.
- **Remaining Finding**: `CVE-2026-146838` (`GLIBC-SA-2026-0036`, CVSS 3.1 `7.4` `AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`) in `glibc` / `libc6 2.41-12+deb13u6` — `MB_CUR_MAX=1` for `CP1255` (`yi_US` locale only) and `CP1258` (no locale) during `wcrtomb()`/`wcsrtombs()`.
- **Debian Trixie Status (`2026-12-28`)**: Vulnerable (`<no-dsa>`, minor/low-urgency); **no supported Debian `trixie` fix available**.
- **OpenVEX Disposition (`security/openvex/v1.0.0.json`)**: Conservatively recorded as **`affected`** (not `not_affected`) because `libc6 2.41-12+deb13u6` and `gconv/CP1255.so`, `CP1258.so` remain on disk. Compensating controls: `LANG`/`LC_*` unset (`C`/`utf-8`), `/usr/lib/locale` and `/usr/share/i18n` absent, `yi_US` cannot be activated via `setlocale()`, `/usr/bin/iconv` and `/usr/bin/locale` absent, and zero `wcrtomb`/`wcsrtombs`/`CP1255`/`CP1258` paths in `src/sas_ram_mcp/` or `/opt/venv`.
- **Internal CI Policy Window**: `REVIEWED_NO_FIX` (`review_date: 2026-12-28`, `expires: 2027-01-27`, `<= 30` days) in [`security/container-vulnerability-policy.json`](../../security/container-vulnerability-policy.json). Detailed evidence is in [container-cve-review.md](container-cve-review.md) (§10).

---

## 5. Runtime Hardening & Verification Evidence

- **Container Hardening**: Non-root `USER 10001:10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`.
- **Minimized Attack Surface**: No `/bin/sh`, `bash`, `apt`, `dpkg`, `perl`, `sqlite3`, `util-linux`, `ncurses`, `libsystemd0`, `libacl1`, `pip`, `iconv`, or `locale` in runtime image (~`170 MB`).
- **Scanner Completeness**: Exact `dpkg-query -s` metadata copied to `/var/lib/dpkg/status.d/` for all 6 staged libraries (`libffi8`, `zlib1g`, `libbz2-1.0`, `liblzma5`, `libzstd1`, `libcrypt1`) and enforced by fail-closed build-time `dpkg -S` + `ldd` assertions across all 82 runtime ELF binaries (Trivy `--list-all-pkgs` enumerates all `18` Debian OS packages + `66` Python packages).
- **Automated Verification**: GitHub Actions CI Run #4 (`9cda96c`) passed all 4 jobs (`static-validation`, `security`, `tests`, `container-security`); local hardened smoke tests verified STDIO (`16` `READ_ONLY` tools, `21` `WRITE` opt-in tools, `0` destructive), Streamable HTTP `resource-server` and `oauth-proxy` (encrypted `FileTreeStore` persistence), `/health/live`, `/health/ready`, `/ram-mcp`, TLS (`148` CAs), DNS, and UUID.

---

## 6. Outstanding Risks

1. **`CVE-2026-146838` remains unfixed upstream** in Debian `trixie` / `cc-debian13:nonroot`; must be patched immediately when upstream releases a fixed `libc6` (`BLOCK_FIX_AVAILABLE` enforces this automatically).
2. **Release artifact hashes are `PENDING`**: Final `image_id`, `image_artifact_sha256`, `sbom_sha256`, `trivy_sha256`, and `provenance_sha256` must be bound to the exact immutable GitHub Actions release-candidate artifacts before independent review sign-off.
3. **`linux/arm64` runtime execution**: Multi-arch digests and architecture-independent library staging are verified, while live `linux/arm64` smoke execution awaits an `arm64` runner.

---

## 7. Independent Reviewer Checklist & Out-of-Commit Approval Flow

To avoid build-vs-approval circular dependencies and guarantee **no rebuild after review**, approvals are recorded on the protected orphan branch `refs/heads/release-approvals` under `approvals/vX.Y.Z/clearance.json` and `approvals/vX.Y.Z/openvex.json` (never modifying the frozen release tag commit):

- [ ] Run `.github/workflows/prepare-release-candidate.yml` on protected tag `vX.Y.Z` to produce `verified-rc-bundle` (`30`-day retention) and `_build/rc-manifest.json`.
- [ ] Confirm `artifact_source_commit`, `release_tag`, and `rc_workflow_run_id` match the frozen tag and RC run.
- [ ] Bind actual `image_id`, `image_artifact_sha256`, `sbom_sha256`, `trivy_sha256`, `provenance_sha256`, and `vex_sha256` into `approvals/vX.Y.Z/{clearance,openvex}.json` on `release-approvals`.
- [ ] Verify unfiltered Trivy JSON confirms `0` CRITICAL, `1` unique HIGH (`CVE-2026-146838`), and `0` fixable HIGH, and CycloneDX SBOM enumerates all `18` OS packages and `66` Python packages.
- [ ] Independently validate `CVE-2026-146838` Debian `<no-dsa>` status, runtime unreachability evidence, and compensating controls, and explicitly approve or reject bounded risk acceptance (`expires <= 2027-01-27`).
- [ ] Submit/approve `approvals/vX.Y.Z/{clearance,openvex}.json` on `release-approvals` via an independent GitHub PR `APPROVED` review (distinct reviewer != submitter) or GitHub-verified signed commit.
- [ ] Dispatch `.github/workflows/release-ghcr.yml` with `release_tag`, `rc_run_id`, and `PUBLISH-GHCR-RELEASE` (promotes the exact reviewed `_build/image.tar` with zero rebuild). If the 30-day RC bundle or review expires, prepare a fresh RC and re-review.

---

## 8. Historical Slim Archive Reference

The superseded Debian Slim (`python:3.12-slim-trixie@sha256:191083cd...`, `87` OS packages, `13`–`16` HIGH CVEs) historical assessment (`2026-11-26` through `2026-12-21`) is preserved in [container-cve-review.md](container-cve-review.md) (§0–§9) for audit traceability.
