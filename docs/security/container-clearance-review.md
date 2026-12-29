# Container Security Clearance Evidence Package — SAS RAM MCP Server

> **Published `v1.0.0` Release Status**: **PUBLISHED (`MAINTAINER_RISK_ACCEPTED_RELEASE`)** — Promoted without rebuild from frozen tag `v1.0.0` (`6ab01a956e80dbfbece3030681744e06f4f6246b`, approved RC run `52349608829`) by `Release Container to GHCR #9` to `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184`.
>
> **Authoritative `v1.0.0` Approval Evidence**: Stored out-of-commit on protected branch `origin/release-approvals` under `approvals/v1.0.0/clearance.json` and `approvals/v1.0.0/openvex.json` (`approved_date: 2026-12-28`, review expiry `2027-01-27`). **Independent third-party security review was not performed**; `v1.0.0` was released under explicit maintainer risk acceptance (`MAINTAINER_RISK_ACCEPTED_RELEASE`), which is distinct from independent review (`PUBLIC_RELEASE_CLEARANCE_GRANTED`).
>
> **Working / Historical Files on `main`**: [`security/v1-container-clearance.json`](../../security/v1-container-clearance.json) and [`security/openvex/v1.0.0.json`](../../security/openvex/v1.0.0.json) on `main` retain the historical pre-release `DRAFT` working state (commit `9cda96c8...`, `public_release_clearance.granted: false`, `published_oci_digest: null`) and were **not** retroactively approved. Neither working files nor release OpenVEX suppress raw Trivy findings; [`scripts/ci/validate_vex_clearance.py`](../../scripts/ci/validate_vex_clearance.py) fails closed on missing, mismatched, expired, or unapproved bindings.

---

## 1. Release State, Repository Identity & Branch Separation

| State | Branch / Ref | Commit / Artifact | Clearance Status |
| --- | --- | --- | --- |
| **Published Frozen Release (`v1.0.0`)** | Tag `v1.0.0` -> `origin/release-approvals` (`approvals/v1.0.0/`) | Source `6ab01a956e80dbfbece3030681744e06f4f6246b`; RC run `52349608829`; Workflow `Release Container to GHCR #9`; Image `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` | **`MAINTAINER_RISK_ACCEPTED_RELEASE`** (maintainer-approved `2026-12-28`, expires `2027-01-27`; independent third-party review **not** performed) |
| **Current Development (`main`)** | `main` (`https://github.com/idsiaducki/sas-ram-mcp`) | Post-`v1.0.0` installer, workflow, and documentation updates (`security/v1-container-clearance.json` remains historical `DRAFT` working state) | Working branch; does not alter frozen `v1.0.0` image |
| **Historical Pre-Release Distroless Draft** | `main` @ `9cda96c8d722ec9639ef37fe2d1af7d138cafbeb` | GitHub Actions CI Run #4 (pre-tag reconciliation) | **`DRAFT`** (`NOT GRANTED`; preserved for audit chronology) |
| **Historical Pre-Release Slim Archive** | Pre-Distroless (`2026-11-26`–`2026-12-21`) | `python:3.12-slim-trixie@sha256:191083cd...` (`87` OS packages, `13`–`16` HIGH CVEs) | Superseded; archived in [container-cve-review.md](container-cve-review.md) (§1–§9) |

See [docs/ci-cd-security.md](../ci-cd-security.md) for the Build-Once, Review, Promote workflow and Cosign / GitHub provenance verification commands for the published `v1.0.0` image.

---

## 2. Builder and Runtime Base Image Digests

| Stage | Base Image | Immutable Multi-Arch Digest (`linux/amd64`, `linux/arm64`) |
| --- | --- | --- |
| **Builder** | `python:3.12-slim-trixie` (CPython `3.12.16`, Debian `13.8`) | `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76` |
| **Runtime** | `gcr.io/distroless/cc-debian13:nonroot` (Debian `13.8`) | `sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd` |

---

## 3. Published `v1.0.0` Release Artifact Cryptographic Bindings

> Authoritative bindings below are recorded in `origin/release-approvals` (`approvals/v1.0.0/clearance.json`) for RC run `52349608829` and promoted without rebuild by `Release Container to GHCR #9`. The historical `DRAFT` template in `security/v1-container-clearance.json` on `main` intentionally retains `null` placeholders and is not authoritative for `v1.0.0`.

| Artifact | Value / SHA-256 (`v1.0.0`, RC Run `52349608829`) | Status |
| --- | --- | --- |
| **Frozen Source Commit** | `6ab01a956e80dbfbece3030681744e06f4f6246b` | Verified (`v1.0.0` tag) |
| **Published GHCR OCI Manifest Digest** | `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` | Published (`Release Container to GHCR #9`) |
| **Container Image ID** | `sha256:3a7ff8ce2dbb1f9347d94ab14179a97b36cc150bab2839328e7c4f37b840732a` | Bound in `approvals/v1.0.0/clearance.json` |
| **`_build/image.tar` SHA-256** | `59c561e4ad3ee84d97085dd67f6e0056bc1b2639ea35ab77b814d546becd08b8` | Bound in `approvals/v1.0.0/clearance.json` |
| **RC Manifest (`_build/rc-manifest.json`) SHA-256** | `433091d3042519f20daa747d6564f0a192f2d1db60df049a009a7b6a4e622619` | Bound in `approvals/v1.0.0/clearance.json` |
| **CycloneDX SBOM (`_build/sbom-image.cdx.json`) SHA-256** | `1671b710ec8503cce6753c68d9577463eaf070349c5e4e2c496b7bfb0fde3d5a` | Bound & attested via Cosign |
| **Unfiltered Trivy JSON (`_build/trivy-image.json`) SHA-256** | `9063ade5bf3ab368222b9691722f819c80e83f45fb75b0a1d51d858020836f3b` | Bound in `approvals/v1.0.0/clearance.json` |
| **Provenance (`_build/provenance.json`) SHA-256** | `34d2ee322538bfe7736c233fe6512ed739b253cf8d890ba08ac0f0e27330af5b` | Bound; GitHub provenance attested |
| **Authoritative OpenVEX (`approvals/v1.0.0/openvex.json`) SHA-256** | `d5e01231aa8e6a3d6f3b3b1a588823f814aacc1f752568d9abc3b6864ae15397` | Bound on `origin/release-approvals` |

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

1. **`CVE-2026-146838` remains unfixed upstream** in Debian `trixie` / `cc-debian13:nonroot`; must be patched immediately when upstream releases a fixed `libc6` (`BLOCK_FIX_AVAILABLE` enforces this automatically). Bounded maintainer risk acceptance for `v1.0.0` expires `2027-01-27`.
2. **Independent third-party security review**: `v1.0.0` was promoted under explicit maintainer risk acceptance (`MAINTAINER_RISK_ACCEPTED_RELEASE`); independent third-party review (`PUBLIC_RELEASE_CLEARANCE_GRANTED`) has not yet been performed and remains the default governance mode for future releases.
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
