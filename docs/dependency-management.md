# Dependency & Base Image Management (`sas-ram-mcp`)

This document describes the reproducible dependency locking and container base image digest management workflow for `sas-ram-mcp`.

---

## 1. Lock Strategy

- **`pyproject.toml`** remains the human-maintained source of direct runtime and development dependency ranges.
- **`requirements.lock`** is the machine-generated, hash-pinned runtime dependency lockfile targeting **Python 3.12** (`python:3.12-slim-trixie` builder) using standard `pip-tools` (`pip-compile --generate-hashes --strip-extras --no-emit-index-url --no-emit-trusted-host`).
- Installing from `requirements.lock` requires only standard `pip` (developers and CI do **not** need `uv`):

```bash
pip install --require-hashes --no-deps -r requirements.lock
pip install --no-deps .
```

> **Scope of claim**: This provides **reproducible dependency resolution** and cryptographic hash verification for all runtime packages. Bit-for-bit byte-identical wheel output is not claimed unless separately verified with `SOURCE_DATE_EPOCH` and deterministic build tooling.

---

## 2. Regenerating or Intentionally Updating `requirements.lock`

Always resolve `requirements.lock` using **Python 3.12** (matching the production container runtime, not a different host Python minor version):

```bash
docker run --rm \
  -v "$PWD/pyproject.toml:/work/pyproject.toml:ro" \
  -v "$PWD:/out:rw" \
  -w /work \
  python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 \
  bash -c '
    pip install --no-cache-dir --quiet pip-tools && \
    pip-compile \
      --generate-hashes \
      --strip-extras \
      --no-emit-index-url \
      --no-emit-trusted-host \
      --output-file /out/requirements.lock \
      /work/pyproject.toml
  '
```

To verify `requirements.lock` locally without modifying your system environment:

```bash
./scripts/ci/verify_lockfile.sh requirements.lock --validate
pytest tests/unit/test_deployment_artifacts.py tests/unit/test_ci_pipeline.py -v
```

### Approved Lock Validity vs. New Compatible Version Available

Ordinary branch/MR CI (`lockfile-consistency`) enforces **Approved Lock Validity**:
- **Lock integrity**: exact `==` versions, SHA-256 hashes on every package, no unsafe indexes or local paths, no dev-only packages, and successful installation via `pip install --require-hashes --no-deps -r requirements.lock` + `pip install --no-deps .` + `pip check`.
- **Declaration compatibility**: every direct dependency declared in `pyproject.toml` is present in `requirements.lock` and its locked version satisfies the declared specifier range.

A newly published compatible upstream version (for example, `httpx 0.29.0` while `httpx 0.28.1` remains valid and vulnerability-free under `httpx>=0.28,<1.0`) is an **update signal**, **not** evidence that the approved lockfile is broken. The newest release is not automatically the safest release, and ordinary CI does not fail merely because PyPI published a newer compatible version.

To check for available updates locally without mutating `requirements.lock`, run the separate non-mutating refresh check:

```bash
./scripts/ci/verify_lockfile.sh requirements.lock --check-updates
```

### Intentional Reviewed Dependency Update Workflow

Never automatically commit or merge dependency updates. Follow this reviewed sequence:

1. Run `./scripts/ci/verify_lockfile.sh requirements.lock --check-updates` (`STATUS=UPDATE_AVAILABLE` lists changed packages).
2. Inspect upstream release notes, changelogs, and breaking-change / security advisories for every changed package.
3. Regenerate `requirements.lock` inside the pinned Python 3.12 image (Section 2 above).
4. Run `pip-audit -r requirements.lock --strict` on the candidate lock.
5. Run the full test suite (`ruff check .`, `mypy src`, `pytest -v`).
6. Rebuild the complete container image (`Dockerfile`).
7. Generate the CycloneDX SBOM.
8. Run the blocking Trivy `CRITICAL,HIGH` container scan.
9. Submit a dedicated, reviewed commit (security-driven CVE fixes take priority over routine compatible updates).

---

## 3. Base Image Digest Pinning & Refresh Policy

`Dockerfile` uses a multi-stage build pinning both stages by immutable multi-arch (`linux/amd64`, `linux/arm64`) OCI index digest:

- **Builder stage**: `python:3.12-slim-trixie` (CPython `3.12.16`, Debian `13.8`) — `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76`
- **Runtime stage**: `gcr.io/distroless/cc-debian13:nonroot` (Debian `13.8`, non-root, no shell, `apt`, `dpkg`, or `pip`) — `sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`

Pinning a digest does **not** mean never updating. Refresh the pinned builder/runtime digests and `requirements.lock` on a scheduled cadence (recommended weekly/monthly) or immediately for `HIGH`/`CRITICAL` security advisories:

1. Check whether a newer official multi-arch index digest exists for the pinned `Dockerfile` stages (read-only; never mutates `Dockerfile`):
   ```bash
   ./scripts/ci/check_base_refresh.sh Dockerfile
   ```
   (Recommended manual/scheduled review cadence: weekly or immediately upon `HIGH`/`CRITICAL` Debian/Python security advisories; never auto-merge base updates.)
2. Update the pinned `FROM python:3.12-slim-trixie@sha256:...` (`builder`) and/or `FROM gcr.io/distroless/cc-debian13:nonroot@sha256:...` (`runtime`) lines in `Dockerfile`.
3. Regenerate `requirements.lock` inside the pinned `python:3.12-slim-trixie` builder image and review dependency release notes.
4. Run the full validation & security gate (Ruff, mypy, pytest on Python 3.12 + local Python, container build, SBOM, and CVE scan).

---

## 4. Running Isolated Python 3.12 Tests & Local Image Build

```bash
# Build reproducible local image (never pass secrets as --build-arg)
docker build -t sas-ram-mcp:reproducible-local .

# Run Ruff, mypy, and pytest in an isolated Python 3.12 container (repo-only copy)
docker run --rm \
  -v "$PWD:/src_ro:ro" \
  python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 \
  bash -c '
    cp -r /src_ro /work && cd /work && \
    pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock && \
    pip install --no-cache-dir --no-deps . && \
    pip install --no-cache-dir "mypy>=1.15,<3.0" "pytest>=8.0,<10.0" "pytest-asyncio>=0.25,<2.0" "pyyaml>=6.0,<7.0" "respx>=0.22,<1.0" "ruff>=0.11,<1.0" && \
    ruff check . && mypy src && pytest -q
  '
```
