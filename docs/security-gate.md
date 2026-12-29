# Release Security & Supply-Chain Gate Policy

This document defines the measurable security and supply-chain requirements that `sas-ram-mcp` must satisfy before merging to protected branches or cutting a public release.

---

## 1. Severity & Release Policy

| Severity | Merge / Release Policy |
| --- | --- |
| `CRITICAL` | **Hard fail** — blocks merge and release (`0` allowed). |
| `HIGH` | **Hard fail** — fixable `HIGH` findings must be `0`; any reviewed unfixed `HIGH` finding requires an explicit, non-expired release disposition (`<= 30` days). No expired exception may authorize a public release. |
| `MEDIUM` | **Triage required** before public release; tracked with remediation or documented residual risk. |
| `LOW` / `INFO` | Tracked in backlog; does not block CI. |

---

## 2. Measurable Release Security Gates

| # | Gate | Requirement | Enforcement |
| --- | --- | --- | --- |
| 1 | **Lint & Format** | `ruff check .` (general lint rules from `pyproject.toml`) and `ruff format --check .` pass; security-specific `ruff check --select S --ignore S105,S106 src/` runs in the separate `security` CI job (Gate 5) | Hard fail |
| 2 | **Static Typing** | `mypy src` (`strict = true`) passes with zero errors | Hard fail |
| 3 | **Unit & Contract Tests** | Offline `pytest` suite passes (including OpenAPI coverage freshness and deployment artifact checks) | Hard fail |
| 4 | **Secret Scanning** | `gitleaks` finds `0` real secrets across the working tree and full public commit history | Hard fail |
| 5 | **SAST** | `bandit -r src` and `ruff --select S` report zero unaccepted `HIGH`/`CRITICAL` findings | Hard fail |
| 6 | **Dependency Audit** | `pip-audit -r requirements.lock --strict` passes with acceptable vulnerability posture | Hard fail |
| 7 | **Lockfile Consistency** | `requirements.lock` pins exact versions with SHA-256 hashes, matches `pyproject.toml`, and installs cleanly with `--require-hashes --no-deps` | Hard fail |
| 8 | **Base Image Pinning** | `Dockerfile` pins all `FROM` stages by immutable `@sha256:` digest (no `:latest`) | Hard fail |
| 9 | **Container Hygiene** | Container runs as numeric non-root `USER`, with no secrets in build args or image layers (`.dockerignore` verified) | Hard fail |
| 10 | **SBOM Generation** | CycloneDX JSON SBOM generated as a release artifact (not committed to Git) | Required release artifact |
| 11 | **Provenance / Attestation** | SLSA-compatible build provenance and cryptographic OCI image signature generated for release tags | Required for public releases |
| 12 | **Container Vulnerability Policy** | Unfiltered Trivy `CRITICAL,HIGH` JSON scan evaluated fail-closed by [`scripts/ci/evaluate_container_vulnerabilities.py`](../scripts/ci/evaluate_container_vulnerabilities.py) against [`security/container-vulnerability-policy.json`](../security/container-vulnerability-policy.json): `CRITICAL = 0`, fixable `HIGH = 0`, unreviewed `HIGH = 0`, expired reviews = `0` | Hard fail |
| 13 | **No Blanket Suppressions** | No `--ignore-unfixed` flag and no `.trivyignore` file | Hard fail |
| 14 | **Public-Tree Sanitization** | Zero internal hostnames, cluster names, customer identifiers, personal paths, `curl -k`, or `verify=False` (`SAS_RAM_VERIFY_SSL=true` enforced) | Hard fail |

---

## 3. Dependency & Base-Image Refresh Policy

- Runtime dependencies are declared in `pyproject.toml` and hash-pinned in `requirements.lock` (`pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock`). See [docs/dependency-management.md](dependency-management.md).
- `Dockerfile` pins the `builder` stage to `python:3.12-slim-trixie` and the `runtime` stage to `gcr.io/distroless/cc-debian13:nonroot` (no shell, `apt`, `dpkg`, or `pip`) by immutable SHA-256 digests. Refresh the base digests and lockfile on a scheduled cadence and immediately when upstream fixes arrive for `HIGH`/`CRITICAL` CVEs.
- Blanket `--ignore-unfixed` flags and `.trivyignore` files are prohibited because they hide newly disclosed vulnerabilities. Every unfixed `HIGH` finding must remain visible in raw scan artifacts and carry a finite, non-expired disposition in `security/container-vulnerability-policy.json`. Public releases must not rely on an expired CVE exception.

---

## 4. Runtime Security Invariants

- **TLS verification**: `SAS_RAM_VERIFY_SSL=true` default; HTTP redirects disabled (`follow_redirects=False`).
- **Privacy-by-default queries (`TM-06`)**: `ram_query_agent`, `ram_query_collections`, and `RAMClient` default to `persistent=False` (`synchronous=True`) and always send `persistent` explicitly on `POST /query`.
- **Remote exposure controls (`TM-02`, `TM-03`, `TM-04`)**: See [docs/security/remote-exposure-review.md](security/remote-exposure-review.md) for OAuth client allowlisting (`SAS_RAM_MCP_ALLOWED_CLIENT_IDS`), untrusted-content boundaries (`SAS_RAM_MCP_ENABLE_WRITE=false`, `SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false`), query length/concurrency bounds (`SAS_RAM_MCP_MAX_QUERY_CHARS=16000`, `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES=4`), and ingress body-size/rate-limit requirements.
