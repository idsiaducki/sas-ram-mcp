# SAS Retrieval Agent Manager API Contract

MCPRAM (`sas-ram-mcp`) integrates with the **SAS Retrieval Agent Manager (SAS RAM) API v1** (`/SASRetrievalAgentManager/api/v1`).

MCPRAM uses **SAS Viya 2026.11** as its validated SAS Retrieval Agent Manager v1 contract baseline. The authoritative API specification is published by SAS on the [SAS Developer Portal](https://developer.sas.com/pt-BR/rest-apis/SASRetrievalAgentManager).

The OpenAPI YAML file itself is intentionally excluded from the future public MCPRAM repository export. Public contributors obtain the specification directly from the official SAS Developer Portal and verify it against the pinned SHA-256 digest checked into this directory (`spec/SASRetrievalAgentManager-v1-openapi.yml.sha256`) so that any upstream contract drift is explicit.

## Official Authoritative Source

- **SAS Developer Portal page**: [SAS Retrieval Agent Manager REST API](https://developer.sas.com/pt-BR/rest-apis/SASRetrievalAgentManager)
- **Official direct OpenAPI download**: [SASRetrievalAgentManager-v1 OpenAPI YAML](https://developer.sas.com/api/apis/SASRetrievalAgentManager-v1/specifications/openapi.yml)

## Contract Baseline

- **Product / API**: SAS Retrieval Agent Manager, API `v1` (OpenAPI `3.0.3`, `24` operations)
- **Validated SAS Viya contract baseline**: `2026.11`
- **Source authority**: SAS Developer Portal
- **Pinned SHA-256** (`spec/SASRetrievalAgentManager-v1-openapi.yml.sha256`):
  `cbe7a4421cbbc322c4db9e06fe684efd8a89fe69a2652fdeeac204525ecaef22`

Compatibility with other SAS Viya releases (earlier or later than `2026.11`) is not assumed; establish compatibility through contract comparison and automated tests.

## Manual Bootstrap

MCPRAM does not automatically download the OpenAPI specification at runtime or during normal test execution. To bootstrap the contract locally for OpenAPI contract tests or coverage regeneration:

1. Download the official OpenAPI YAML over verified HTTPS (never use `curl -k`, `wget --no-check-certificate`, or disabled TLS verification) into `spec/SASRetrievalAgentManager-v1-openapi.yml`:

   ```bash
   curl --fail --silent --show-error --proto '=https' --tlsv1.2 \
     https://developer.sas.com/api/apis/SASRetrievalAgentManager-v1/specifications/openapi.yml \
     -o spec/SASRetrievalAgentManager-v1-openapi.yml
   ```

2. Verify the downloaded file against the pinned SHA-256 checksum (never overwrite `.sha256` automatically):

   ```bash
   sha256sum -c spec/SASRetrievalAgentManager-v1-openapi.yml.sha256
   ```

3. Only after checksum verification passes (`OK`), run OpenAPI contract tests and coverage verification:

   ```bash
   .venv/bin/pytest -q tests/contract/
   .venv/bin/python scripts/generate_openapi_coverage.py --check
   ```

## Contract Drift Handling

Treat the downloaded YAML as untrusted input until checksum verification succeeds. If the official upstream artifact no longer matches `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256`:

1. Do **not** silently update the pinned SHA-256 checksum.
2. Treat the mismatch as a contract-version change.
3. Compare paths, `operationId`s, schemas, and parameters against the current baseline.
4. Assess MCP tool coverage, risk classifications, and compatibility impact.
5. Run the unit and contract test suites (`tests/unit/` and `tests/contract/`).
6. Intentionally review and approve a new contract baseline before updating the pinned digest.
7. Update [COMPATIBILITY.md](../COMPATIBILITY.md) if a new SAS Viya baseline is validated.

## Security Requirements for Future Bootstrap Helpers

Any future automated bootstrap helper must enforce:

- HTTPS-only requests to the authoritative `developer.sas.com` endpoint with full TLS certificate verification;
- No credentials, cookies, or `Authorization` headers;
- Bounded request timeout and bounded maximum response size;
- No silent redirects to arbitrary hosts;
- No execution of YAML content and no interpolation of YAML values into shell commands;
- Fail-closed SHA-256 verification against `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` without auto-updating the checksum.

## Internal vs. Public Repository Export

MCPRAM engineering may retain a pinned local copy of `spec/SASRetrievalAgentManager-v1-openapi.yml` for reproducible offline development. In the public repository export:

- **`PUBLIC_KEEP`**: `spec/README.md`, `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256`
- **`PUBLIC_EXCLUDE`**: `spec/SASRetrievalAgentManager-v1-openapi.yml`

In a public checkout where `spec/SASRetrievalAgentManager-v1-openapi.yml` is not bootstrapped locally:

- **Unit tests (`tests/unit/`)** run without the specification.
- **`pytest` contract tests (`tests/contract/`)** verify checksum/documentation presence and skip OpenAPI-spec assertions cleanly (`pytest.skip(...)` in `tests/contract/test_openapi_spec.py`) when the local YAML is absent.
- **OpenAPI coverage generator (`scripts/generate_openapi_coverage.py`)** requires a verified local copy of `spec/SASRetrievalAgentManager-v1-openapi.yml` and fails explicitly with a clear precondition message when unavailable.
