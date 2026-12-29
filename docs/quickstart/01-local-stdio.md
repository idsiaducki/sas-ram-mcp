# MCPRAM Quickstart — Local `stdio`

Run MCPRAM locally on your workstation as a single-user `stdio` subprocess (no Kubernetes required). For shared multi-user remote access, see [02-kubernetes-streamable-http.md](02-kubernetes-streamable-http.md). For step-by-step multilingual guides, compatibility notes, and full troubleshooting, see [docs/guides/README.md](../guides/README.md), [COMPATIBILITY.md](../../COMPATIBILITY.md), and [TROUBLESHOOTING.md](../../TROUBLESHOOTING.md).

## Container Distribution (GHCR)

Public MCPRAM container images are distributed via GitHub Container Registry (GHCR) using immutable `@sha256:` digests (see [docs/ci-cd-security.md](../ci-cd-security.md) for SBOM, provenance, and Cosign verification):

- **Source Repository**: `https://github.com/idsiaducki/sas-ram-mcp`
- **GitHub Release (`v1.0.0`)**: `https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`
- **Container Registry**: `ghcr.io/idsiaducki/sas-ram-mcp`
- **Immutable Image Reference (`v1.0.0`)**: `ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184` *(always pin the exact 64-character lowercase SHA-256 digest from an approved release and never use `:latest`)*

If you prefer not to use Docker, see [Step 7 (Local Python Install)](#7-alternative-local-python-install-without-docker-run-on-workstation) or build locally with `docker build -t sas-ram-mcp:local .`.

## Operating Modes

| Mode | `SAS_RAM_MCP_ENABLE_WRITE` | `SAS_RAM_MCP_ENABLE_DESTRUCTIVE` | Tools |
| --- | --- | --- | --- |
| **READ_ONLY** *(default)* | `false` | `false` | `16` read-only and query tools |
| **READ_ONLY + WRITE** *(opt-in)* | `true` | `false` | `21` tools (`16` read-only + `5` write) |

`READ_ONLY` is available in both modes. `WRITE` tools are exposed only on explicit opt-in, execute under the authenticated user's SAS Viya permissions, and never run automatically. `DESTRUCTIVE` remains disabled in both modes.

## 1. Prerequisites (`RUN ON WORKSTATION`)

- **Docker** (no Kubernetes required) or **Python `>=3.12`**.
- Verified HTTPS access to your SAS Viya environment (`https://<VIYA_HOST>`).
- An MCP client supporting local `stdio` servers (for example, Google Antigravity or Visual Studio Code).

## 2. Pull the Immutable Image from GHCR (`RUN ON WORKSTATION`)

```bash
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"
docker pull "${IMAGE_REF}"
```

## 3. Authenticate to SAS Viya via SASLogon (`RUN ON WORKSTATION`)

Create an owner-only credential directory, sign in interactively (PKCE `S256`; writes `0600` credentials to `~/.sas-ram-mcp/credentials.json` without exposing tokens in shell history or JSON), and verify credential status:

```bash
mkdir -p -m 700 "$HOME/.sas-ram-mcp"

docker run --rm -it --user "$(id -u):$(id -g)" \
  --entrypoint sas-ram-mcp-login \
  -v "$HOME/.sas-ram-mcp:/tmp/.sas-ram-mcp" \
  "${IMAGE_REF}" \
  --endpoint "https://<VIYA_HOST>" --no-browser

docker run --rm --user "$(id -u):$(id -g)" \
  --entrypoint sas-ram-mcp \
  -e SAS_RAM_BASE_URL="https://<VIYA_HOST>/SASRetrievalAgentManager/api/v1" \
  -v "$HOME/.sas-ram-mcp:/tmp/.sas-ram-mcp:ro" \
  "${IMAGE_REF}" \
  auth status
```

Expected: `auth status` exits `0` with `Usable credential : yes` and `Endpoint compatibility: compatible`.

> **Token expiry**: Local `stdio` mode does **not** automatically refresh expired tokens (`sas-ram-mcp-login` stores only the access token and expiry timestamp). When a token expires, re-run the login command above.

## 4. Configure Your MCP Client (`RUN ON MCP CLIENT`)

Add this entry to your MCP client configuration file (`mcpServers`). Replace `<UID>:<GID>` (output of `id -u` and `id -g` on Linux/WSL; omit `--user` on macOS/Windows Docker Desktop if not needed), `/absolute/path/to/home`, and `<VIYA_HOST>`. Keep `-i` without `-t` so `stdio` JSON-RPC stays clean, and never put bearer tokens in JSON:

```json
{
  "mcpServers": {
    "sas-ram": {
      "command": "docker",
      "args": [
        "run",
        "--rm",
        "-i",
        "--user",
        "<UID>:<GID>",
        "--entrypoint",
        "sas-ram-mcp",
        "-e",
        "SAS_RAM_BASE_URL=https://<VIYA_HOST>/SASRetrievalAgentManager/api/v1",
        "-e",
        "SAS_RAM_MCP_ENABLE_WRITE=false",
        "-e",
        "SAS_RAM_MCP_ENABLE_DESTRUCTIVE=false",
        "-v",
        "/absolute/path/to/home/.sas-ram-mcp:/tmp/.sas-ram-mcp:ro",
        "ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184",
        "--transport",
        "stdio"
      ]
    }
  }
}
```

## 5. Optional Configuration Parameters

| Variable | Requirement | Default | Purpose |
| --- | --- | --- | --- |
| `SAS_RAM_BASE_URL` | **REQUIRED** | *(none)* | Full SAS RAM v1 API URL (`https://<VIYA_HOST>/SASRetrievalAgentManager/api/v1`) |
| `SAS_RAM_MCP_ENABLE_WRITE` | OPTIONAL | `false` | Set `true` only to opt in to `READ_ONLY + WRITE` (`21` tools) |
| `SAS_RAM_MCP_ENABLE_DESTRUCTIVE` | OPTIONAL | `false` | Keep `false` (destructive operations are not shipped in v1.0) |
| `SAS_RAM_CA_BUNDLE` | OPTIONAL | *(none)* | Mount your enterprise CA PEM file read-only and set its container path (never disable TLS verification) |
| `SAS_RAM_REQUEST_TIMEOUT` | OPTIONAL | `30.0` | Timeout in seconds for standard API calls |
| `SAS_RAM_QUERY_TIMEOUT` | OPTIONAL | `120.0` | Timeout in seconds for `POST /query` calls |

## 6. Verify Connection (`RUN ON MCP CLIENT`)

1. Save the configuration and reload MCP servers in your MCP client.
2. Run `tools/list` — expected: `16` tools (`READ_ONLY`) or `21` tools (`READ_ONLY + WRITE`).
3. Invoke `ram_status` (no arguments) — expected: `status: "ok"` and API `version: "1"`.

## 7. Alternative: Local Python Install (Without Docker) (`RUN ON WORKSTATION`)

If Docker is unavailable or you want to run directly from source with Python `>=3.12`:

```bash
git clone https://github.com/idsiaducki/sas-ram-mcp.git && cd sas-ram-mcp
python3 -m venv .venv && source .venv/bin/activate
pip install --require-hashes --no-deps -r requirements.lock
pip install --no-deps -e .
export SAS_RAM_BASE_URL="https://<VIYA_HOST>/SASRetrievalAgentManager/api/v1"
.venv/bin/sas-ram-mcp-login --endpoint "https://<VIYA_HOST>"
.venv/bin/sas-ram-mcp auth status
```

Then configure your MCP client with `"command": "/path/to/sas-ram-mcp/.venv/bin/sas-ram-mcp"`, `"args": ["--transport", "stdio"]`, and `"env": {"SAS_RAM_BASE_URL": "https://<VIYA_HOST>/SASRetrievalAgentManager/api/v1"}`.

## 8. Basic Troubleshooting

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `manifest unknown` or `unauthorized` on `docker pull` | Digest typo, network/proxy block, or private mirror auth required | Verify the exact `@sha256:` digest from the [v1.0.0 GitHub Release](https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0) (never `:latest`), check registry access, or build locally. |
| `unsafe_permissions` in `auth status` | Group/world permissions on credential file | Run `chmod 700 ~/.sas-ram-mcp && chmod 600 ~/.sas-ram-mcp/credentials.json`. |
| `Endpoint compatibility: mismatch` or expired token | Cached token host mismatch or expiry (`stdio` mode does not auto-refresh) | Re-run Step 3 (`docker run --rm -it --user "$(id -u):$(id -g)" --entrypoint sas-ram-mcp-login -v "$HOME/.sas-ram-mcp:/tmp/.sas-ram-mcp" "${IMAGE_REF}" --endpoint "https://<VIYA_HOST>" --no-browser`) or `.venv/bin/sas-ram-mcp-login --endpoint "https://<VIYA_HOST>"` with the exact host used in `SAS_RAM_BASE_URL`. |
| TLS certificate verification error | Enterprise CA not in default trust store | Mount your enterprise CA PEM file and set `SAS_RAM_CA_BUNDLE`; keep `SAS_RAM_VERIFY_SSL=true`. |
