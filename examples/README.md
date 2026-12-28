# Examples

This directory contains placeholder configuration examples for running the SAS RAM MCP Server locally over `stdio` or connecting to a remote Streamable HTTP deployment.

- [mcp_client_config.example.json](mcp_client_config.example.json): sample local `stdio` MCP client entry using placeholder values only.
- [mcp_remote_http_client_config.example.json](mcp_remote_http_client_config.example.json): sample remote Streamable HTTP MCP client entry using placeholder values only (no tokens or secrets).

## Local `stdio` Command

```bash
.venv/bin/python -m sas_ram_mcp
# or
.venv/bin/sas-ram-mcp --transport stdio
```

## Remote Streamable HTTP Command (`oauth-proxy` — Recommended for SAS Viya / SASLogon)

```bash
SAS_RAM_BASE_URL=https://<viya-host>/SASRetrievalAgentManager/api/v1 \
SAS_RAM_MCP_BASE_URL=https://<viya-host>/sas-ram-mcp \
SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp \
SAS_RAM_MCP_AUTH_MODE=oauth-proxy \
SAS_RAM_MCP_OAUTH_CLIENT_ID=sas-ram-mcp \
SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none \
SAS_RAM_MCP_JWT_SIGNING_KEY=<replace-with-random-32-plus-byte-secret> \
SAS_RAM_MCP_TOKEN_ISSUER=<exact-oidc-issuer-from-saslogon-discovery> \
SAS_RAM_MCP_JWKS_URI=<exact-https-jwks-uri-from-saslogon-discovery> \
.venv/bin/sas-ram-mcp --transport streamable-http --host 127.0.0.1 --port 8000 --path /sas-ram-mcp
```

For RFC 8414 + DCR-compliant Authorization Servers (not SASLogon), set `SAS_RAM_MCP_AUTH_MODE=resource-server` (no `SAS_RAM_MCP_JWT_SIGNING_KEY` required).

## Remote MCP Client Configuration (Validated Live)

See [mcp_remote_http_client_config.example.json](mcp_remote_http_client_config.example.json) for the validated Google Antigravity + `mcp-remote@0.17.1` configuration (pinned version; do not use unpinned tags or native `serverUrl` for OAuth — see [docs/client-compatibility.md](../docs/client-compatibility.md)).

## Local Login & Credential Status

```bash
.venv/bin/sas-ram-mcp-login --endpoint https://ram.example.com
.venv/bin/sas-ram-mcp auth status
.venv/bin/sas-ram-mcp auth logout
```

> **Note**: Replace `https://ram.example.com/SASRetrievalAgentManager/api/v1` and `https://<viya-host>/sas-ram-mcp` only in your local untracked environment or MCP host configuration. Remote Streamable HTTP mode authenticates each caller individually via OAuth / per-request Bearer tokens and never reads `~/.sas-ram-mcp/credentials.json` or `SAS_RAM_ACCESS_TOKEN`. When validating remote mode, disable any local `stdio` server exposing the same tool names and verify that tool calls use the `sas-ram-remote/` prefix.

## Query Persistence Examples (Transient by Default)

Both `ram_query_agent` and `ram_query_collections` default to `persistent=false` and `synchronous=true` (transient by default). Passing `persistent=false` controls SAS RAM application query-history persistence and does not guarantee absence of platform, security audit, or observability logs.

### Transient Query (Default — Omit `persistent`)

```json
{
  "tool": "ram_query_agent",
  "arguments": {
    "agent_id": "00000000-0000-0000-0000-000000000001",
    "content": "Summarize the onboarding checklist."
  }
}
```

```json
{
  "tool": "ram_query_collections",
  "arguments": {
    "collection_ids": ["00000000-0000-0000-0000-000000000002"],
    "content": "Find references to password rotation policy."
  }
}
```

### Explicit Persistent Query (Opt-In `persistent=true`)

Set `persistent=true` explicitly only when durable SAS RAM query/session history is desired:

```json
{
  "tool": "ram_query_agent",
  "arguments": {
    "agent_id": "00000000-0000-0000-0000-000000000001",
    "content": "Summarize the onboarding checklist.",
    "persistent": true
  }
}
```

```json
{
  "tool": "ram_query_collections",
  "arguments": {
    "collection_ids": ["00000000-0000-0000-0000-000000000002"],
    "content": "Find references to password rotation policy.",
    "persistent": true
  }
}
```

## Future Bounded Live Regression Plan (`TM-06`)

During the next authorized live SAS Viya validation window (not executed in offline tests), run four bounded synthetic queries against a non-sensitive test agent and collection:

1. `ram_query_agent` with `persistent` omitted -> verify `POST /query?synchronous=true&persistent=false` behavior and empty `query_session_id` (`""`) handling.
2. `ram_query_agent` with `persistent=true` -> verify explicit persistence opt-in returns a populated `query_session_id`.
3. `ram_query_collections` with `persistent` omitted -> verify `POST /query?synchronous=true&persistent=false` behavior and empty `query_session_id` (`""`) handling.
4. `ram_query_collections` with `persistent=true` -> verify explicit persistence opt-in returns a populated `query_session_id`.
