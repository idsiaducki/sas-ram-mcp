# 03 — Google Antigravity Setup

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-03-antigravity`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-01

This guide shows how to connect **Google Antigravity** to MCPRAM using either a local `stdio` server (Journey A) or a shared remote Streamable HTTP server (Journey B).

Both options below are `LIVE-VALIDATED` against MCPRAM v1.0.

## Option A — Local `stdio` (Workstation User)

Use this option if you completed [01 — Installation](01-installation.md) and [02 — Local `stdio` Setup](02-local-stdio.md) on your workstation.

### Step 1 — Confirm Your Local Credentials Are Active

Before opening Google Antigravity, verify that your local credential cache is valid:

```bash
.venv/bin/sas-ram-mcp auth status
```

**Expected result**:

- `Usable credential : yes`
- `Endpoint compatibility: compatible`

**If this fails**:

- Run `.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"` (see [02 — Local `stdio` Setup](02-local-stdio.md)).

### Step 2 — Add the Local `stdio` Server to Antigravity MCP Configuration

Open your Google Antigravity MCP configuration file and add the following server entry. Replace `/absolute/path/to/MCPRAM` with the full path to your cloned `MCPRAM` directory and replace `https://viya.example.com` (example URL) with your `<VIYA_URL>`:

```json
{
  "mcpServers": {
    "sas-ram": {
      "command": "/absolute/path/to/MCPRAM/.venv/bin/sas-ram-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "SAS_RAM_BASE_URL": "https://viya.example.com/SASRetrievalAgentManager/api/v1",
        "SAS_RAM_VERIFY_SSL": "true",
        "SAS_RAM_REQUEST_TIMEOUT": "30.0",
        "SAS_RAM_MCP_ENABLE_WRITE": "false",
        "SAS_RAM_MCP_ENABLE_DESTRUCTIVE": "false"
      }
    }
  }
}
```

> **Note**: Do **not** add `SAS_RAM_ACCESS_TOKEN` to this JSON file. With `sas-ram-mcp-login`, MCPRAM reads your owner-only `~/.sas-ram-mcp/credentials.json` cache automatically at request time. If your SAS Viya environment uses an enterprise CA, add `"SAS_RAM_CA_BUNDLE": "/path/to/ca-bundle.crt"` inside `"env"`.

### Step 3 — Reload MCP Servers in Google Antigravity

Save the configuration file and reload or refresh MCP servers in Google Antigravity.

**Expected result**:

- The `sas-ram` MCP server appears as connected without startup errors.

**If this fails**:

- Check that `"command"` points to the exact absolute path of `.venv/bin/sas-ram-mcp`.
- Confirm you did not leave a trailing comma in the JSON object.

---

## Option B — Remote MCPRAM (Shared Streamable HTTP)

Use this option if your platform team deployed MCPRAM remotely over HTTPS (see [04 — Remote Streamable HTTP Architecture](04-remote-http.md) and [05 — Kubernetes Deployment](05-kubernetes.md)).

### Observed Compatibility Boundary for Native `serverUrl`

Native Antigravity `serverUrl` OAuth transport is **not supported** with the currently validated SASLogon and RFC 7591 Dynamic Client Registration (DCR) architecture. In current validation, native `serverUrl` retrieves metadata but does not execute DCR, resulting in `Unauthorized` during `initialize`.

To connect Google Antigravity to remote MCPRAM, use the validated, pinned **`mcp-remote@0.17.1`** bridge.

### Step 1 — Verify Node.js / `npx` Is Installed

`mcp-remote@0.17.1` runs via `npx` (bundled with Node.js):

```bash
npx --version
```

**Expected result**:

- Prints a version number (for example, `10.9.0`).

**If this fails**:

- Install a supported Node.js LTS release so `npx` is available on your `PATH`.

### Step 2 — Add the Remote Server Entry Using `mcp-remote@0.17.1`

Open your Google Antigravity MCP configuration file and add the entry below. Replace the example URL `https://mcp.example.com/sas-ram-mcp` with your `<MCPRAM_URL>`:

```json
{
  "mcpServers": {
    "sas-ram-remote": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.17.1", "https://mcp.example.com/sas-ram-mcp"]
    }
  }
}
```

> **Warning**: Always pin the exact version `mcp-remote@0.17.1`. Do not use unpinned tags such as `mcp-remote@latest`.

> **Note**: If you previously configured a local `stdio` server (`sas-ram`), disable it while validating remote mode so you are certain tool calls go to `sas-ram-remote`.

### Step 3 — Complete Interactive OAuth Sign-In

Save the configuration file and refresh MCP servers in Google Antigravity:

1. `mcp-remote@0.17.1` registers an ephemeral local callback with MCPRAM's `OAuthProxy` via DCR.
2. Your browser opens to SASLogon for sign-in and displays the FastMCP consent screen.
3. Approve access and return to Google Antigravity.

**Expected result**:

- The browser shows authorization succeeded and `sas-ram-remote` connects cleanly.

**If this fails**:

- If you see `"Client Not Registered"` after a server migration or signing-key rotation, clear the local `mcp-remote` cache (`rm -rf ~/.mcp-auth`) and reconnect.
- See [07 — Troubleshooting](07-troubleshooting.md) for other OAuth errors.

---

## Validate Your Connection

Run these two checks in Google Antigravity after either Option A or Option B.

### Check 1 — Run `ram_status`

Ask Google Antigravity to invoke the `ram_status` tool (it takes no parameters).

**Expected result**:

- The tool succeeds and reports SAS RAM health metadata, including:
  - Status: `ok`
  - API version: `1`

**If this fails**:

- For Option A, run `.venv/bin/sas-ram-mcp auth status` to verify your local token has not expired.
- For Option B, confirm your browser sign-in completed and check [07 — Troubleshooting](07-troubleshooting.md).

### Check 2 — Verify the Default Tool Count

Inspect the visible tools list (`tools/list`) for your MCPRAM server in Google Antigravity.

**Expected result**:

- Exactly **`16` tools** are visible by default (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- You do **not** need to enable `WRITE` tools to validate MCPRAM.

> **Security note**: Antigravity allows toggling individual tools on or off in the UI. Treat client-side toggles as local convenience only—the authoritative safety boundary is always the server-side `SAS_RAM_MCP_ENABLE_WRITE` setting.

## Troubleshooting

- Beginner symptom guide: [07 — Troubleshooting](07-troubleshooting.md)
- Detailed technical troubleshooting: [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md)
- Full client compatibility notes: [docs/client-compatibility.md](../../client-compatibility.md)
