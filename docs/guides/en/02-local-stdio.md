# 02 — Local `stdio` Setup

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-02-local-stdio`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-01

This guide shows how to authenticate to SAS Viya, verify your local credentials, and run MCPRAM over local `stdio` transport safely on your workstation.

## What `stdio` Means

`stdio` (standard input and output) means your MCP client launches MCPRAM as a local background process on your computer and talks to it through standard input/output pipes—no local HTTP port is opened and no other machine can connect to it.

## How MCPRAM Resolves Local Credentials

In `stdio` mode, MCPRAM checks three local credential sources in this exact order on every request:

1. **`SAS_RAM_ACCESS_TOKEN` environment variable** (highest precedence, for temporary runtime use only).
2. **MCPRAM credential cache**: `~/.sas-ram-mcp/credentials.json` (created by `sas-ram-mcp-login`, recommended).
3. **SAS CLI credential cache**: `~/.sas/credentials.json` (created by `sas-viya auth loginCode`, using `SAS_CLI_PROFILE`, default `Default`).

> **Warning**: Do **not** put `SAS_RAM_ACCESS_TOKEN` in `~/.bashrc`, `~/.zshrc`, or tracked configuration files, and do not paste bearer tokens into commands that remain in your shell history. Use `sas-ram-mcp-login` so tokens stay in an owner-only (`0600`) file outside Git.

### Credential File Security Checks

MCPRAM refuses to read `~/.sas-ram-mcp/credentials.json` or `~/.sas/credentials.json` if:

- The file is a symbolic link (`unsafe_symlink`).
- On Linux or macOS, group or world permissions are set (`unsafe_permissions`; MCPRAM requires owner-only permissions such as `0600` or `0400`).
- The cached credential endpoint host does not match `SAS_RAM_BASE_URL` (`endpoint_mismatch`).

## Key Environment Variables for Local `stdio`

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `SAS_RAM_BASE_URL` | Yes | *(none)* | Full SAS RAM API v1 base URL, including `/SASRetrievalAgentManager/api/v1` (example: `https://viya.example.com/SASRetrievalAgentManager/api/v1`) |
| `SAS_RAM_VERIFY_SSL` | No | `true` | Enforce TLS certificate verification. Keep `true` in production; never disable certificate verification. |
| `SAS_RAM_CA_BUNDLE` | No | *(none)* | Path to a PEM Certificate Authority bundle if your SAS Viya server uses an internal or enterprise CA |
| `SAS_CLI_PROFILE` | No | `Default` | SAS CLI profile name when reusing `~/.sas/credentials.json` |

## Step 1 — Configure the SAS RAM Base URL

Set `SAS_RAM_BASE_URL` in your current shell session. Replace `<VIYA_URL>` with your SAS Viya origin (example: `https://viya.example.com`):

```bash
export SAS_RAM_BASE_URL="<VIYA_URL>/SASRetrievalAgentManager/api/v1"
```

If your SAS Viya server uses an enterprise CA not in your system trust store, also export `SAS_RAM_CA_BUNDLE`:

```bash
export SAS_RAM_CA_BUNDLE="/path/to/enterprise-ca-bundle.crt"
```

**Expected result**:

- Running `echo "$SAS_RAM_BASE_URL"` prints a URL starting with `https://` and ending with `/SASRetrievalAgentManager/api/v1`.

**If this fails**:

- Confirm there is no trailing typo in `/SASRetrievalAgentManager/api/v1`. The path is case-sensitive.

## Step 2 — Authenticate to SAS Viya

Run the interactive login helper. It uses OIDC discovery and OAuth Authorization Code with PKCE (Proof Key for Code Exchange, `S256`) and writes an owner-only (`0600`) cache file to `~/.sas-ram-mcp/credentials.json`:

```bash
.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"
```

If automatic browser opening is unavailable (for example, in WSL or an SSH session), pass `--no-browser`:

```bash
.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>" --no-browser
```

Follow the browser prompt to sign in to SASLogon and complete authorization.

**Expected result**:

- `sas-ram-mcp-login` reports that credentials were saved to `~/.sas-ram-mcp/credentials.json` and exits with code `0`.

Verify your credential status without displaying any token:

```bash
.venv/bin/sas-ram-mcp auth status
```

**Expected result**:

- `Selected provider` shows `mcpram_cache` (or `sas_cli` if using SAS CLI credentials).
- `Usable credential` shows `yes`.
- `Endpoint compatibility` shows `compatible`.

**If this fails**:

- If `sas-ram-mcp-login` fails with a TLS error, set `SAS_RAM_CA_BUNDLE` to your enterprise CA PEM file and retry. Never disable TLS verification.
- If `Endpoint compatibility` shows `mismatch`, re-run `sas-ram-mcp-login --endpoint "<VIYA_URL>"` using the exact same host as `SAS_RAM_BASE_URL`.
- To clear only MCPRAM's cached credentials at any time (leaving `~/.sas/credentials.json` untouched), run:

```bash
.venv/bin/sas-ram-mcp auth logout
```

## Step 3 — Start MCPRAM in `stdio` Mode

Test that MCPRAM starts cleanly over `stdio`:

```bash
.venv/bin/sas-ram-mcp --transport stdio
```

You can also start it via Python module syntax:

```bash
.venv/bin/python -m sas_ram_mcp
```

## Step 4 — Validate That the Process Starts

In `stdio` mode, MCPRAM waits silently for JSON-RPC messages on standard input. It does not print a banner or listen on a network port.

**Expected result**:

- The command stays running without printing an error or stack trace.
- Press `Ctrl+C` to stop the test process once you confirm it starts cleanly.

**If this fails**:

- If it exits immediately with a configuration error, check that `SAS_RAM_BASE_URL` is valid and starts with `https://`.
- If it reports a missing Python module, confirm you ran `.venv/bin/sas-ram-mcp` from the virtual environment created in [01 — Installation](01-installation.md).

## Step 5 — Proceed to Client Configuration

Your workstation now has a verified local MCPRAM server and cached credentials.

Continue to [03 — Google Antigravity Setup](03-antigravity.md) (Option A — Local `stdio`) to connect your MCP client and run `ram_status`.

## What Success Looks Like

- `.venv/bin/sas-ram-mcp auth status` exits with `0`, reports `Usable credential : yes`, and shows `Endpoint compatibility: compatible`.
- `~/.sas-ram-mcp/credentials.json` has owner-only permissions (`-rw-------`, `0600`) and is not a symlink.
- `.venv/bin/sas-ram-mcp --transport stdio` starts cleanly and waits for an MCP client without errors.

## Common Mistakes

| Mistake | Symptom | Fix |
| --- | --- | --- |
| **Wrong `SAS_RAM_BASE_URL`** | `404` errors or `Endpoint compatibility: mismatch` | Include the exact path `/SASRetrievalAgentManager/api/v1` and match the host used in `sas-ram-mcp-login`. |
| **Expired token** | `auth status` shows `expired` or tool calls return authentication errors | Run `.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"` again to refresh `~/.sas-ram-mcp/credentials.json`. |
| **TLS trust issue** | Certificate verification error during login or tool calls | Keep `SAS_RAM_VERIFY_SSL=true` and set `SAS_RAM_CA_BUNDLE` to your enterprise CA PEM file. |
| **Incorrect SAS CLI profile** | `sas_cli` provider shows `missing` or wrong host | Set `SAS_CLI_PROFILE` to the active profile name in `~/.sas/credentials.json`, or switch to `sas-ram-mcp-login`. |
| **Credential permission or symlink failure** | `auth status` reports `unsafe_permissions` or `unsafe_symlink` | Run `chmod 600 ~/.sas-ram-mcp/credentials.json` (and ensure the file is a regular file, not a symlink). |

For more diagnostics, see [07 — Troubleshooting](07-troubleshooting.md) and [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).
