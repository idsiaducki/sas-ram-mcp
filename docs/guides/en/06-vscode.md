# 06 — Visual Studio Code Setup

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-06-vscode`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-01

This guide explains how to connect **Visual Studio Code** to a remote MCPRAM (`oauth-proxy`) deployment using native remote MCP with **OAuth Client ID Metadata Documents (CIMD)**.

- **Compatibility classification**: `LIVE-VALIDATED-CONDITIONAL` (see [COMPATIBILITY.md](../../../COMPATIBILITY.md)).

## What CIMD Means in Plain Language

Most OAuth clients either use a pre-registered `client_id` or call a Dynamic Client Registration (**DCR**) endpoint. Visual Studio Code native remote MCP uses **CIMD** (OAuth Client ID Metadata Documents) instead:

1. Visual Studio Code sends an HTTPS URL as its `client_id`.
2. MCPRAM (via FastMCP `OAuthProxy`) makes an outbound HTTPS request to that URL (`<CLIENT_METADATA_HOST>`) to fetch and verify the client's metadata document.
3. FastMCP applies built-in **SSRF** (Server-Side Request Forgery) protections before fetching the URL.
4. Once verified, SASLogon sign-in and FastMCP consent complete normally.

## Required Prerequisite: Outbound HTTPS Egress

Because MCPRAM must fetch the client metadata document from `<CLIENT_METADATA_HOST>`, native VS Code CIMD works **only** when the MCPRAM server pod has outbound HTTPS (TCP `443`) access to `<CLIENT_METADATA_HOST>`.

### What Happens If Egress Is Blocked

If a firewall or strict Kubernetes egress `NetworkPolicy` blocks outbound HTTPS from the `sas-ram-mcp` pod to `<CLIENT_METADATA_HOST>`:

- Authentication does not progress after VS Code initiates OAuth login because MCPRAM cannot fetch the client metadata document.

> **Security rule**: Never disable FastMCP's SSRF protection, and never disable TLS certificate verification or remove your `NetworkPolicy` globally. Instead, choose one of the two safe options below:
>
> 1. **Allow the specific metadata host**: permit outbound TCP `443` to `<CLIENT_METADATA_HOST>` in your egress policy (for example, via an FQDN-aware egress policy where supported by your CNI).
> 2. **Use a local DCR bridge**: connect through pinned `mcp-remote@0.17.1` instead of native CIMD so no external metadata fetch is required from the server pod.

## Configuring Visual Studio Code

MCPRAM does not hard-code a single `.vscode/mcp.json` schema version in this repository because Visual Studio Code's native MCP configuration UI and file schema evolve across VS Code releases.

To configure your remote MCPRAM server in Visual Studio Code:

1. Review [docs/client-compatibility.md](../../client-compatibility.md) for current Visual Studio Code compatibility notes.
2. Use Visual Studio Code's built-in MCP server setup flow (Command Palette / MCP configuration UI or supported workspace/user MCP configuration file) to add your remote Streamable HTTP URL:
   - Example protocol endpoint (example only): `https://mcp.example.com/sas-ram-mcp`
   - Do **not** enter `/ram-mcp` (that is the human browser landing page, not the MCP protocol endpoint).
   - Do **not** enter a static bearer token.
3. Start the server connection in Visual Studio Code and complete the interactive SASLogon sign-in and consent prompt in your browser.

### Alternative: Using Pinned `mcp-remote@0.17.1`

If your Kubernetes cluster blocks outbound HTTPS egress to `<CLIENT_METADATA_HOST>` and cannot allow it, configure Visual Studio Code to launch a local stdio MCP command backed by pinned `mcp-remote@0.17.1` pointing to your `<MCPRAM_URL>` (example: `https://mcp.example.com/sas-ram-mcp`), using the same `npx -y mcp-remote@0.17.1 <MCPRAM_URL>` bridge pattern documented in [03 — Google Antigravity Setup](03-antigravity.md).

## Validate Your Connection

Run both checks after authentication succeeds:

1. **Invoke `ram_status`** (no parameters):
   - **Expected result**: succeeds and reports `Status: ok` and `API version: 1`.
2. **Inspect the tool list**:
   - **Expected result**: exactly **`16` default tools** are visible (`SAS_RAM_MCP_ENABLE_WRITE=false`).

## Troubleshooting

- If VS Code authentication hangs or fails during OAuth discovery, see [07 — Troubleshooting](07-troubleshooting.md#vs-code-native-cimd-does-not-complete-authentication) and [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).
