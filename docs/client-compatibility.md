# Client Validation Notes

This document provides client-specific setup notes, troubleshooting observations, and acceptance procedures supporting the authoritative public compatibility matrix in [COMPATIBILITY.md](../COMPATIBILITY.md).

## Summary of Client Verification States

Compatibility is **never assumed**. Client observations map to the unified evidence classifications defined in [COMPATIBILITY.md](../COMPATIBILITY.md) (`UNIT_TESTED`, `CONTRACT_TESTED`, `LIVE_VALIDATED`, `LIVE_VALIDATED_CONDITIONAL`, `UNVERIFIED`, `UNSUPPORTED_IN_OBSERVED_TEST`; shorthand in acceptance runs: `VERIFIED` = `LIVE_VALIDATED`, `DOCUMENTED` = `UNVERIFIED` setup documented only, `PARTIAL` = `LIVE_VALIDATED_CONDITIONAL`, `FAILED` = `UNSUPPORTED_IN_OBSERVED_TEST`):

| Client | `stdio` | Remote `oauth-proxy` (SASLogon) | Remote `resource-server` (RFC 8414 + DCR AS) |
| --- | --- | --- | --- |
| **Google Antigravity** | `VERIFIED` | `LIVE_VALIDATED` *(via pinned `mcp-remote@0.17.1`)*; `UNSUPPORTED_IN_OBSERVED_TEST` *(native `serverUrl`)* | `UNSUPPORTED_IN_OBSERVED_TEST` *(against SASLogon)* |
| **Visual Studio Code** | `DOCUMENTED` | `LIVE_VALIDATED_CONDITIONAL` *(native CIMD with GitHub Copilot; requires outbound HTTPS egress to metadata host)* | `UNVERIFIED` |
| **Claude Code** | `DOCUMENTED` | `UNVERIFIED` | `UNVERIFIED` |
| **Cursor / Other Clients** | `UNVERIFIED` | `UNVERIFIED` | `UNVERIFIED` |

See [COMPATIBILITY.md](../COMPATIBILITY.md) for the full evidence-backed compatibility matrix across transports, tool surfaces, and Kubernetes platforms.

---

## Google Antigravity

- **Local `stdio`**: `LIVE_VALIDATED` against core discovery and query tools using the local credential chain (`sas-ram-mcp-login`).
- **Remote `oauth-proxy` via pinned bridge**: `LIVE_VALIDATED` using pinned `mcp-remote@0.17.1` across all `16` default tools, all `5` opt-in `WRITE` tools (during an opt-in write window), persistent single-replica PVC restarts, and bounded DCR registration TTL:

```json
{
  "mcpServers": {
    "sas-ram-remote": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.17.1", "https://<SAS_VIYA_HOST>/sas-ram-mcp"]
    }
  }
}
```

  - Always pin an exact `mcp-remote` version; never use an unpinned tag.
  - `mcp-remote` registers its local ephemeral callback (`http://localhost:<port>/oauth/callback`) via RFC 7591 Dynamic Client Registration (DCR) against MCPRAM's `OAuthProxy`, **not** against SASLogon. SASLogon's `redirect_uri` remains strictly `https://<SAS_VIYA_HOST>/sas-ram-mcp/auth/callback`.
  - Only the upstream SASLogon access token is forwarded to SAS RAM (never FastMCP's reference JWT).
- **Native `serverUrl` limitation**: Native `serverUrl` OAuth transport is **not supported** for `oauth-proxy` because it fetches RFC 9728 and RFC 8414 metadata but does not execute RFC 7591 DCR, resulting in `Error: calling initialize: sending initialize: Unauthorized`. Use a DCR-capable bridge such as pinned `mcp-remote@0.17.1`.
- **Client-local enablement controls (defense in depth)**: Antigravity provides a server-level **Enabled** switch and **per-tool enable/disable** toggles. Disabling unused `WRITE` tools or sensitive `READ_ONLY` observability tools (`ram_list_queries`, `ram_list_llm_calls`, `ram_list_retrieval_calls`, `ram_list_tool_calls`) narrows a local session's capability set, but client-side toggles are **not** a security boundary and never replace server-side risk gates (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- **Migration / cache note**: When switching a deployment between ephemeral storage and a persistent PVC (or rotating `SAS_RAM_MCP_JWT_SIGNING_KEY`), existing `mcp-remote` clients may report `"Client Not Registered"`. Clear `~/.mcp-auth` and reconnect once to complete a clean DCR + SASLogon login.

---

## Visual Studio Code / GitHub Copilot

- **Native remote MCP via CIMD**: `LIVE_VALIDATED_CONDITIONAL`. Visual Studio Code uses OAuth Client ID Metadata Documents (CIMD) rather than RFC 7591 DCR. FastMCP fetches and validates the client metadata document with built-in SSRF protections, completes SASLogon login, and executes MCP tools.
- **Outbound HTTPS egress prerequisite**: Native CIMD requires outbound HTTPS from the `sas-ram-mcp` server to the client metadata host.
- **Security and egress constraint**: In deployments with strict egress `NetworkPolicy` blocking outbound HTTPS to external metadata hosts, native CIMD cannot complete unless that metadata host is explicitly permitted (for example, via an FQDN egress policy where supported by the CNI; note that Cilium `toFQDNs` requires the DNS L7 proxy) or the user connects through a local bridge such as pinned `mcp-remote@0.17.1`.

---

## Generic MCP Clients

- **Local `stdio` requirements**:
  - Ability to launch a local subprocess (`sas-ram-mcp --transport stdio` or `python -m sas_ram_mcp`) with `SAS_RAM_BASE_URL` configured.
  - Credentials supplied via `SAS_RAM_ACCESS_TOKEN`, `~/.sas-ram-mcp/credentials.json` (`sas-ram-mcp-login`), or `~/.sas/credentials.json`.
- **Remote `oauth-proxy` requirements (SAS Viya / SASLogon)**:
  - Streamable HTTP MCP transport over verified HTTPS.
  - RFC 9728 Protected Resource Metadata discovery (`/.well-known/oauth-protected-resource/sas-ram-mcp`).
  - RFC 8414 path-inserted Authorization Server metadata discovery (`/.well-known/oauth-authorization-server/sas-ram-mcp`).
  - Authorization Code + PKCE (`S256`) with either RFC 7591 DCR or OAuth CIMD (subject to server egress policy).
- **Remote `resource-server` requirements (RFC 8414 + DCR-compliant AS)**:
  - Intended only for Authorization Servers that publish RFC 8414 metadata at the expected path and expose `registration_endpoint` (not recommended for SASLogon).
  - Exact `client_id` / `azp` values must be observed safely before populating `SAS_RAM_MCP_ALLOWED_CLIENT_IDS` (never invented).
- **Claude Code, Cursor & other clients**: `UNVERIFIED` pending live interoperability validation against `sas-ram-mcp`.

---

## Resource-Server Acceptance Test Plan

For deployments targeting an RFC 8414 + DCR-compliant Authorization Server in `resource-server` mode, execute this checklist independently for each target client before changing its status from `UNVERIFIED` to `LIVE_VALIDATED`:

1. **Google Antigravity**
2. **Visual Studio Code**
3. **Claude Code**

### Preconditions

- Remote `sas-ram-mcp` endpoint deployed in `resource-server` mode (`https://<SAS_VIYA_HOST>/sas-ram-mcp`) over verified TLS (never disable TLS verification).
- RFC 9728 metadata reachable at `https://<SAS_VIYA_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp`.
- Authorized non-sensitive test user, agent, and collection; zero static bearer tokens in client configuration.

### Verification Steps

1. Configure `https://<SAS_VIYA_HOST>/sas-ram-mcp` with zero static tokens and initiate an unauthenticated connection; verify HTTP `401` with `WWW-Authenticate`.
2. Confirm RFC 9728 metadata fetch (`200`), Authorization Server discovery, and Authorization Code + PKCE (`S256`) login.
3. Reconnect authenticated and verify `ram_status`, `ram_list_agents`, and `ram_list_collections` return only authorized items.
4. Invoke `ram_query_agent` and `ram_query_collections` omitting `persistent` (implicit `persistent=false`) and confirm transient `query_session_id` semantics.
5. Invoke `ram_query_agent` and `ram_query_collections` with explicit `persistent=true` and confirm durable session behavior.
6. Send a synthetic prompt exceeding `SAS_RAM_MCP_MAX_QUERY_CHARS` (`>16000` characters) and confirm `[validation_error]` without echoing the prompt.
7. Trigger concurrent queries above `SAS_RAM_MCP_MAX_CONCURRENT_QUERIES` and confirm excess calls fail fast with `overload_error` while `ram_status` still succeeds.
8. During bounded onboarding, temporarily enable `SAS_RAM_MCP_LOG_CLIENT_IDENTITY=true` to observe verified `(client_id, azp)` pairs, configure `SAS_RAM_MCP_ALLOWED_CLIENT_IDS`, and reset `SAS_RAM_MCP_LOG_CLIENT_IDENTITY=false`.
9. Confirm zero bearer tokens, refresh tokens, authorization codes, PKCE verifiers, or cookies appear in client or server logs, and classify the run as `LIVE_VALIDATED` (`VERIFIED`), `LIVE_VALIDATED_CONDITIONAL` (`PARTIAL`), or `UNSUPPORTED_IN_OBSERVED_TEST` (`FAILED`).

---

## Evidence Recording Template

Record one sanitized summary per client validation run (do not commit internal hostnames or secrets):

| Field | Recorded Value |
| --- | --- |
| **Date (UTC)** | `<YYYY-MM-DD>` |
| **Client Name & Version** | `<client name and exact version>` |
| **Auth Mode** | `oauth-proxy` or `resource-server` |
| **Endpoint Pattern** | `https://<SAS_VIYA_HOST>/sas-ram-mcp` |
| **Core Tool Results** | `<PASS / FAIL per tool, including persistent=false and persistent=true>` |
| **Observed `client_id` / `azp`** | `<observed value or n/a>` |
| **Bounds Checks (`SAS_RAM_MCP_MAX_QUERY_CHARS` / `overload_error`)** | `<PASS / FAIL / SKIPPED>` |
| **Failures / Gaps** | `<none or sanitized summary>` |
| **Final Status** | `<LIVE_VALIDATED (VERIFIED) / LIVE_VALIDATED_CONDITIONAL (PARTIAL) / UNSUPPORTED_IN_OBSERVED_TEST (FAILED)>` |
