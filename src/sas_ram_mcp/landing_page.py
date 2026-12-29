"""Static, no-JavaScript HTML browser landing page for MCPRAM (GET /ram-mcp).

Renders only static deployment configuration and the authoritative MCP tool
catalogue from ``sas_ram_mcp.tools.registry.SHIPPED_TOOL_SPECS``. Performs zero
SAS RAM calls, zero OAuth state-store reads, zero filesystem reads, and zero
untrusted request-header inspection.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from sas_ram_mcp import __version__
from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import ConfigurationError
from sas_ram_mcp.remote_auth import validate_public_base_url
from sas_ram_mcp.tools.registry import (
    CAPABILITY_GROUP_ORDER,
    SHIPPED_TOOL_SPECS,
    ToolRegistrationSpec,
    ToolRiskClass,
    is_risk_class_enabled,
)

LANDING_PAGE_PATH = "/ram-mcp"
VALIDATED_VIYA_BASELINE = "2026.11"
SAS_RAM_API_VERSION = "v1"
PINNED_MCP_REMOTE_VERSION = "0.17.1"

LANDING_CSS = (
    ":root{color-scheme:light dark;--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;"
    "--muted:#475569;--border:#cbd5e1;--accent:#0369a1;--code-bg:#f1f5f9;"
    "--warn-bg:#fef3c7;--warn-fg:#92400e;--ok-bg:#dcfce7;--ok-fg:#166534;"
    "--off-bg:#e2e8f0;--off-fg:#334155}"
    "@media(prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1e293b;"
    "--fg:#f1f5f9;--muted:#94a3b8;--border:#334155;--accent:#38bdf8;"
    "--code-bg:#0b1220;--warn-bg:#451a03;--warn-fg:#fde68a;--ok-bg:#052e16;"
    "--ok-fg:#86efac;--off-bg:#334155;--off-fg:#cbd5e1}}"
    "*{box-sizing:border-box}"
    "body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;"
    "background:var(--bg);color:var(--fg);line-height:1.55}"
    "main{max-width:960px;margin:0 auto;padding:2rem 1.25rem 3rem}"
    "header,section,footer{background:var(--card);border:1px solid var(--border);"
    "border-radius:10px;padding:1.25rem 1.5rem;margin-bottom:1.25rem}"
    "h1{margin:0 0 .25rem;font-size:1.65rem}"
    "h2{margin:0 0 .75rem;font-size:1.15rem}"
    "h3{margin:1rem 0 .4rem;font-size:1rem}"
    "p{margin:.4rem 0}"
    ".subtitle{color:var(--muted);font-weight:600;margin-top:0}"
    ".badges{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:.85rem}"
    ".badge{display:inline-block;padding:.2rem .55rem;border-radius:999px;"
    "font-size:.82rem;font-weight:600;border:1px solid var(--border);background:var(--code-bg)}"
    ".badge-ok{background:var(--ok-bg);color:var(--ok-fg);border-color:transparent}"
    ".badge-warn{background:var(--warn-bg);color:var(--warn-fg);border-color:transparent}"
    ".badge-off{background:var(--off-bg);color:var(--off-fg);border-color:transparent}"
    ".notice{background:var(--warn-bg);color:var(--warn-fg);padding:.75rem 1rem;"
    "border-radius:8px;font-size:.92rem;margin-bottom:.9rem}"
    ".endpoint-box{padding:.75rem 1rem;border:1px solid var(--accent);border-radius:8px;"
    "background:var(--code-bg);margin:.5rem 0}"
    ".endpoint-label{font-size:.8rem;color:var(--muted);text-transform:uppercase;"
    "letter-spacing:.04em;margin-bottom:.25rem}"
    "code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88rem}"
    ".copyable{display:block;font-size:1rem;font-weight:600;word-break:break-all;"
    "user-select:all;-webkit-user-select:all}"
    "pre{background:var(--code-bg);padding:.75rem 1rem;border-radius:8px;"
    "overflow-x:auto;border:1px solid var(--border);user-select:all;-webkit-user-select:all}"
    "details{border:1px solid var(--border);border-radius:8px;padding:.55rem .85rem;"
    "margin-bottom:.65rem}"
    "summary{cursor:pointer;font-weight:600}"
    "table{width:100%;border-collapse:collapse;margin-top:.6rem;font-size:.9rem}"
    "th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid var(--border)}"
    "th{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.03em}"
    "ul{margin:.4rem 0 .2rem;padding-left:1.25rem}"
    "li{margin:.25rem 0}"
    "footer{font-size:.88rem;color:var(--muted)}"
)

LANDING_STYLE_CSP_HASH = base64.b64encode(
    hashlib.sha256(LANDING_CSS.encode("utf-8")).digest()
).decode("ascii")


@dataclass(frozen=True)
class LandingUrls:
    """Trusted external URLs derived strictly from server configuration."""

    landing_url: str
    protocol_url: str


@dataclass(frozen=True)
class CatalogueEntry:
    """Single immutable tool row derived from ``ToolRegistrationSpec``."""

    name: str
    operation_id: str
    risk_class: ToolRiskClass
    capability_group: str
    active: bool
    exposure_label: str


@dataclass(frozen=True)
class LandingCatalogue:
    """Authoritative static tool catalogue derived from ``SHIPPED_TOOL_SPECS``."""

    entries: tuple[CatalogueEntry, ...]
    grouped: tuple[tuple[str, tuple[CatalogueEntry, ...]], ...]
    active_count: int
    default_count: int
    write_count: int
    total_count: int
    destructive_exposed_count: int


def _coarse_version_label(version: str) -> str:
    """Return a clean semantic version label without build/prerelease metadata."""
    parts = [part for part in version.strip().split(".") if part]
    if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
        return f"v{parts[0]}.{parts[1]}.{parts[2]}"
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        return f"v{parts[0]}.{parts[1]}"
    return "v1.0"


def _normalize_configured_http_path(mcp_http_path: str) -> str:
    cleaned = mcp_http_path.strip()
    if not cleaned.startswith("/") or "//" in cleaned or ".." in cleaned:
        raise ConfigurationError(
            "SAS_RAM_MCP_HTTP_PATH must be a normalized absolute path such as /sas-ram-mcp."
        )
    if "?" in cleaned or "#" in cleaned or "\\" in cleaned:
        raise ConfigurationError(
            "SAS_RAM_MCP_HTTP_PATH must not contain query, fragment, or backslash characters."
        )
    normalized = cleaned.rstrip("/") or "/"
    if normalized == LANDING_PAGE_PATH:
        raise ConfigurationError(
            f"SAS_RAM_MCP_HTTP_PATH must not conflict with landing page route {LANDING_PAGE_PATH}."
        )
    return normalized


def derive_landing_urls(mcp_base_url: str | None, mcp_http_path: str) -> LandingUrls:
    """Derive trusted public landing and MCP protocol URLs from configuration.

    Never reads untrusted request headers (``Host``, ``X-Forwarded-*``) and never
    uses upstream ``SAS_RAM_BASE_URL``. Fails closed when ``SAS_RAM_MCP_BASE_URL``
    and ``SAS_RAM_MCP_HTTP_PATH`` are inconsistent.
    """
    validated_base = validate_public_base_url(mcp_base_url)
    normalized_http_path = _normalize_configured_http_path(mcp_http_path)
    parsed = urlsplit(validated_base)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    base_path = parsed.path.rstrip("/")

    if normalized_http_path == "/":
        if base_path:
            raise ConfigurationError(
                "SAS_RAM_MCP_BASE_URL path does not match configured SAS_RAM_MCP_HTTP_PATH '/'."
            )
        prefix = ""
        protocol_url = f"{origin}/"
    elif not base_path:
        # Origin-only SAS_RAM_MCP_BASE_URL (e.g. https://mcp.example.com with
        # SAS_RAM_MCP_HTTP_PATH=/mcp or /sas-ram-mcp): matches FastMCP's resource URL
        # composition (<origin><mcp_http_path>) and places the landing page at /ram-mcp.
        prefix = ""
        protocol_url = f"{origin}{normalized_http_path}"
    else:
        if not base_path.endswith(normalized_http_path):
            raise ConfigurationError(
                "SAS_RAM_MCP_BASE_URL path must end with the configured SAS_RAM_MCP_HTTP_PATH "
                f"({normalized_http_path!r}) when the landing page is enabled."
            )
        prefix = base_path[: len(base_path) - len(normalized_http_path)]
        if prefix and not prefix.startswith("/"):
            raise ConfigurationError("Invalid external prefix in SAS_RAM_MCP_BASE_URL.")
        protocol_url = f"{origin}{prefix}{normalized_http_path}"

    landing_url = f"{origin}{prefix}{LANDING_PAGE_PATH}"
    return LandingUrls(landing_url=landing_url, protocol_url=protocol_url)


def build_landing_catalogue(
    settings: Settings,
    *,
    specs: Sequence[ToolRegistrationSpec] = SHIPPED_TOOL_SPECS,
) -> LandingCatalogue:
    """Build the static tool catalogue exclusively from ``SHIPPED_TOOL_SPECS``."""
    entries: list[CatalogueEntry] = []
    buckets: dict[str, list[CatalogueEntry]] = {}

    for spec in specs:
        active = is_risk_class_enabled(spec.risk_class, settings)
        if spec.risk_class in (ToolRiskClass.READ_ONLY, ToolRiskClass.EXECUTION):
            exposure_label = "Default (active)"
        elif spec.risk_class is ToolRiskClass.WRITE:
            exposure_label = "Opt-in WRITE (enabled)" if active else "Opt-in WRITE (disabled)"
        else:
            exposure_label = "Disabled"

        group = spec.capability_group.strip() or "Other"
        entry = CatalogueEntry(
            name=spec.name,
            operation_id=spec.operation_id,
            risk_class=spec.risk_class,
            capability_group=group,
            active=active,
            exposure_label=exposure_label,
        )
        entries.append(entry)
        buckets.setdefault(group, []).append(entry)

    ordered_groups: list[tuple[str, tuple[CatalogueEntry, ...]]] = []
    seen_groups: set[str] = set()
    for group_name in CAPABILITY_GROUP_ORDER:
        if group_name in buckets:
            ordered_groups.append((group_name, tuple(buckets[group_name])))
            seen_groups.add(group_name)
    for group_name, group_entries in buckets.items():
        if group_name not in seen_groups:
            ordered_groups.append((group_name, tuple(group_entries)))

    default_count = sum(
        1 for spec in specs if spec.risk_class in (ToolRiskClass.READ_ONLY, ToolRiskClass.EXECUTION)
    )
    write_count = sum(1 for spec in specs if spec.risk_class is ToolRiskClass.WRITE)
    active_count = sum(1 for entry in entries if entry.active)
    destructive_exposed_count = sum(
        1 for entry in entries if entry.risk_class is ToolRiskClass.DESTRUCTIVE and entry.active
    )

    return LandingCatalogue(
        entries=tuple(entries),
        grouped=tuple(ordered_groups),
        active_count=active_count,
        default_count=default_count,
        write_count=write_count,
        total_count=len(entries),
        destructive_exposed_count=destructive_exposed_count,
    )


def landing_page_headers() -> dict[str, str]:
    """Return strict security headers applied exclusively to the landing-page response."""
    csp = (
        "default-src 'none'; "
        "script-src 'none'; "
        f"style-src 'sha256-{LANDING_STYLE_CSP_HASH}'; "
        "img-src 'none'; "
        "connect-src 'none'; "
        "font-src 'none'; "
        "object-src 'none'; "
        "media-src 'none'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )
    return {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "Permissions-Policy": (
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()"
        ),
        "Cache-Control": "no-store",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


def render_landing_page(
    settings: Settings,
    *,
    specs: Sequence[ToolRegistrationSpec] = SHIPPED_TOOL_SPECS,
    version: str = __version__,
) -> str:
    """Render deterministic, escaped, JavaScript-free HTML for ``GET /ram-mcp``."""
    urls = derive_landing_urls(settings.mcp_base_url, settings.mcp_http_path)
    catalogue = build_landing_catalogue(settings, specs=specs)
    coarse_ver = _coarse_version_label(version)

    auth_badge = (
        "OAuth 2.0 + PKCE (oauth-proxy)"
        if settings.mcp_auth_mode == "oauth-proxy"
        else "OAuth 2.0 Resource Server (JWT/JWKS)"
    )
    write_badge_class = "badge-warn" if settings.enable_write else "badge-off"
    write_badge_text = (
        f"WRITE enabled ({catalogue.write_count} opt-in)"
        if settings.enable_write
        else f"WRITE disabled by default (+{catalogue.write_count} opt-in)"
    )

    antigravity_snippet = json.dumps(
        {
            "mcpServers": {
                "sas-ram-remote": {
                    "command": "npx",
                    "args": ["-y", f"mcp-remote@{PINNED_MCP_REMOTE_VERSION}", urls.protocol_url],
                }
            }
        },
        indent=2,
    )

    catalogue_sections: list[str] = []
    for group_name, group_entries in catalogue.grouped:
        is_write_group = all(entry.risk_class is ToolRiskClass.WRITE for entry in group_entries)
        if is_write_group:
            state_suffix = (
                "currently enabled" if settings.enable_write else "currently disabled by default"
            )
            summary_label = f"{group_name} ({len(group_entries)} — {state_suffix})"
        else:
            summary_label = f"{group_name} ({len(group_entries)})"

        rows_html: list[str] = []
        for entry in group_entries:
            rows_html.append(
                "<tr>"
                f"<td><code>{_esc(entry.name)}</code></td>"
                f"<td><code>{_esc(entry.operation_id)}</code></td>"
                f"<td><code>{_esc(entry.risk_class.value)}</code></td>"
                f"<td>{_esc(entry.exposure_label)}</td>"
                "</tr>"
            )

        open_attr = "" if is_write_group and not settings.enable_write else " open"
        catalogue_sections.append(
            f"<details{open_attr}>"
            f"<summary>{_esc(summary_label)}</summary>"
            "<table>"
            "<thead><tr>"
            "<th>MCP Tool</th><th>SAS RAM operationId</th><th>Risk Class</th><th>Exposure</th>"
            "</tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody>"
            "</table>"
            "</details>"
        )

    write_status_line = (
        f"Server-side gate SAS_RAM_MCP_ENABLE_WRITE=true: {catalogue.active_count} of "
        f"{catalogue.total_count} tools are currently active "
        f"({catalogue.default_count} default + {catalogue.write_count} WRITE enabled; "
        f"{catalogue.destructive_exposed_count} DESTRUCTIVE exposed)."
        if settings.enable_write
        else f"Server-side gate SAS_RAM_MCP_ENABLE_WRITE=false: {catalogue.active_count} of "
        f"{catalogue.total_count} tools are currently active "
        f"({catalogue.default_count} default active; {catalogue.write_count} opt-in WRITE "
        f"currently disabled; {catalogue.destructive_exposed_count} DESTRUCTIVE exposed)."
    )

    return (
        "<!DOCTYPE html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>SAS Retrieval Agent Manager MCP Server (MCPRAM)</title>"
        f"<style>{LANDING_CSS}</style>"
        "</head>"
        "<body>"
        "<main>"
        "<header>"
        "<h1>SAS Retrieval Agent Manager MCP Server</h1>"
        '<p class="subtitle">MCPRAM</p>'
        "<p>A security-first Model Context Protocol server that exposes SAS Retrieval Agent "
        "Manager capabilities to supported AI clients.</p>"
        '<div class="badges">'
        f'<span class="badge">{_esc(coarse_ver)}</span>'
        f'<span class="badge badge-ok">{_esc(f"{catalogue.active_count} active tools")}</span>'
        f'<span class="badge">{_esc(f"{catalogue.default_count} default tools")}</span>'
        f'<span class="badge {write_badge_class}">{_esc(write_badge_text)}</span>'
        f'<span class="badge badge-off">'
        f"{_esc(f'{catalogue.destructive_exposed_count} DESTRUCTIVE exposed')}</span>"
        f'<span class="badge">{_esc(auth_badge)}</span>'
        f'<span class="badge">{_esc(f"SAS RAM API {SAS_RAM_API_VERSION}")}</span>'
        f'<span class="badge">'
        f"{_esc(f'SAS Viya baseline {VALIDATED_VIYA_BASELINE}')}</span>"
        "</div>"
        "</header>"
        "<section>"
        "<h2>Endpoint</h2>"
        '<div class="notice">'
        "You are viewing the MCPRAM browser landing page. MCP clients connect to the MCP "
        "endpoint shown below. <code>/ram-mcp</code> returns HTML and is not an MCP protocol "
        "endpoint."
        "</div>"
        '<div class="endpoint-box">'
        '<div class="endpoint-label">MCP Protocol Endpoint (click to highlight, then copy)</div>'
        f'<code class="copyable">{_esc(urls.protocol_url)}</code>'
        "</div>"
        f"<p><strong>Browser landing page (HTML only):</strong> "
        f"<code>{_esc(urls.landing_url)}</code></p>"
        f"<p><strong>Configured auth mode:</strong> "
        f"<code>{_esc(settings.mcp_auth_mode)}</code></p>"
        "</section>"
        "<section>"
        "<h2>Connect Your Client</h2>"
        "<h3>Google Antigravity (LIVE-VALIDATED)</h3>"
        "<p>Remote Streamable HTTP is live-validated using pinned "
        f"<code>mcp-remote@{_esc(PINNED_MCP_REMOTE_VERSION)}</code>. "
        "Native <code>serverUrl</code> OAuth transport is <strong>not supported</strong> "
        "based on current validation (it does not execute RFC 7591 DCR). Local "
        "<code>stdio</code> mode is also live-validated via <code>sas-ram-mcp-login</code>.</p>"
        f"<pre><code>{_esc(antigravity_snippet)}</code></pre>"
        "<h3>Visual Studio Code / GitHub Copilot (LIVE-VALIDATED-CONDITIONAL)</h3>"
        "<p>Native remote MCP via OAuth Client ID Metadata Documents (CIMD) targeting "
        f"<code>{_esc(urls.protocol_url)}</code> is conditionally live-validated. "
        "<strong>Prerequisite:</strong> Native CIMD requires outbound HTTPS access from MCPRAM "
        "to the client metadata URL; in strict egress-blocked environments, allow that metadata "
        f"host or use pinned <code>mcp-remote@{_esc(PINNED_MCP_REMOTE_VERSION)}</code>. "
        "See <code>COMPATIBILITY.md</code> and <code>docs/client-compatibility.md</code>.</p>"
        "<h3>Generic MCP Clients</h3>"
        "<p>Client support depends on protocol capabilities (not all MCP clients support "
        "every OAuth flow). Required capabilities for remote Streamable HTTP:</p>"
        "<ul>"
        "<li>MCP Streamable HTTP transport targeting "
        f"<code>{_esc(urls.protocol_url)}</code></li>"
        "<li>RFC 9728 Protected Resource Metadata discovery</li>"
        "<li>Authorization Server metadata discovery (RFC 8414 path-inserted for "
        "<code>oauth-proxy</code>)</li>"
        "<li>OAuth 2.0 Authorization Code flow with PKCE <code>S256</code></li>"
        "<li>RFC 7591 Dynamic Client Registration (DCR) or OAuth CIMD, depending on client</li>"
        "</ul>"
        "<h3>Other Clients (Claude Code / Claude Desktop)</h3>"
        "<p>Status: <code>UNVERIFIED</code>. Not yet live-validated against MCPRAM; see "
        "<code>COMPATIBILITY.md</code>.</p>"
        "</section>"
        "<section>"
        "<h2>Tool Catalogue</h2>"
        f"<p>{_esc(write_status_line)}</p>"
        f"{''.join(catalogue_sections)}"
        "<h3>Risk Legend</h3>"
        "<ul>"
        "<li><code>READ_ONLY</code> — read-only discovery, history, observability, and source "
        "inspection (active by default)</li>"
        "<li><code>EXECUTION</code> — agent and collection query execution "
        "(<code>persistent=false</code> by default; bounded chars, concurrency, and timeout)</li>"
        "<li><code>WRITE</code> — opt-in state-changing tools gated by "
        "<code>SAS_RAM_MCP_ENABLE_WRITE=true</code> (disabled by default; zero automatic "
        "retries)</li>"
        "<li><code>DESTRUCTIVE</code> — not shipped in v1.0 "
        f"({_esc(str(catalogue.destructive_exposed_count))} exposed)</li>"
        "</ul>"
        "</section>"
        "<section>"
        "<h2>Security Posture</h2>"
        "<ul>"
        "<li><code>WRITE</code> tools are disabled by default "
        "(<code>SAS_RAM_MCP_ENABLE_WRITE=false</code>) and require a server restart to change.</li>"
        "<li>Server-side risk gates are authoritative for all clients; client/IDE per-tool "
        "toggles are local defense in depth only and cannot enable server-disabled tools or "
        "restrict other clients.</li>"
        "<li><code>DESTRUCTIVE</code> tools are not shipped in v1.0.</li>"
        "<li>TLS certificate verification is enabled by default "
        "(<code>SAS_RAM_VERIFY_SSL=true</code>) and HTTP redirects are disabled.</li>"
        "<li>Upstream SAS Viya bearer tokens are strictly request-scoped over a cookie-free "
        "HTTP pool with no fallback to local credentials.</li>"
        "<li>Responses, query prompts, concurrent queries, observability fields, and in-call "
        "uploads are bounded; source secrets are unconditionally redacted.</li>"
        "<li><code>WRITE</code> calls perform zero automatic retries.</li>"
        "</ul>"
        "</section>"
        "<section>"
        "<h2>Compatibility &amp; Documentation</h2>"
        "<ul>"
        "<li><strong>Google Antigravity:</strong> <code>LIVE-VALIDATED</code> "
        "(local <code>stdio</code> and remote via pinned "
        f"<code>mcp-remote@{_esc(PINNED_MCP_REMOTE_VERSION)}</code>)</li>"
        "<li><strong>Visual Studio Code (native CIMD):</strong> "
        "<code>LIVE-VALIDATED-CONDITIONAL</code> (requires outbound HTTPS egress to client "
        "metadata host)</li>"
        "<li><strong>Other MCP clients:</strong> may be <code>UNVERIFIED</code></li>"
        "</ul>"
        "<p>Repository documentation references:</p>"
        "<ul>"
        "<li><code>COMPATIBILITY.md</code> — evidence-backed compatibility matrix</li>"
        "<li><code>TROUBLESHOOTING.md</code> — authentication, client, and deployment "
        "diagnostics</li>"
        "<li><code>SECURITY.md</code> — vulnerability reporting policy</li>"
        "<li><code>docs/tool-catalog.md</code> &amp; <code>docs/threat-model.md</code> — "
        "tool reference and security architecture</li>"
        "<li>Installation guides: "
        '<a href="https://github.com/idsiaducki/sas-ram-mcp/tree/main/docs/guides/en" '
        'rel="noopener noreferrer">English</a>, '
        '<a href="https://github.com/idsiaducki/sas-ram-mcp/tree/main/docs/guides/pt-BR" '
        'rel="noopener noreferrer">Português (Brasil)</a>, and '
        '<a href="https://github.com/idsiaducki/sas-ram-mcp/tree/main/docs/guides/es" '
        'rel="noopener noreferrer">Español</a> '
        "(<code>docs/guides/en/</code>, <code>docs/guides/pt-BR/</code>, "
        "<code>docs/guides/es/</code>)</li>"
        "</ul>"
        "</section>"
        "<footer>"
        "This page displays static deployment configuration and the MCPRAM tool catalogue only. "
        "It never displays SAS user data."
        "</footer>"
        "</main>"
        "</body>"
        "</html>"
    )
