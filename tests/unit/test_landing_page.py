"""Unit and ASGI integration tests for the opt-in MCPRAM browser landing page."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from pydantic import SecretStr, ValidationError
from starlette.routing import Route

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import ConfigurationError
from sas_ram_mcp.landing_page import (
    LANDING_PAGE_PATH,
    build_landing_catalogue,
    derive_landing_urls,
    landing_page_headers,
    render_landing_page,
)
from sas_ram_mcp.remote_auth import build_remote_auth
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools.registry import (
    CAPABILITY_GROUP_ORDER,
    SHIPPED_TOOL_SPECS,
    ToolRegistrationSpec,
    ToolRiskClass,
)

UPSTREAM_RAM_URL = "https://upstream-ram-internal.example.invalid/SASRetrievalAgentManager/api/v1"
PUBLIC_HOST = "https://mcp-public.example.invalid"
ISSUER = "https://viya.example.invalid/SASLogon/oauth/token"
JWKS_URI = "https://viya.example.invalid/SASLogon/token_keys"
SIGNING_KEY = "unit-test-only-landing-signing-" + ("k" * 32)


@pytest.fixture(scope="module")
def keypair() -> RSAKeyPair:
    return RSAKeyPair.generate()


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "base_url": UPSTREAM_RAM_URL,
        "mcp_base_url": f"{PUBLIC_HOST}/sas-ram-mcp",
        "mcp_http_path": "/sas-ram-mcp",
        "mcp_auth_mode": "resource-server",
        "mcp_token_issuer": ISSUER,
        "mcp_jwks_uri": JWKS_URI,
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[call-arg]


def _inner_verifier(keypair: RSAKeyPair) -> JWTVerifier:
    return JWTVerifier(public_key=keypair.public_key, issuer=ISSUER, algorithm="RS256")


def _mint_token(keypair: RSAKeyPair, subject: str = "alice") -> str:
    return keypair.create_token(
        subject=subject,
        issuer=ISSUER,
        expires_in_seconds=3600,
        additional_claims={"client_id": "sas-ram-mcp", "scope": "openid"},
    )


def _build_app(
    keypair: RSAKeyPair,
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
    **setting_overrides: Any,
) -> Any:
    settings = _settings(**setting_overrides)
    auth = build_remote_auth(settings, inner_verifier=_inner_verifier(keypair))
    server = create_server(settings, remote=True, auth=auth, http_transport=http_transport)
    return server.http_app(path=settings.mcp_http_path, transport="streamable-http")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_landing_page_config_defaults_parsing_and_stdio_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SAS_RAM_MCP_LANDING_PAGE_ENABLED", raising=False)
    default_settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_settings.mcp_landing_page_enabled is True

    monkeypatch.setenv("SAS_RAM_MCP_LANDING_PAGE_ENABLED", "true")
    assert Settings(_env_file=None).mcp_landing_page_enabled is True  # type: ignore[call-arg]

    monkeypatch.setenv("SAS_RAM_MCP_LANDING_PAGE_ENABLED", "false")
    assert Settings(_env_file=None).mcp_landing_page_enabled is False  # type: ignore[call-arg]

    monkeypatch.setenv("SAS_RAM_MCP_LANDING_PAGE_ENABLED", "not-a-bool")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]

    # Local stdio ignores mcp_landing_page_enabled and registers no HTTP routes
    monkeypatch.delenv("SAS_RAM_MCP_LANDING_PAGE_ENABLED", raising=False)
    stdio_settings = Settings(_env_file=None, mcp_landing_page_enabled=True)  # type: ignore[call-arg]
    stdio_server = create_server(stdio_settings, remote=False)
    assert stdio_server._get_additional_http_routes() == []


# ---------------------------------------------------------------------------
# Trusted URL derivation (external prefix, fail-closed, no Host/upstream use)
# ---------------------------------------------------------------------------


def test_derive_landing_urls_root_external_prefix_custom_path_and_trailing_slash() -> None:
    root = derive_landing_urls("https://mcp.example.com/sas-ram-mcp", "/sas-ram-mcp")
    assert root.landing_url == "https://mcp.example.com/ram-mcp"
    assert root.protocol_url == "https://mcp.example.com/sas-ram-mcp"

    trailing = derive_landing_urls("https://mcp.example.com/sas-ram-mcp/", "/sas-ram-mcp/")
    assert trailing.landing_url == "https://mcp.example.com/ram-mcp"
    assert trailing.protocol_url == "https://mcp.example.com/sas-ram-mcp"

    prefixed = derive_landing_urls("https://gateway.example.com/team-a/sas-ram-mcp", "/sas-ram-mcp")
    assert prefixed.landing_url == "https://gateway.example.com/team-a/ram-mcp"
    assert prefixed.protocol_url == "https://gateway.example.com/team-a/sas-ram-mcp"

    custom = derive_landing_urls("https://gateway.example.com/team-a/custom-mcp", "/custom-mcp")
    assert custom.landing_url == "https://gateway.example.com/team-a/ram-mcp"
    assert custom.protocol_url == "https://gateway.example.com/team-a/custom-mcp"

    standalone_mcp = derive_landing_urls("https://standalone.example.com/mcp", "/mcp")
    assert standalone_mcp.landing_url == "https://standalone.example.com/ram-mcp"
    assert standalone_mcp.protocol_url == "https://standalone.example.com/mcp"

    origin_only_mcp = derive_landing_urls("https://standalone.example.com", "/mcp")
    assert origin_only_mcp.landing_url == "https://standalone.example.com/ram-mcp"
    assert origin_only_mcp.protocol_url == "https://standalone.example.com/mcp"

    origin_only_custom = derive_landing_urls("https://standalone.example.com/", "/sas-ram-mcp")
    assert origin_only_custom.landing_url == "https://standalone.example.com/ram-mcp"
    assert origin_only_custom.protocol_url == "https://standalone.example.com/sas-ram-mcp"

    encoded_prefix = derive_landing_urls(
        "https://gateway.example.com/team%20a/sas-ram-mcp", "/sas-ram-mcp"
    )
    assert encoded_prefix.landing_url == "https://gateway.example.com/team%20a/ram-mcp"
    assert encoded_prefix.protocol_url == "https://gateway.example.com/team%20a/sas-ram-mcp"


@pytest.mark.parametrize(
    ("base_url", "http_path"),
    [
        ("https://mcp.example.com/other-path", "/sas-ram-mcp"),
        ("https://mcp.example.com/my-sas-ram-mcp", "/sas-ram-mcp"),
        ("https://mcp.example.com/%73as-ram-mcp", "/sas-ram-mcp"),
        ("https://mcp.example.com/subpath", "/"),
        ("https://mcp.example.com/sas-ram-mcp", "/ram-mcp"),
        ("javascript:alert(1)", "/sas-ram-mcp"),
        ("http://mcp.example.com/sas-ram-mcp", "/sas-ram-mcp"),
        ("https://user:pass@mcp.example.com/sas-ram-mcp", "/sas-ram-mcp"),
        ("https://mcp.example.com/sas-ram-mcp?foo=bar", "/sas-ram-mcp"),
        ("https://mcp.example.com/sas-ram-mcp#frag", "/sas-ram-mcp"),
        ("https://mcp.example.com/a/../sas-ram-mcp", "/sas-ram-mcp"),
    ],
)
def test_derive_landing_urls_fails_closed_on_mismatch_or_unsafe_url(
    base_url: str,
    http_path: str,
) -> None:
    with pytest.raises(ConfigurationError):
        derive_landing_urls(base_url, http_path)


# ---------------------------------------------------------------------------
# Route registration, /mcp standalone vs shared-host nuance, HTTP behavior
# ---------------------------------------------------------------------------


async def test_route_table_disabled_enabled_standalone_and_shared_host(
    keypair: RSAKeyPair,
) -> None:
    # Default settings (without passing mcp_landing_page_enabled): /ram-mcp is enabled by default
    app_default = _build_app(keypair)
    default_paths = [getattr(r, "path", None) for r in app_default.routes]
    assert default_paths.count(LANDING_PAGE_PATH) == 1
    assert "/mcp" not in default_paths
    assert "/sas-ram-mcp" in default_paths

    # Shared-host explicitly opted out: no /ram-mcp, no /mcp
    app_disabled = _build_app(keypair, mcp_landing_page_enabled=False)
    disabled_paths = [getattr(r, "path", None) for r in app_disabled.routes]
    assert LANDING_PAGE_PATH not in disabled_paths
    assert "/mcp" not in disabled_paths

    # Shared-host enabled: exactly one /ram-mcp Starlette Route, no /mcp, no catch-all
    app_enabled = _build_app(keypair, mcp_landing_page_enabled=True)
    enabled_paths = [getattr(r, "path", None) for r in app_enabled.routes]
    assert enabled_paths.count(LANDING_PAGE_PATH) == 1
    assert "/mcp" not in enabled_paths
    assert "/sas-ram-mcp" in enabled_paths
    for r in app_enabled.routes:
        rpath = getattr(r, "path", "") or ""
        assert "{path" not in rpath
    landing_route = next(r for r in app_enabled.routes if getattr(r, "path", None) == "/ram-mcp")
    assert isinstance(landing_route, Route)
    assert "GET" in (landing_route.methods or set())
    assert "POST" not in (landing_route.methods or set())

    # Standalone mode with SAS_RAM_MCP_HTTP_PATH=/mcp keeps /mcp as protocol & /ram-mcp as landing
    app_standalone = _build_app(
        keypair,
        mcp_base_url=f"{PUBLIC_HOST}/mcp",
        mcp_http_path="/mcp",
        mcp_landing_page_enabled=True,
    )
    standalone_paths = [getattr(r, "path", None) for r in app_standalone.routes]
    assert standalone_paths.count("/mcp") == 1
    assert standalone_paths.count(LANDING_PAGE_PATH) == 1

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_standalone),
        base_url=PUBLIC_HOST,
    ) as client:
        # Protocol route /mcp remains auth-protected (401), never serves HTML
        proto_res = await client.get("/mcp")
        assert proto_res.status_code == 401
        # Landing route /ram-mcp returns 200 HTML displaying /mcp as protocol endpoint
        land_res = await client.get("/ram-mcp")
        assert land_res.status_code == 200
        assert f"{PUBLIC_HOST}/mcp" in land_res.text


async def test_http_methods_status_codes_headers_csp_hash_and_size_bound(
    keypair: RSAKeyPair,
) -> None:
    app_disabled = _build_app(keypair, mcp_landing_page_enabled=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_disabled),
        base_url=PUBLIC_HOST,
    ) as client:
        assert (await client.get("/ram-mcp")).status_code == 404
        assert (await client.get("/mcp")).status_code == 404

    app_enabled = _build_app(keypair, mcp_landing_page_enabled=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_enabled),
        base_url=PUBLIC_HOST,
    ) as client:
        # Shared-host /mcp returns 404 (never redirected or served)
        assert (await client.get("/mcp")).status_code == 404
        assert (await client.post("/mcp")).status_code == 404

        res = await client.get(
            "/ram-mcp?token=synthetic-query-secret&override=evil",
            headers={
                "Host": "evil-host.example.invalid",
                "X-Forwarded-Host": "evil-forwarded.example.invalid",
                "X-Forwarded-Proto": "http",
                "Authorization": "Bearer unit-test-only-auth-aaaaaaaaaaaa",
                "Cookie": "session=unit-test-only-cookie-bbbbbbbbbbbb",
            },
        )
        assert res.status_code == 200
        assert res.headers["content-type"] == "text/html; charset=utf-8"
        assert len(res.content) < 65_536
        assert len(res.content) <= 32_768

        # Security headers
        expected_headers = landing_page_headers()
        for header_name, expected_val in expected_headers.items():
            assert res.headers[header_name.lower()] == expected_val

        csp = res.headers["content-security-policy"]
        assert "script-src 'none'" in csp
        assert "unsafe-inline" not in csp
        assert "form-action 'none'" in csp
        assert "frame-ancestors 'none'" in csp

        # Recompute SHA-256 over the exact rendered <style>...</style> content
        style_matches = re.findall(r"<style>(.*?)</style>", res.text, flags=re.DOTALL)
        assert len(style_matches) == 1
        recomputed_hash = base64.b64encode(
            hashlib.sha256(style_matches[0].encode("utf-8")).digest()
        ).decode("ascii")
        assert f"style-src 'sha256-{recomputed_hash}'" in csp

        # No JavaScript, no forms, no external assets/fonts/images
        lower_html = res.text.lower()
        assert "<script" not in lower_html
        assert "<form" not in lower_html
        assert "<img" not in lower_html
        assert "<link" not in lower_html
        assert "@import" not in lower_html

        # Untrusted headers, query params, secrets, and upstream RAM URL never reflected
        for forbidden in (
            "evil-host.example.invalid",
            "evil-forwarded.example.invalid",
            "synthetic-query-secret",
            "unit-test-only-auth-aaaaaaaaaaaa",
            "unit-test-only-cookie-bbbbbbbbbbbb",
            "upstream-ram-internal.example.invalid",
        ):
            assert forbidden not in res.text

        # Unsupported methods rejected; HEAD returns 200 with empty body (Starlette GET Route)
        assert (await client.head("/ram-mcp")).status_code == 200
        assert (await client.head("/ram-mcp")).content == b""
        assert (
            await client.post("/ram-mcp", json={"jsonrpc": "2.0", "method": "initialize"})
        ).status_code == 405
        assert (await client.put("/ram-mcp")).status_code == 405
        assert (await client.delete("/ram-mcp")).status_code == 405


# ---------------------------------------------------------------------------
# Protocol, OAuth, health, zero SAS RAM calls, zero OAuth store reads
# ---------------------------------------------------------------------------


async def test_landing_page_zero_upstream_calls_zero_oauth_reads_and_protocol_regression(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    upstream_calls: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        upstream_calls.append(request)
        if request.url.path.endswith("/api/v1/"):
            return httpx.Response(200, json={"version": "1", "links": []})
        return httpx.Response(200, json={"items": [], "count": 0, "limit": 50, "start": 0})

    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    monkeypatch.setenv("FASTMCP_HOME", str(state_root))
    import fastmcp

    monkeypatch.setattr(fastmcp.settings, "home", state_root)

    settings = _settings(
        mcp_auth_mode="oauth-proxy",
        mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
        mcp_allow_raw_bearer=True,
        mcp_landing_page_enabled=True,
    )
    auth = build_remote_auth(settings, inner_verifier=_inner_verifier(keypair))
    server = create_server(
        settings,
        remote=True,
        auth=auth,
        http_transport=httpx.MockTransport(_handler),
    )
    app = server.http_app(path=settings.mcp_http_path, transport="streamable-http")

    # Monitor OAuth store files/directory before and after GET /ram-mcp
    before_files = sorted(state_root.rglob("*"))

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=PUBLIC_HOST,
        ) as http_client,
    ):
        land = await http_client.get("/ram-mcp")
        assert land.status_code == 200
        assert upstream_calls == []
        assert sorted(state_root.rglob("*")) == before_files
        assert "OAuth 2.0 + PKCE (oauth-proxy)" in land.text

        # Health endpoints unchanged
        assert (await http_client.get("/health/live")).json() == {"status": "ok"}
        assert (await http_client.get("/health/ready")).json() == {"status": "ok"}

        # OAuth metadata and OAuthProxy routes unchanged
        prm = await http_client.get("/.well-known/oauth-protected-resource/sas-ram-mcp")
        assert prm.status_code == 200
        as_meta = await http_client.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200

        # Configured MCP GET without token stays 401 (never serves HTML)
        unauth_get = await http_client.get("/sas-ram-mcp")
        assert unauth_get.status_code == 401

        # Authenticated MCP initialize + tools/list + ram_status remain unchanged
        bearer = _mint_token(keypair, subject="alice")

        def _factory(**kwargs: object) -> httpx.AsyncClient:
            headers = dict(kwargs.pop("headers", None) or {})  # type: ignore[call-overload]
            headers["Authorization"] = f"Bearer {bearer}"
            return httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                headers=headers,
            )

        async with Client(
            StreamableHttpTransport(
                f"{PUBLIC_HOST}/sas-ram-mcp",
                httpx_client_factory=_factory,
            )
        ) as mcp_client:
            tools = await mcp_client.list_tools()
            assert len(tools) == 16
            status_res = await mcp_client.call_tool("ram_status", {})
            assert status_res.is_error is False
            assert len(upstream_calls) == 1


# ---------------------------------------------------------------------------
# Authoritative catalogue, WRITE false/true states, client examples, escaping
# ---------------------------------------------------------------------------


def test_catalogue_derived_from_registry_and_write_states() -> None:
    s_off = _settings(enable_write=False, mcp_landing_page_enabled=True)
    cat_off = build_landing_catalogue(s_off)
    assert [e.name for e in cat_off.entries] == [s.name for s in SHIPPED_TOOL_SPECS]
    assert cat_off.default_count == 16
    assert cat_off.active_count == 16
    assert cat_off.write_count == 5
    assert cat_off.total_count == 21
    assert cat_off.destructive_exposed_count == 0
    assert tuple(g for g, _ in cat_off.grouped) == CAPABILITY_GROUP_ORDER

    html_off = render_landing_page(s_off)
    assert "16 active tools" in html_off
    assert "WRITE disabled by default (+5 opt-in)" in html_off
    assert "0 DESTRUCTIVE exposed" in html_off
    assert "SAS_RAM_MCP_ENABLE_WRITE=false" in html_off
    for spec in SHIPPED_TOOL_SPECS:
        assert f"<code>{spec.name}</code>" in html_off
        assert f"<code>{spec.operation_id}</code>" in html_off
        assert f"<code>{spec.risk_class.value}</code>" in html_off
    assert "Milestone" not in html_off
    assert "Stage " not in html_off

    s_on = _settings(enable_write=True, mcp_landing_page_enabled=True)
    cat_on = build_landing_catalogue(s_on)
    assert cat_on.active_count == 21
    assert cat_on.default_count == 16
    assert cat_on.write_count == 5
    assert cat_on.destructive_exposed_count == 0

    html_on = render_landing_page(s_on)
    assert "21 active tools" in html_on
    assert "WRITE enabled (5 opt-in)" in html_on
    assert "SAS_RAM_MCP_ENABLE_WRITE=true" in html_on
    assert "0 DESTRUCTIVE exposed" in html_on


def test_landing_content_client_examples_security_wording_and_html_escaping() -> None:
    s = _settings(mcp_landing_page_enabled=True)
    rendered = render_landing_page(s)

    # Required notices and footer
    assert (
        "You are viewing the MCPRAM browser landing page. MCP clients connect to the MCP "
        "endpoint shown below. <code>/ram-mcp</code> returns HTML and is not an MCP protocol "
        "endpoint."
    ) in rendered
    assert (
        "This page displays static deployment configuration and the MCPRAM tool catalogue only. "
        "It never displays SAS user data."
    ) in rendered
    assert f'<code class="copyable">{PUBLIC_HOST}/sas-ram-mcp</code>' in rendered
    assert f"<code>{PUBLIC_HOST}/ram-mcp</code>" in rendered

    # Client examples and honest evidence levels
    assert "mcp-remote@0.17.1" in rendered
    assert "not supported" in rendered.lower()
    assert "outbound HTTPS access from MCPRAM to the client metadata URL" in rendered
    assert "UNVERIFIED" in rendered
    assert (
        "Claude" in rendered
        and "LIVE-VALIDATED" not in rendered.split("Other Clients")[1].split("</section>")[0]
    )

    # Security wording
    assert "Server-side risk gates are authoritative" in rendered
    assert "local defense in depth only" in rendered
    assert "zero automatic retries" in rendered
    assert "not shipped in v1.0" in rendered

    # HTML escaping of all metacharacters < > " ' &
    tricky_spec = ToolRegistrationSpec(
        name="tool_<script>\"&'x",
        operation_id="op_<tag>&\"1'",
        risk_class=ToolRiskClass.READ_ONLY,
        method="GET",
        path="/test",
        milestone="test",
        capability_group="Group <A> & \"B\" 'C'",
    )
    escaped_html = render_landing_page(s, specs=(tricky_spec,), version="1.<0>\"&'")
    assert "<script>" not in escaped_html
    assert "tool_&lt;script&gt;&quot;&amp;&#x27;x" in escaped_html
    assert "op_&lt;tag&gt;&amp;&quot;1&#x27;" in escaped_html
    assert "Group &lt;A&gt; &amp; &quot;B&quot; &#x27;C&#x27;" in escaped_html


@pytest.mark.parametrize(
    ("auth_mode", "mcp_base_url", "mcp_http_path", "expected_protocol", "expected_callback"),
    [
        (
            "resource-server",
            PUBLIC_HOST,
            "/mcp",
            f"{PUBLIC_HOST}/mcp",
            None,
        ),
        (
            "resource-server",
            f"{PUBLIC_HOST}/sas-ram-mcp",
            "/sas-ram-mcp",
            f"{PUBLIC_HOST}/sas-ram-mcp",
            None,
        ),
        (
            "oauth-proxy",
            PUBLIC_HOST,
            "/mcp",
            f"{PUBLIC_HOST}/mcp",
            f"{PUBLIC_HOST}/auth/callback",
        ),
        (
            "oauth-proxy",
            f"{PUBLIC_HOST}/sas-ram-mcp",
            "/sas-ram-mcp",
            f"{PUBLIC_HOST}/sas-ram-mcp",
            f"{PUBLIC_HOST}/sas-ram-mcp/auth/callback",
        ),
    ],
)
async def test_origin_only_and_path_suffixed_base_urls_across_auth_modes_and_opt_out(
    keypair: RSAKeyPair,
    auth_mode: str,
    mcp_base_url: str,
    mcp_http_path: str,
    expected_protocol: str,
    expected_callback: str | None,
) -> None:
    """Default-enabled landing page works with origin-only & path-suffixed base URLs and opt-out."""
    extra: dict[str, Any] = {}
    if auth_mode == "oauth-proxy":
        extra["mcp_jwt_signing_key"] = SecretStr(SIGNING_KEY)

    settings = _settings(
        mcp_auth_mode=auth_mode,
        mcp_base_url=mcp_base_url,
        mcp_http_path=mcp_http_path,
        **extra,
    )
    assert settings.mcp_landing_page_enabled is True
    auth = build_remote_auth(settings, inner_verifier=_inner_verifier(keypair))
    if expected_callback is not None:
        assert f"{str(auth.base_url).rstrip('/')}{auth._redirect_path}" == expected_callback  # type: ignore[attr-defined]

    server = create_server(settings, remote=True, auth=auth)
    app = server.http_app(path=mcp_http_path, transport="streamable-http")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=PUBLIC_HOST,
    ) as client:
        assert (await client.post(mcp_http_path, json={})).status_code == 401
        land_res = await client.get(LANDING_PAGE_PATH)
        assert land_res.status_code == 200
        assert f'<code class="copyable">{expected_protocol}</code>' in land_res.text

    # Explicit opt-out disables /ram-mcp while keeping MCP endpoint auth intact
    opt_out = _settings(
        mcp_auth_mode=auth_mode,
        mcp_base_url=mcp_base_url,
        mcp_http_path=mcp_http_path,
        mcp_landing_page_enabled=False,
        **extra,
    )
    opt_out_auth = build_remote_auth(opt_out, inner_verifier=_inner_verifier(keypair))
    opt_out_app = create_server(opt_out, remote=True, auth=opt_out_auth).http_app(
        path=mcp_http_path,
        transport="streamable-http",
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=opt_out_app),
        base_url=PUBLIC_HOST,
    ) as client:
        assert (await client.post(mcp_http_path, json={})).status_code == 401
        assert (await client.get(LANDING_PAGE_PATH)).status_code == 404


def test_landing_page_displays_v1_0_1_and_public_multilingual_guide_links() -> None:
    """Landing page renders v1.0.1 badge and links to published en/pt-BR/es guides."""
    s = _settings(mcp_landing_page_enabled=True)
    rendered = render_landing_page(s)
    assert '<span class="badge">v1.0.1</span>' in rendered
    assert "planned in a separate" not in rendered.lower()
    for locale in ("en", "pt-BR", "es"):
        assert f"https://github.com/idsiaducki/sas-ram-mcp/tree/main/docs/guides/{locale}" in (
            rendered
        )
        assert f"<code>docs/guides/{locale}/</code>" in rendered
    assert "engage.sas.com" not in rendered.lower()
