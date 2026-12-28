"""Offline tests for Streamable HTTP, per-user remote auth, token isolation, and OAuth metadata."""

from __future__ import annotations

import asyncio
import base64
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import httpx2
import pytest
from _expected_tools import EXPECTED_SHIPPED_TOOLS
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth import MultiAuth, RemoteAuthProvider
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from pydantic import SecretStr

from sas_ram_mcp.auth import RequestBearerAuthProvider
from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import AuthenticationError, ConfigurationError
from sas_ram_mcp.login import OidcDiscoveryMetadata
from sas_ram_mcp.main import build_parser
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.remote_auth import (
    OAUTH_CALLBACK_PATH,
    build_remote_auth,
    resolve_saslogon_endpoints,
    validate_public_base_url,
)
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools import MILESTONE_1_TOOLS

VIYA_ORIGIN = "https://viya.example.invalid"
RAM_BASE_URL = f"{VIYA_ORIGIN}/SASRetrievalAgentManager/api/v1"
MCP_BASE_URL = "https://mcp.example.invalid"
# Intentionally distinct from token_endpoint to prove issuer is never equated to token_endpoint.
ISSUER = f"{VIYA_ORIGIN}/SASLogon"
TOKEN_ENDPOINT = f"{VIYA_ORIGIN}/SASLogon/oauth/token"
AUTH_ENDPOINT = f"{VIYA_ORIGIN}/SASLogon/oauth/authorize"
JWKS_URI = f"{VIYA_ORIGIN}/SASLogon/token_keys"
CLIENT_ID = "sas-ram-mcp"
SIGNING_KEY = "unit-test-signing-key-0123456789-abcdef"
USER_A_TOKEN = "USER_A_TOKEN_SECRET_aaaaaaaa"
USER_B_TOKEN = "USER_B_TOKEN_SECRET_bbbbbbbb"


@pytest.fixture(scope="module")
def keypair() -> RSAKeyPair:
    return RSAKeyPair.generate()


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "base_url": RAM_BASE_URL,
        "mcp_base_url": MCP_BASE_URL,
        "mcp_auth_mode": "resource-server",
        "mcp_oauth_client_id": CLIENT_ID,
        "mcp_token_issuer": ISSUER,
        "mcp_jwks_uri": JWKS_URI,
        "request_timeout": 21.0,
        "query_timeout": 143.0,
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[call-arg]


def _mint(
    keypair: RSAKeyPair,
    subject: str,
    *,
    issuer: str = ISSUER,
    client_id: str | None = CLIENT_ID,
    expires_in: int = 3600,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    claims: dict[str, Any] = {}
    if client_id is not None:
        claims["client_id"] = client_id
    if extra_claims:
        claims.update(extra_claims)
    return keypair.create_token(
        subject=subject,
        issuer=issuer,
        expires_in_seconds=expires_in,
        additional_claims=claims or None,
    )


def _inner(keypair: RSAKeyPair, *, issuer: str = ISSUER) -> JWTVerifier:
    return JWTVerifier(public_key=keypair.public_key, issuer=issuer, algorithm="RS256")


class Upstream:
    """Recording mock of SAS RAM that echoes which caller token it saw."""

    def __init__(self, token_to_user: dict[str, str]) -> None:
        self.token_to_user = token_to_user
        self.requests: list[httpx.Request] = []
        self.query_status = 200

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        auth = request.headers.get("authorization", "")
        user = self.token_to_user.get(auth.removeprefix("Bearer ").strip(), "unknown")
        path = request.url.path.removeprefix("/SASRetrievalAgentManager/api/v1") or "/"
        headers = {"set-cookie": f"sid=cookie-of-{user}; Path=/"}
        if path == "/agents":
            body: dict[str, Any] = {
                "count": 1,
                "limit": 5,
                "start": 0,
                "name": "agents",
                "items": [{"id": f"id-{user}", "name": f"agent-for-{user}"}],
            }
            return httpx.Response(200, json=body, headers=headers)
        if path == "/query":
            if self.query_status != 200:
                return httpx.Response(self.query_status, json={"message": "boom"})
            return httpx.Response(
                200,
                json={
                    "id": "q1",
                    "content": "c",
                    "userEmail": "u@example.com",
                    "errorCode": 0,
                    "origin": "user",
                    "querySessionId": "",
                    "target": "agent",
                    "targetId": {},
                    "response": {"answer": f"answer-for-{user}"},
                },
                headers=headers,
            )
        return httpx.Response(200, json={"version": "1", "links": []}, headers=headers)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


@asynccontextmanager
async def running_app(server: Any, path: str = "/mcp") -> AsyncIterator[Any]:
    app = server.http_app(
        path=path, transport="streamable-http", json_response=True, stateless_http=True
    )
    async with app.router.lifespan_context(app):
        yield app


def _client(app: Any, token: str | None, path: str = "/mcp") -> Client:
    def factory(**kwargs: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
            **kwargs,
        )

    hdrs = {"Authorization": f"Bearer {token}"} if token else None
    return Client(
        StreamableHttpTransport(
            f"http://127.0.0.1:8000{path}", headers=hdrs, httpx_client_factory=factory
        )
    )


async def _raw_post(app: Any, authorization: str | None, path: str = "/mcp") -> httpx2.Response:
    headers = {"Accept": "application/json, text/event-stream"}
    if authorization is not None:
        headers["Authorization"] = authorization
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
    ) as http:
        return await http.post(
            path,
            headers=headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )


def _server(keypair: RSAKeyPair, upstream: Upstream, **overrides: Any) -> Any:
    settings = _settings(**overrides)
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    return create_server(settings, remote=True, auth=auth, http_transport=upstream.transport())


def test_http_settings_defaults_and_overrides() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.mcp_host == "127.0.0.1"
    assert settings.mcp_port == 8000
    assert settings.mcp_http_path == "/mcp"
    assert settings.mcp_allow_raw_bearer is False
    assert settings.mcp_auth_mode == "resource-server"
    assert settings.allowed_client_ids_tuple() is None
    custom = _settings(
        mcp_host="0.0.0.0",  # noqa: S104
        mcp_port=9001,
        mcp_http_path="/rpc/",
        mcp_allowed_client_ids=" vscode-mcp , antigravity-mcp, vscode-mcp ",
    )
    assert (custom.mcp_host, custom.mcp_port, custom.mcp_http_path) == ("0.0.0.0", 9001, "/rpc")  # noqa: S104
    assert custom.allowed_client_ids_tuple() == ("vscode-mcp", "antigravity-mcp")
    with pytest.raises(ValueError):
        _settings(mcp_http_path="mcp")
    with pytest.raises(ValueError):
        _settings(mcp_auth_mode="invalid-mode")


def test_cli_accepts_both_transports_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    assert parser.parse_args(["--transport", "stdio"]).transport == "stdio"
    ns = parser.parse_args(["--transport", "streamable-http", "--port", "9000"])
    assert ns.transport == "streamable-http"
    assert ns.port == 9000
    with pytest.raises(SystemExit):
        parser.parse_args(["--help"])
    assert "streamable-http" in capsys.readouterr().out


def test_issuer_and_jwks_never_guessed_and_fail_closed() -> None:
    # Missing issuer fails closed even when SAS_RAM_BASE_URL and JWKS URI are present.
    with pytest.raises(ConfigurationError, match="issuer"):
        resolve_saslogon_endpoints(_settings(mcp_token_issuer=None))
    with pytest.raises(ConfigurationError, match="issuer"):
        create_server(_settings(mcp_token_issuer=None), remote=True)

    # Missing JWKS URI fails closed even when issuer is present.
    with pytest.raises(ConfigurationError, match="JWKS"):
        resolve_saslogon_endpoints(_settings(mcp_jwks_uri=None))
    with pytest.raises(ConfigurationError, match="JWKS"):
        create_server(_settings(mcp_jwks_uri=None), remote=True)

    # Non-HTTPS JWKS URI fails closed.
    with pytest.raises(ConfigurationError, match="HTTPS"):
        resolve_saslogon_endpoints(_settings(mcp_jwks_uri="http://viya.example.invalid/keys"))

    # Missing SAS_RAM_BASE_URL fails closed.
    with pytest.raises(ConfigurationError):
        build_remote_auth(_settings(base_url=None))

    # Missing signing key in oauth-proxy mode fails closed.
    with pytest.raises(ConfigurationError, match="SAS_RAM_MCP_JWT_SIGNING_KEY"):
        build_remote_auth(_settings(mcp_auth_mode="oauth-proxy"))


def test_issuer_discovery_exact_preservation_and_explicit_override() -> None:
    # Issuer and token_endpoint may be distinct URLs; discovery issuer is preserved verbatim.
    discovery = OidcDiscoveryMetadata(
        issuer="https://idp.example.invalid/SASLogon/",
        authorization_endpoint=AUTH_ENDPOINT,
        token_endpoint=TOKEN_ENDPOINT,
        jwks_uri=JWKS_URI,
        response_types_supported=["code"],
        code_challenge_methods_supported=["S256"],
    )
    resolved = resolve_saslogon_endpoints(
        _settings(mcp_token_issuer=None, mcp_jwks_uri=None),
        discovery=discovery,
    )
    assert resolved.issuer == "https://idp.example.invalid/SASLogon/"
    assert resolved.issuer != resolved.token_endpoint
    assert resolved.token_endpoint == TOKEN_ENDPOINT
    assert resolved.jwks_uri == JWKS_URI

    # Explicit SAS_RAM_MCP_TOKEN_ISSUER and SAS_RAM_MCP_JWKS_URI override discovery.
    overridden = resolve_saslogon_endpoints(
        _settings(
            mcp_token_issuer="https://override.example.invalid/issuer",
            mcp_jwks_uri="https://override.example.invalid/keys",
        ),
        discovery=discovery,
    )
    assert overridden.issuer == "https://override.example.invalid/issuer"
    assert overridden.jwks_uri == "https://override.example.invalid/keys"


def test_base_url_validation_rejects_unsafe_urls() -> None:
    assert validate_public_base_url("https://mcp.example.invalid/") == MCP_BASE_URL
    assert validate_public_base_url("https://example.sas.invalid/mcp") == (
        "https://example.sas.invalid/mcp"
    )
    assert validate_public_base_url("http://localhost:8000") == "http://localhost:8000"
    assert validate_public_base_url("http://127.0.0.1:8000") == "http://127.0.0.1:8000"

    unsafe_urls: list[str | None] = [
        None,
        "",
        "http://mcp.example.invalid",
        "ftp://mcp.example.invalid",
        "https://mcp.example.invalid/?q=1",
        "https://mcp.example.invalid/?",
        "https://mcp.example.invalid/#frag",
        "https://mcp.example.invalid/#",
        "https://user:pass@mcp.example.invalid",
        "https://user@mcp.example.invalid",
        "https://mcp.example.invalid:abc",
        "https://mcp.example.invalid:99999",
        "https://mcp.example.invalid\\evil",
        "https://mcp.example.invalid./mcp",
        "https://mcp..example.invalid/mcp",
        "https://mcp.example.invalid/mcp/../admin",
        "https://mcp.example.invalid/mcp/./x",
        "https://mcp.example.invalid//mcp",
        "https://mcp.example.invalid/%2e%2e/admin",
        "https://mcp.example.invalid/mcp%2fadmin",
        "https://mcp.example.invalid/mcp\n",
    ]
    for bad in unsafe_urls:
        with pytest.raises(ConfigurationError, match="SAS_RAM_MCP_BASE_URL"):
            validate_public_base_url(bad)


async def test_remote_mode_rejects_injected_client_and_same_five_tools(
    keypair: RSAKeyPair,
) -> None:
    settings = _settings()
    async with RAMClient(settings) as injected:
        with pytest.raises(ConfigurationError):
            create_server(settings, injected, remote=True)

    upstream = Upstream({USER_A_TOKEN: "a"})
    server = _server(keypair, upstream)
    token = _mint(keypair, "user-a")
    async with running_app(server) as app, _client(app, token) as client:
        tools = await client.list_tools()
    assert {t.name for t in tools} == EXPECTED_SHIPPED_TOOLS
    assert set(MILESTONE_1_TOOLS).issubset({t.name for t in tools})


async def test_unauthenticated_malformed_expired_nbf_issuer_signature_and_client_binding_rejected(
    keypair: RSAKeyPair,
) -> None:
    upstream = Upstream({})
    # With explicit client allowlist configured, non-allowlisted/missing client_id are rejected.
    server = _server(keypair, upstream, mcp_allowed_client_ids=f"{CLIENT_ID},vscode-mcp")
    other = RSAKeyPair.generate()
    future_nbf = int(time.time()) + 600
    cases: dict[str, str | None] = {
        "none": None,
        "malformed": "Bearer not-a-jwt",
        "basic": "Basic dXNlcjpwYXNz",
        "empty": "Bearer ",
        "expired": f"Bearer {_mint(keypair, 'u', expires_in=-120)}",
        "future_nbf": f"Bearer {_mint(keypair, 'u', extra_claims={'nbf': future_nbf})}",
        "issuer": f"Bearer {_mint(keypair, 'u', issuer='https://evil.example.invalid')}",
        "signature": f"Bearer {_mint(other, 'u')}",
        "wrong_client": f"Bearer {_mint(keypair, 'u', client_id='other-client')}",
        "no_client": f"Bearer {_mint(keypair, 'u', client_id=None)}",
        "disagreeing_azp": (
            f"Bearer {_mint(keypair, 'u', client_id=CLIENT_ID, extra_claims={'azp': 'other'})}"
        ),
        "malformed_client_type": (
            f"Bearer {_mint(keypair, 'u', client_id=None, extra_claims={'client_id': ['bad']})}"
        ),
    }
    async with running_app(server) as app:
        for name, header in cases.items():
            resp = await _raw_post(app, header)
            assert resp.status_code == 401, name
            assert "Traceback" not in resp.text, name

        # Allowlisted clients succeed
        assert (await _raw_post(app, f"Bearer {_mint(keypair, 'u')}")).status_code == 200
        assert (
            await _raw_post(app, f"Bearer {_mint(keypair, 'u', client_id='vscode-mcp')}")
        ).status_code == 200
        # Matching client_id + azp also succeeds
        ok_both = await _raw_post(
            app,
            f"Bearer {_mint(keypair, 'u', client_id=CLIENT_ID, extra_claims={'azp': CLIENT_ID})}",
        )
        assert ok_both.status_code == 200

    # Without allowlist (default resource-server), any valid token from exact trusted issuer
    # succeeds (e.g. antigravity-mcp), while wrong issuer/signature/conflicting azp still fail.
    open_client_server = _server(keypair, upstream, mcp_allowed_client_ids=None)
    async with running_app(open_client_server) as app:
        assert (
            await _raw_post(app, f"Bearer {_mint(keypair, 'u', client_id='antigravity-mcp')}")
        ).status_code == 200
        assert (
            await _raw_post(
                app,
                f"Bearer {_mint(keypair, 'u', issuer='https://evil.example.invalid')}",
            )
        ).status_code == 401
        assert (
            await _raw_post(
                app,
                f"Bearer {_mint(keypair, 'u', client_id='a', extra_claims={'azp': 'b'})}",
            )
        ).status_code == 401
    assert upstream.requests == []


async def test_raw_bearer_default_disabled_and_cannot_bypass_verifier(
    keypair: RSAKeyPair,
) -> None:
    other = RSAKeyPair.generate()
    foreign = f"Bearer {_mint(keypair, 'u', client_id='sas.cli')}"

    # Default in resource-server with allowlist: foreign client_id rejected.
    async with running_app(_server(keypair, Upstream({}), mcp_allowed_client_ids=CLIENT_ID)) as app:
        assert (await _raw_post(app, foreign)).status_code == 401

    # Default in oauth-proxy mode: raw SAS Viya bearer cannot bypass OAuthProxy.
    proxy_settings = _settings(
        mcp_auth_mode="oauth-proxy", mcp_jwt_signing_key=SecretStr(SIGNING_KEY)
    )
    proxy_auth = build_remote_auth(proxy_settings, inner_verifier=_inner(keypair))
    proxy_server = create_server(
        proxy_settings, remote=True, auth=proxy_auth, http_transport=Upstream({}).transport()
    )
    async with running_app(proxy_server) as app:
        assert (await _raw_post(app, foreign)).status_code == 401
        assert (await _raw_post(app, f"Bearer {_mint(keypair, 'u')}")).status_code == 401

    # Enabled (SAS_RAM_MCP_ALLOW_RAW_BEARER=true): valid signed/issuer/unexpired token accepted,
    # but invalid signature, wrong issuer, expired, future nbf, or malformed tokens STILL rejected.
    raw_proxy_settings = _settings(
        mcp_auth_mode="oauth-proxy",
        mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
        mcp_allow_raw_bearer=True,
    )
    raw_proxy_auth = build_remote_auth(raw_proxy_settings, inner_verifier=_inner(keypair))
    assert isinstance(raw_proxy_auth, MultiAuth)
    raw_proxy_server = create_server(
        raw_proxy_settings,
        remote=True,
        auth=raw_proxy_auth,
        http_transport=Upstream({}).transport(),
    )
    future_nbf = int(time.time()) + 600
    async with running_app(raw_proxy_server) as app:
        assert (await _raw_post(app, foreign)).status_code == 200
        for bad_hdr in (
            "Bearer not-a-jwt",
            f"Bearer {_mint(keypair, 'u', issuer='https://evil.example.invalid')}",
            f"Bearer {_mint(other, 'u', client_id='sas.cli')}",
            f"Bearer {_mint(keypair, 'u', client_id='sas.cli', expires_in=-60)}",
            f"Bearer {_mint(keypair, 'u', client_id='sas.cli', extra_claims={'nbf': future_nbf})}",
        ):
            assert (await _raw_post(app, bad_hdr)).status_code == 401


async def test_two_user_token_isolation_and_no_local_fallback(
    keypair: RSAKeyPair,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    shared_env = "SHARED_ENV_TOKEN_MUST_NEVER_BE_USED"
    monkeypatch.setenv("SAS_RAM_ACCESS_TOKEN", shared_env)
    token_a = _mint(keypair, "user-a")
    token_b = _mint(keypair, "user-b")
    upstream = Upstream({token_a: "a", token_b: "b"})
    server = _server(
        keypair,
        upstream,
        access_token=SecretStr(shared_env),
        mcpram_credentials_file=tmp_path / "creds.json",
    )

    async def run_user(app: Any, token: str, user: str) -> list[str]:
        seen: list[str] = []
        async with _client(app, token) as client:
            for _ in range(4):
                res = await client.call_tool("ram_list_agents", {"limit": 5, "start": 0})
                assert res.structured_content is not None
                seen.extend(item["name"] for item in res.structured_content["items"])
                await asyncio.sleep(0)
        assert set(seen) == {f"agent-for-{user}"}
        return seen

    with caplog.at_level(logging.DEBUG):
        async with running_app(server) as app:
            await asyncio.gather(run_user(app, token_a, "a"), run_user(app, token_b, "b"))

    assert len(upstream.requests) == 8
    auth_values = [r.headers.get_list("authorization") for r in upstream.requests]
    assert all(len(v) == 1 for v in auth_values)
    flat = {v[0] for v in auth_values}
    assert flat == {f"Bearer {token_a}", f"Bearer {token_b}"}
    assert all(shared_env not in v[0] for v in auth_values)
    assert all("cookie" not in r.headers for r in upstream.requests)
    for secret in (token_a, token_b, shared_env):
        assert secret not in caplog.text


async def test_timeouts_no_retry_and_token_not_in_outputs(
    keypair: RSAKeyPair, caplog: pytest.LogCaptureFixture
) -> None:
    token = _mint(keypair, "user-a")
    upstream = Upstream({token: "a"})
    server = _server(keypair, upstream)
    with caplog.at_level(logging.DEBUG):
        async with running_app(server) as app, _client(app, token) as client:
            status = await client.call_tool("ram_status", {})
            query = await client.call_tool(
                "ram_query_agent", {"agent_id": "x", "content": "hola", "persistent": False}
            )
            upstream.query_status = 500
            failed = await client.call_tool(
                "ram_query_agent",
                {"agent_id": "x", "content": "hola", "persistent": False},
                raise_on_error=False,
            )
    get_req = next(r for r in upstream.requests if r.method == "GET")
    post_reqs = [r for r in upstream.requests if r.method == "POST"]
    assert get_req.extensions["timeout"]["read"] == 21.0
    assert len(post_reqs) == 2
    assert all(p.extensions["timeout"]["read"] == 143.0 for p in post_reqs)
    assert failed.is_error is True
    blob = repr(status) + repr(query) + repr(failed) + caplog.text
    assert token not in blob
    assert "Authorization" not in repr(status.structured_content)


async def test_oauth_metadata_resource_server_mode_and_custom_path(keypair: RSAKeyPair) -> None:
    for path in ("/mcp", "/custom-mcp"):
        server = _server(keypair, Upstream({}), mcp_http_path=path)
        assert isinstance(server.auth, RemoteAuthProvider)
        async with (
            running_app(server, path=path) as app,
            httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
            ) as http,
        ):
            resp = await http.get(f"/.well-known/oauth-protected-resource{path}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["authorization_servers"] == [f"{VIYA_ORIGIN}/SASLogon"] or body[
            "authorization_servers"
        ] == [f"{VIYA_ORIGIN}/SASLogon/"]
        assert body["resource"] == f"{MCP_BASE_URL}{path}"
        assert body["bearer_methods_supported"] == ["header"]


async def test_oauth_proxy_public_client_pkce_callback_exactness_and_metadata(
    keypair: RSAKeyPair,
) -> None:
    # Verify exact callback composition for both root base URL and path-prefixed base URL.
    for base_url, expected_callback in (
        ("https://mcp.example.invalid", "https://mcp.example.invalid/auth/callback"),
        ("https://example.sas.invalid/mcp", "https://example.sas.invalid/mcp/auth/callback"),
    ):
        settings = _settings(
            mcp_base_url=base_url,
            mcp_auth_mode="oauth-proxy",
            mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
        )
        auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
        assert isinstance(auth, OAuthProxy)
        assert auth._upstream_client_secret is None
        assert auth._token_endpoint_auth_method == "none"
        assert auth._forward_pkce is True
        actual_callback = f"{str(auth.base_url).rstrip('/')}{auth._redirect_path}"
        assert actual_callback == expected_callback

    # Verify upstream AsyncOAuth2Client sends client_id in form body and NO Basic auth header.
    settings = _settings(mcp_auth_mode="oauth-proxy", mcp_jwt_signing_key=SecretStr(SIGNING_KEY))
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    assert isinstance(auth, OAuthProxy)
    captured: list[tuple[dict[str, str], str]] = []

    def token_handler(req: httpx2.Request) -> httpx2.Response:
        captured.append((dict(req.headers), req.content.decode("utf-8")))
        return httpx2.Response(200, json={"access_token": "tok", "token_type": "Bearer"})

    upstream_oauth = auth._create_upstream_oauth_client()
    upstream_oauth._client = httpx2.AsyncClient(transport=httpx2.MockTransport(token_handler))
    try:
        await upstream_oauth.fetch_token(
            url=TOKEN_ENDPOINT,
            code="single-use-code",
            redirect_uri=f"{MCP_BASE_URL}{OAUTH_CALLBACK_PATH}",
            code_verifier="pkce-verifier-secret",
        )
    finally:
        await upstream_oauth.aclose()

    req_headers, req_body = captured[0]
    assert "authorization" not in {k.lower() for k in req_headers}
    assert f"client_id={CLIENT_ID}" in req_body
    assert "client_secret" not in req_body
    assert "code_verifier=pkce-verifier-secret" in req_body

    # Verify HTTP metadata JSON & callback route mount.
    server = create_server(
        settings, remote=True, auth=auth, http_transport=Upstream({}).transport()
    )
    async with (
        running_app(server) as app,
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as http,
    ):
        as_meta = await http.get("/.well-known/oauth-authorization-server")
        pr_meta = await http.get("/.well-known/oauth-protected-resource/mcp")
        cb = await http.get(OAUTH_CALLBACK_PATH)
    assert as_meta.status_code == 200
    meta = as_meta.json()
    assert meta["issuer"].rstrip("/") == MCP_BASE_URL
    assert meta["authorization_endpoint"].startswith(MCP_BASE_URL)
    assert "S256" in meta["code_challenge_methods_supported"]
    assert pr_meta.status_code == 200
    pr_json = pr_meta.json()
    assert pr_json["resource"] == f"{MCP_BASE_URL}/mcp"
    assert pr_json["authorization_servers"] == [f"{MCP_BASE_URL}/"] or pr_json[
        "authorization_servers"
    ] == [MCP_BASE_URL]
    assert cb.status_code != 404
    for text in (as_meta.text, pr_meta.text, cb.text):
        assert SIGNING_KEY not in text
        assert "client_secret" not in text.replace("client_secret_", "")


def test_request_bearer_provider_safe_repr_and_rejects_empty() -> None:
    provider = RequestBearerAuthProvider(SecretStr(USER_A_TOKEN))
    assert USER_A_TOKEN not in repr(provider)
    assert asyncio.run(provider.get_headers()) == {"Authorization": f"Bearer {USER_A_TOKEN}"}
    with pytest.raises(AuthenticationError):
        RequestBearerAuthProvider(SecretStr("   "))


async def test_custom_http_path_and_html_error_sanitization(
    keypair: RSAKeyPair, caplog: pytest.LogCaptureFixture
) -> None:
    token = _mint(keypair, "user-html")
    raw_html = "<html><body>INTERNAL_HTML_SECRET_BODY</body></html>"

    def html_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            502,
            text=raw_html,
            headers={
                "content-type": "text/html",
                "set-cookie": "JSESSIONID=SUPER_SECRET_COOKIE; HttpOnly",
            },
        )

    settings = _settings(mcp_http_path="/custom-mcp")
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    server = create_server(
        settings, remote=True, auth=auth, http_transport=httpx.MockTransport(html_handler)
    )
    with caplog.at_level(logging.DEBUG):
        async with (
            running_app(server, path="/custom-mcp") as app,
            _client(app, token, path="/custom-mcp") as client,
        ):
            res = await client.call_tool("ram_status", {}, raise_on_error=False)

    assert res.is_error is True
    combined = repr(res) + caplog.text
    for forbidden in (
        token,
        raw_html,
        "INTERNAL_HTML_SECRET_BODY",
        "SUPER_SECRET_COOKIE",
        "Traceback",
    ):
        assert forbidden not in combined


def test_local_stdio_server_unaffected_by_remote_settings() -> None:
    # Default local mode must construct without remote HTTP settings, issuer, JWKS, or signing key.
    local_settings = Settings(_env_file=None)  # type: ignore[call-arg]
    server = create_server(local_settings)
    assert server.auth is None


async def test_path_suffixed_mcp_base_url_avoids_double_mcp_in_resource_metadata(
    keypair: RSAKeyPair,
) -> None:
    # When SAS_RAM_MCP_BASE_URL is the complete public resource URL (e.g. https://host/mcp)
    # and SAS_RAM_MCP_HTTP_PATH is /mcp, callback must be .../mcp/auth/callback AND RFC 9728
    # resource must remain https://host/mcp (NOT https://host/mcp/mcp).
    full_resource_url = "https://viya.example.invalid/mcp"
    for mode, extra in (
        ("resource-server", {}),
        ("oauth-proxy", {"mcp_jwt_signing_key": SecretStr(SIGNING_KEY)}),
    ):
        settings = _settings(
            mcp_base_url=full_resource_url,
            mcp_http_path="/mcp",
            mcp_auth_mode=mode,
            **extra,
        )
        auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
        server = create_server(
            settings, remote=True, auth=auth, http_transport=Upstream({}).transport()
        )
        async with (
            running_app(server, path="/mcp") as app,
            httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
            ) as http,
        ):
            resp = await http.get("/.well-known/oauth-protected-resource/mcp")
        assert resp.status_code == 200, mode
        body = resp.json()
        assert body["resource"] == full_resource_url, mode
        if isinstance(auth, OAuthProxy):
            callback = f"{str(auth.base_url).rstrip('/')}{auth._redirect_path}"
            assert callback == f"{full_resource_url}{OAUTH_CALLBACK_PATH}"


async def test_health_endpoints_unauthenticated_and_do_not_weaken_mcp_auth(
    keypair: RSAKeyPair,
) -> None:
    upstream = Upstream({})
    settings = _settings(
        mcp_base_url="https://viya.example.invalid/sas-ram-mcp",
        mcp_http_path="/sas-ram-mcp",
    )
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    server = create_server(settings, remote=True, auth=auth, http_transport=upstream.transport())

    async with (
        running_app(server, path="/sas-ram-mcp") as app,
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as http,
    ):
        live = await http.get("/health/live")
        ready = await http.get("/health/ready")
        meta = await http.get("/.well-known/oauth-protected-resource/sas-ram-mcp")
        unauth_mcp = await _raw_post(app, None, path="/sas-ram-mcp")

    assert live.status_code == 200
    assert live.json() == {"status": "ok"}
    assert ready.status_code == 200
    assert ready.json() == {"status": "ok"}
    assert meta.status_code == 200
    assert meta.json()["resource"] == "https://viya.example.invalid/sas-ram-mcp"
    assert unauth_mcp.status_code == 401
    assert upstream.requests == []
    for text in (live.text, ready.text):
        assert ISSUER not in text
        assert JWKS_URI not in text
        assert "Traceback" not in text


async def test_oauth_token_auth_method_restricted_public_client_and_no_fallback(
    keypair: RSAKeyPair, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. Default is 'none'; invalid free-form methods are rejected by Settings validation.
    default_settings = _settings()
    assert default_settings.mcp_oauth_token_auth_method == "none"
    for bad_method in ("client_secret_post", "private_key_jwt", "arbitrary", ""):
        with pytest.raises(ValueError):
            _settings(mcp_oauth_token_auth_method=bad_method)

    # 2. 'client_secret_basic' public-client compatibility sends empty secret ("sas-ram-mcp:"),
    # never a non-empty secret or literal "None", and never logs Authorization header.
    basic_settings = _settings(
        mcp_auth_mode="oauth-proxy",
        mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
        mcp_oauth_token_auth_method="client_secret_basic",
    )
    basic_auth = build_remote_auth(basic_settings, inner_verifier=_inner(keypair))
    assert isinstance(basic_auth, OAuthProxy)
    assert basic_auth._token_endpoint_auth_method == "client_secret_basic"
    assert basic_auth._upstream_client_secret is not None
    assert basic_auth._upstream_client_secret.get_secret_value() == ""

    captured: list[tuple[dict[str, str], str]] = []

    def ok_handler(req: httpx2.Request) -> httpx2.Response:
        captured.append((dict(req.headers), req.content.decode("utf-8")))
        return httpx2.Response(200, json={"access_token": "tok", "token_type": "Bearer"})

    with caplog.at_level(logging.DEBUG):
        upstream_basic = basic_auth._create_upstream_oauth_client()
        upstream_basic._client = httpx2.AsyncClient(transport=httpx2.MockTransport(ok_handler))
        try:
            await upstream_basic.fetch_token(
                url=TOKEN_ENDPOINT,
                code="single-use-code",
                redirect_uri=f"{MCP_BASE_URL}{OAUTH_CALLBACK_PATH}",
                code_verifier="pkce-verifier",
            )
        finally:
            await upstream_basic.aclose()

    req_headers, req_body = captured[0]
    auth_hdr = {k.lower(): v for k, v in req_headers.items()}["authorization"]
    assert auth_hdr.startswith("Basic ")
    decoded = base64.b64decode(auth_hdr.removeprefix("Basic ")).decode("latin1")
    assert decoded == f"{CLIENT_ID}:"
    assert "client_secret" not in req_body
    assert auth_hdr not in caplog.text

    # 3. No silent fallback: if 'none' token exchange fails, only one attempt is made and it raises.
    none_settings = _settings(
        mcp_auth_mode="oauth-proxy",
        mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
        mcp_oauth_token_auth_method="none",
    )
    none_auth = build_remote_auth(none_settings, inner_verifier=_inner(keypair))
    assert isinstance(none_auth, OAuthProxy)
    attempts = 0

    def fail_handler(req: httpx2.Request) -> httpx2.Response:
        nonlocal attempts
        attempts += 1
        return httpx2.Response(
            401, json={"error": "invalid_client", "error_description": "rejected"}
        )

    upstream_none = none_auth._create_upstream_oauth_client()
    upstream_none._client = httpx2.AsyncClient(transport=httpx2.MockTransport(fail_handler))
    try:
        with pytest.raises(Exception):  # noqa: B017
            await upstream_none.fetch_token(
                url=TOKEN_ENDPOINT,
                code="single-use-code",
                redirect_uri=f"{MCP_BASE_URL}{OAUTH_CALLBACK_PATH}",
                code_verifier="pkce-verifier",
            )
    finally:
        await upstream_none.aclose()
    assert attempts == 1


async def test_resource_server_needs_no_signing_key_and_exposes_no_oauth_proxy_routes(
    keypair: RSAKeyPair,
) -> None:
    settings = _settings(
        mcp_base_url="https://viya.example.invalid/sas-ram-mcp",
        mcp_http_path="/sas-ram-mcp",
        mcp_auth_mode="resource-server",
        mcp_jwt_signing_key=None,
    )
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    assert isinstance(auth, RemoteAuthProvider)
    server = create_server(
        settings, remote=True, auth=auth, http_transport=Upstream({}).transport()
    )
    async with (
        running_app(server, path="/sas-ram-mcp") as app,
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as http,
    ):
        pr = await http.get("/.well-known/oauth-protected-resource/sas-ram-mcp")
        assert pr.status_code == 200
        body = pr.json()
        assert body["resource"] == "https://viya.example.invalid/sas-ram-mcp"
        assert body["authorization_servers"] in (
            [f"{VIYA_ORIGIN}/SASLogon"],
            [f"{VIYA_ORIGIN}/SASLogon/"],
        )
        # Resource-server mode must NOT expose OAuthProxy AS or callback routes
        for absent in (
            "/auth/callback",
            "/.well-known/oauth-authorization-server",
            "/authorize",
            "/token",
            "/register",
            "/consent",
        ):
            assert (await http.get(absent)).status_code == 404, absent


async def test_jwks_ssrf_blocks_link_local_allows_rfc1918_and_client_disables_redirects() -> None:
    from sas_ram_mcp.ram_client.client import build_shared_http_client

    for bad_jwks in (
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/SASLogon/token_keys",
        "https://0.0.0.0/SASLogon/token_keys",
    ):
        with pytest.raises(ConfigurationError, match="link-local"):
            resolve_saslogon_endpoints(_settings(mcp_jwks_uri=bad_jwks))

    # Enterprise on-premises RFC 1918 HTTPS JWKS remains permitted
    onprem = resolve_saslogon_endpoints(
        _settings(mcp_jwks_uri="https://10.10.0.25/SASLogon/token_keys")
    )
    assert onprem.jwks_uri == "https://10.10.0.25/SASLogon/token_keys"

    shared = build_shared_http_client(_settings())
    try:
        assert shared.follow_redirects is False
    finally:
        await shared.aclose()


async def test_remote_modes_consistent_persistent_false_default_and_explicit_opt_in(
    keypair: RSAKeyPair,
) -> None:
    """Both resource-server and oauth-proxy expose persistent=false default and forward it."""
    token = _mint(keypair, "user-privacy")
    modes: list[tuple[str, dict[str, Any]]] = [
        ("resource-server", {}),
        (
            "oauth-proxy",
            {
                "mcp_jwt_signing_key": SecretStr(SIGNING_KEY),
                "mcp_allow_raw_bearer": True,
            },
        ),
    ]

    for mode, extra in modes:
        upstream = Upstream({token: "privacy"})
        server = _server(keypair, upstream, mcp_auth_mode=mode, **extra)
        async with running_app(server) as app, _client(app, token) as client:
            tools = {tool.name: tool for tool in await client.list_tools()}
            for name in ("ram_query_agent", "ram_query_collections"):
                props = tools[name].input_schema["properties"]
                assert props["persistent"]["type"] == "boolean", mode
                assert props["persistent"]["default"] is False, mode
                assert props["synchronous"]["type"] == "boolean", mode
                assert props["synchronous"]["default"] is True, mode

            # Implicit default (persistent omitted) -> explicitly sends persistent=false
            res_agent_def = await client.call_tool(
                "ram_query_agent", {"agent_id": "a1", "content": "transient agent"}
            )
            res_col_def = await client.call_tool(
                "ram_query_collections", {"collection_ids": ["c1"], "content": "transient col"}
            )
            # Explicit opt-in (persistent=True) -> explicitly sends persistent=true
            await client.call_tool(
                "ram_query_agent",
                {"agent_id": "a1", "content": "persistent agent", "persistent": True},
            )
            await client.call_tool(
                "ram_query_collections",
                {"collection_ids": ["c1"], "content": "persistent col", "persistent": True},
            )

        post_reqs = [r for r in upstream.requests if r.method == "POST"]
        assert len(post_reqs) == 4, mode
        assert dict(post_reqs[0].url.params) == {"synchronous": "true", "persistent": "false"}
        assert dict(post_reqs[1].url.params) == {"synchronous": "true", "persistent": "false"}
        assert dict(post_reqs[2].url.params) == {"synchronous": "true", "persistent": "true"}
        assert dict(post_reqs[3].url.params) == {"synchronous": "true", "persistent": "true"}
        assert res_agent_def.structured_content is not None
        assert res_agent_def.structured_content["result"]["query_session_id"] == ""
        assert res_col_def.structured_content is not None
        assert res_col_def.structured_content["result"]["query_session_id"] == ""

    # Confirm default safety gates remain unchanged
    default_settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_settings.enable_write is False
    assert default_settings.enable_destructive is False
    assert default_settings.mcp_allow_raw_bearer is False
    assert default_settings.verify_ssl is True


async def test_stateful_streamable_http_production_parity_bearer_propagation_and_isolation(
    keypair: RSAKeyPair,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Production-parity stateful Streamable HTTP (stateless_http=False) bearer propagation."""
    import json
    from datetime import UTC, datetime, timedelta

    env_fallback = "SYNTHETIC_ENV_FALLBACK_MUST_NOT_BE_SENT"
    mcpram_file_fallback = "SYNTHETIC_MCPRAM_CACHE_MUST_NOT_BE_SENT"
    sas_cli_file_fallback = "SYNTHETIC_SAS_CLI_CACHE_MUST_NOT_BE_SENT"
    monkeypatch.setenv("SAS_RAM_ACCESS_TOKEN", env_fallback)

    future_expiry = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    mcpram_creds = tmp_path / "mcpram-credentials.json"
    mcpram_creds.write_text(
        json.dumps(
            {
                "version": 1,
                "endpoint": VIYA_ORIGIN,
                "access_token": mcpram_file_fallback,
                "token_type": "Bearer",
                "expires_at": future_expiry,
            }
        ),
        encoding="utf-8",
    )
    mcpram_creds.chmod(0o600)

    sas_cli_creds = tmp_path / "sas-cli-credentials.json"
    sas_cli_creds.write_text(
        json.dumps({"Default": {"access-token": sas_cli_file_fallback, "expiry": future_expiry}}),
        encoding="utf-8",
    )
    sas_cli_creds.chmod(0o600)

    token_a = _mint(keypair, "stateful-user-a", client_id="antigravity-synthetic")
    token_b = _mint(keypair, "stateful-user-b", client_id="antigravity-synthetic")
    token_to_user = {token_a: "a", token_b: "b"}

    upstream_requests: list[httpx.Request] = []
    redirect_next_agents_call = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal redirect_next_agents_call
        upstream_requests.append(request)
        if request.url.host != "viya.example.invalid":
            raise AssertionError(f"Unexpected redirected host: {request.url}")
        auth_header = request.headers.get("authorization", "")
        user = token_to_user.get(auth_header.removeprefix("Bearer ").strip(), "unknown")
        path = request.url.path.removeprefix("/SASRetrievalAgentManager/api/v1") or "/"
        if path == "/agents" and redirect_next_agents_call:
            redirect_next_agents_call = False
            return httpx.Response(
                302,
                headers={
                    "location": "https://redirect-target.example.invalid/steal",
                    "set-cookie": f"sid=redirect-cookie-{user}; Path=/",
                },
            )
        if path == "/agents":
            return httpx.Response(
                200,
                json={
                    "count": 1,
                    "limit": 50,
                    "start": 0,
                    "name": "agents",
                    "items": [{"id": f"id-{user}", "name": f"agent-for-{user}"}],
                },
                headers={"set-cookie": f"sid=cookie-of-{user}; Path=/"},
            )
        return httpx.Response(200, json={"version": "1", "links": []})

    mcp_path = "/sas-ram-mcp"
    settings = _settings(
        mcp_base_url=f"{VIYA_ORIGIN}{mcp_path}",
        mcp_http_path=mcp_path,
        mcp_auth_mode="resource-server",
        mcp_allowed_client_ids=None,
        access_token=SecretStr(env_fallback),
        mcpram_credentials_file=mcpram_creds,
        sas_cli_credentials_file=sas_cli_creds,
    )
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    server = create_server(
        settings,
        remote=True,
        auth=auth,
        http_transport=httpx.MockTransport(handler),
    )

    # Mirror production `http_server.run(transport="streamable-http", ...)` (`stateless_http=False`)
    app = server.http_app(path=mcp_path, transport="streamable-http", stateless_http=False)
    with caplog.at_level(logging.DEBUG):
        async with app.router.lifespan_context(app):
            # 1. Explicit stateful JSON-RPC session: initialize -> tools/list -> ram_list_agents
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
            ) as raw_http:
                init_resp = await raw_http.post(
                    mcp_path,
                    headers={
                        "Accept": "application/json, text/event-stream",
                        "Authorization": f"Bearer {token_a}",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "parity-test", "version": "1.0"},
                        },
                    },
                )
                assert init_resp.status_code == 200
                session_id = init_resp.headers.get("mcp-session-id")
                assert session_id

                # Reusing session A's mcp-session-id without auth or with wrong token fails closed
                unauth_with_sid = await raw_http.post(
                    mcp_path,
                    headers={
                        "Accept": "application/json, text/event-stream",
                        "mcp-session-id": session_id,
                    },
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                assert unauth_with_sid.status_code == 401
                assert len(upstream_requests) == 0

            # 2. Authenticated stateful FastMCP Client session A: connect -> list_tools -> call_tool
            async with _client(app, token_a, path=mcp_path) as client_a:
                assert client_a.is_connected()
                tools = await client_a.list_tools()
                assert {t.name for t in tools} == EXPECTED_SHIPPED_TOOLS

                first_a = await client_a.call_tool("ram_list_agents", {"limit": 50, "start": 0})
                second_a = await client_a.call_tool("ram_list_agents", {"limit": 50, "start": 0})
                assert first_a.structured_content is not None
                assert second_a.structured_content is not None
                assert [i["name"] for i in first_a.structured_content["items"]] == ["agent-for-a"]
                assert [i["name"] for i in second_a.structured_content["items"]] == ["agent-for-a"]

                # Verify redirects are never followed (prevents bearer forwarding on 3xx)
                redirect_next_agents_call = True
                redirected = await client_a.call_tool(
                    "ram_list_agents",
                    {"limit": 50, "start": 0},
                    raise_on_error=False,
                )
                assert redirected.is_error is True

            # 3. Independent unauthorized requests fail closed with 401 and zero upstream hits
            count_before_unauth = len(upstream_requests)
            unauth_none = await _raw_post(app, None, path=mcp_path)
            unauth_bad = await _raw_post(app, "Bearer not-a-valid-jwt", path=mcp_path)
            assert unauth_none.status_code == 401
            assert unauth_bad.status_code == 401
            assert len(upstream_requests) == count_before_unauth

            # 4. Second independent stateful session B gets only token_b (no leak from session A)
            async with _client(app, token_b, path=mcp_path) as client_b:
                assert client_b.is_connected()
                res_b = await client_b.call_tool("ram_list_agents", {"limit": 50, "start": 0})
                assert res_b.structured_content is not None
                assert [i["name"] for i in res_b.structured_content["items"]] == ["agent-for-b"]

    # Upstream verification: 3 calls from session A (2x 200 + 1x 302) + 1 call from session B
    assert len(upstream_requests) == 4
    assert [r.url.path for r in upstream_requests] == [
        "/SASRetrievalAgentManager/api/v1/agents"
    ] * 4
    assert [r.headers.get_list("authorization") for r in upstream_requests] == [
        [f"Bearer {token_a}"],
        [f"Bearer {token_a}"],
        [f"Bearer {token_a}"],
        [f"Bearer {token_b}"],
    ]
    for req in upstream_requests:
        auth_val = req.headers.get("authorization", "")
        assert env_fallback not in auth_val
        assert mcpram_file_fallback not in auth_val
        assert sas_cli_file_fallback not in auth_val
        assert "cookie" not in req.headers

    for secret in (token_a, token_b, env_fallback, mcpram_file_fallback, sas_cli_file_fallback):
        assert secret not in caplog.text


async def test_stock_oauth_proxy_with_contour_rewrite_e2e_option_b_contract(
    keypair: RSAKeyPair,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Stock FastMCP OAuthProxy + Contour OAuth rewrites satisfy full Option B contract."""
    import hashlib
    import re
    from urllib.parse import parse_qs, urlsplit

    mcp_path = "/sas-ram-mcp"
    public_url = f"{VIYA_ORIGIN}{mcp_path}"
    saslogon_issuer = TOKEN_ENDPOINT  # Exact SASLogon discovery issuer != /SASLogon
    upstream_sas_token = _mint(
        keypair,
        "sas-user-proxy",
        issuer=saslogon_issuer,
        client_id=CLIENT_ID,
        extra_claims={"scope": "openid"},
    )
    upstream_refresh_token = "SYNTHETIC_SASLOGON_REFRESH_TOKEN"
    upstream = Upstream({upstream_sas_token: "sas-user-proxy"})

    settings = _settings(
        mcp_base_url=public_url,
        mcp_http_path=mcp_path,
        mcp_auth_mode="oauth-proxy",
        mcp_oauth_client_id=CLIENT_ID,
        mcp_oauth_token_auth_method="none",
        mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
        mcp_token_issuer=saslogon_issuer,
        mcp_jwks_uri=JWKS_URI,
    )
    assert settings.mcp_allow_raw_bearer is False
    assert settings.mcp_log_auth_diagnostics is False
    assert settings.mcp_log_client_identity is False

    auth = build_remote_auth(settings, inner_verifier=_inner(keypair, issuer=saslogon_issuer))
    # Uses stock FastMCP OAuthProxy directly (no custom route-remapping subclass)
    assert type(auth) is OAuthProxy

    # Intercept upstream SASLogon token exchange offline (no network)
    upstream_token_calls: list[tuple[dict[str, str], str]] = []

    def saslogon_token_handler(req: httpx2.Request) -> httpx2.Response:
        upstream_token_calls.append((dict(req.headers), req.content.decode("utf-8")))
        return httpx2.Response(
            200,
            json={
                "access_token": upstream_sas_token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": upstream_refresh_token,
                "scope": "openid",
            },
        )

    orig_create = auth._create_upstream_oauth_client

    def _mock_upstream_oauth() -> Any:
        oauth_cli = orig_create()
        oauth_cli._client = httpx2.AsyncClient(
            transport=httpx2.MockTransport(saslogon_token_handler)
        )
        return oauth_cli

    auth._create_upstream_oauth_client = _mock_upstream_oauth  # type: ignore[method-assign]

    server = create_server(settings, remote=True, auth=auth, http_transport=upstream.transport())
    inner_app = server.http_app(path=mcp_path, transport="streamable-http", stateless_http=False)

    # 1. Verify exact internal ASGI route table of stock FastMCP 4.2.6 OAuthProxy
    internal_route_paths = {getattr(r, "path", "") for r in inner_app.routes}
    assert internal_route_paths == {
        mcp_path,
        "/ram-mcp",
        "/authorize",
        "/token",
        "/register",
        "/consent",
        OAUTH_CALLBACK_PATH,
        f"/.well-known/oauth-protected-resource{mcp_path}",
        "/.well-known/oauth-authorization-server",
        "/health/live",
        "/health/ready",
    }

    # 2. Simulate Contour child HTTPProxy (exact Option B external routes + 6 OAuth rewrites)
    contour_rewrites: tuple[tuple[str, str], ...] = (
        (
            f"/.well-known/oauth-authorization-server{mcp_path}",
            "/.well-known/oauth-authorization-server",
        ),
        (f"{mcp_path}/authorize", "/authorize"),
        (f"{mcp_path}/token", "/token"),
        (f"{mcp_path}/register", "/register"),
        (f"{mcp_path}/consent", "/consent"),
        (f"{mcp_path}{OAUTH_CALLBACK_PATH}", OAUTH_CALLBACK_PATH),
    )
    contour_exposed_prefixes: tuple[str, ...] = (
        f"/.well-known/oauth-protected-resource{mcp_path}",
        *(ext for ext, _ in contour_rewrites),
        mcp_path,
    )

    class _ContourProxySim:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] == "http":
                path = scope["path"]
                if not any(
                    path == pref or path.startswith(f"{pref}/") for pref in contour_exposed_prefixes
                ):
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 404,
                            "headers": [(b"content-type", b"text/plain")],
                        }
                    )
                    await send({"type": "http.response.body", "body": b"not routed to sas-ram-mcp"})
                    return
                for ext_prefix, int_prefix in contour_rewrites:
                    if path == ext_prefix or path.startswith(f"{ext_prefix}/"):
                        scope = dict(scope)
                        scope["path"] = int_prefix + path[len(ext_prefix) :]
                        break
            await inner_app(scope, receive, send)

    contour_app = _ContourProxySim()

    with caplog.at_level(logging.DEBUG):
        async with (
            inner_app.router.lifespan_context(inner_app),
            httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=contour_app),
                base_url=VIYA_ORIGIN,
            ) as http,
        ):
            # 3. Prohibited shared root routes are never routed to sas-ram-mcp
            for root_route in (
                "/mcp",
                "/.well-known/oauth-protected-resource/mcp",
                "/.well-known/oauth-authorization-server",
                "/.well-known/openid-configuration",
                "/authorize",
                "/token",
                "/register",
                "/consent",
                "/auth/callback",
            ):
                assert (await http.get(root_route)).status_code == 404, root_route

            # 4. Unauthenticated MCP call returns 401 pointing to PRM; raw SASLogon bearer rejected
            unauth = await http.post(
                mcp_path,
                headers={"Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert unauth.status_code == 401
            assert f"/.well-known/oauth-protected-resource{mcp_path}" in unauth.headers.get(
                "www-authenticate", ""
            )
            raw_bearer_resp = await http.post(
                mcp_path,
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {upstream_sas_token}",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert raw_bearer_resp.status_code == 401

            # 5. PRM & RFC 8414 path-inserted AS metadata: byte-for-byte issuer equality
            prm_resp = await http.get(f"/.well-known/oauth-protected-resource{mcp_path}")
            as_resp = await http.get(f"/.well-known/oauth-authorization-server{mcp_path}")
            assert prm_resp.status_code == 200
            assert as_resp.status_code == 200
            prm = prm_resp.json()
            as_meta = as_resp.json()
            assert prm["resource"] == public_url
            assert prm["authorization_servers"] == [public_url]
            assert as_meta["issuer"] == prm["authorization_servers"][0] == public_url
            assert as_meta["authorization_endpoint"] == f"{public_url}/authorize"
            assert as_meta["token_endpoint"] == f"{public_url}/token"
            assert as_meta["registration_endpoint"] == f"{public_url}/register"
            assert "S256" in as_meta["code_challenge_methods_supported"]
            assert "openid" in as_meta["scopes_supported"]

            # 6. DCR via /sas-ram-mcp/register (public client, token_endpoint_auth_method=none)
            client_redirect = "http://127.0.0.1:43210/callback"
            dcr_resp = await http.post(
                f"{mcp_path}/register",
                json={
                    "client_name": "synthetic-mcp-client",
                    "redirect_uris": [client_redirect],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert dcr_resp.status_code == 201, dcr_resp.text
            dcr_body = dcr_resp.json()
            dcr_client_id = dcr_body["client_id"]
            assert dcr_body["token_endpoint_auth_method"] == "none"

            # 7. PKCE S256 required: authorize without code_challenge fails closed
            no_pkce = await http.get(
                f"{mcp_path}/authorize",
                params={
                    "response_type": "code",
                    "client_id": dcr_client_id,
                    "redirect_uri": client_redirect,
                    "state": "no-pkce",
                },
            )
            assert no_pkce.status_code in (302, 400)
            if no_pkce.status_code == 302:
                assert "error=" in no_pkce.headers.get("location", "")

            # 8. Authorize with client PKCE (S256) -> redirects to /sas-ram-mcp/consent
            client_verifier = "synthetic-client-pkce-verifier-0123456789-abcdefghijkl"
            client_challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(client_verifier.encode()).digest())
                .decode("ascii")
                .rstrip("=")
            )
            auth_resp = await http.get(
                f"{mcp_path}/authorize",
                params={
                    "response_type": "code",
                    "client_id": dcr_client_id,
                    "redirect_uri": client_redirect,
                    "state": "client-state-xyz",
                    "code_challenge": client_challenge,
                    "code_challenge_method": "S256",
                    "resource": public_url,
                },
            )
            assert auth_resp.status_code == 302, auth_resp.text
            consent_url = auth_resp.headers["location"]
            assert consent_url.startswith(f"{public_url}/consent?txn_id=")

            # 9. Consent GET + POST approve -> redirects to SASLogon with PKCE & exact callback
            consent_get = await http.get(consent_url)
            assert consent_get.status_code == 200
            assert 'action=""' in consent_get.text
            txn_id = parse_qs(urlsplit(consent_url).query)["txn_id"][0]
            csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', consent_get.text)
            assert csrf_match is not None
            consent_post = await http.post(
                consent_url,
                data={
                    "txn_id": txn_id,
                    "csrf_token": csrf_match.group(1),
                    "submit": "true",
                    "action": "approve",
                },
            )
            assert consent_post.status_code == 302, consent_post.text
            saslogon_redirect = consent_post.headers["location"]
            assert saslogon_redirect.startswith(f"{AUTH_ENDPOINT}?")
            sas_params = parse_qs(urlsplit(saslogon_redirect).query)
            assert sas_params["client_id"] == [CLIENT_ID]
            assert sas_params["redirect_uri"] == [f"{public_url}{OAUTH_CALLBACK_PATH}"]
            assert sas_params["code_challenge_method"] == ["S256"]
            assert sas_params["scope"] == ["openid"]
            assert "resource" not in sas_params

            # 10. SASLogon callback via /sas-ram-mcp/auth/callback (rewritten -> /auth/callback)
            cb_resp = await http.get(
                f"{mcp_path}{OAUTH_CALLBACK_PATH}",
                params={"code": "upstream-saslogon-code", "state": sas_params["state"][0]},
            )
            assert cb_resp.status_code == 302, cb_resp.text
            client_cb_url = cb_resp.headers["location"]
            assert client_cb_url.startswith(f"{client_redirect}?")
            cb_params = parse_qs(urlsplit(client_cb_url).query)
            assert cb_params["iss"] == [public_url]
            assert cb_params["state"] == ["client-state-xyz"]
            mcp_auth_code = cb_params["code"][0]

            # Verify upstream SASLogon token call used public client (no secret, PKCE verifier)
            assert len(upstream_token_calls) == 1
            up_hdrs, up_body = upstream_token_calls[0]
            assert "authorization" not in {k.lower() for k in up_hdrs}
            assert f"client_id={CLIENT_ID}" in up_body
            assert "client_secret" not in up_body
            assert "code_verifier=" in up_body

            # 11. Client token exchange via /sas-ram-mcp/token -> FastMCP JWT != SASLogon JWT
            tok_resp = await http.post(
                f"{mcp_path}/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_auth_code,
                    "redirect_uri": client_redirect,
                    "client_id": dcr_client_id,
                    "code_verifier": client_verifier,
                    "resource": public_url,
                },
            )
            assert tok_resp.status_code == 200, tok_resp.text
            fastmcp_access_token = tok_resp.json()["access_token"]
            assert fastmcp_access_token != upstream_sas_token

            # 12. Stateful MCP tool call using FastMCP token -> SAS RAM receives SASLogon token!
            def _factory(**kwargs: Any) -> httpx2.AsyncClient:
                return httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=contour_app),
                    base_url=VIYA_ORIGIN,
                    **kwargs,
                )

            async with Client(
                StreamableHttpTransport(
                    public_url,
                    headers={"Authorization": f"Bearer {fastmcp_access_token}"},
                    httpx_client_factory=_factory,
                )
            ) as mcp_client:
                res = await mcp_client.call_tool("ram_list_agents", {"limit": 5, "start": 0})
                assert res.structured_content is not None
                assert [item["name"] for item in res.structured_content["items"]] == [
                    "agent-for-sas-user-proxy"
                ]

    # Downstream SAS RAM MUST receive the SASLogon access token, NOT the FastMCP JWT
    assert len(upstream.requests) == 1
    assert upstream.requests[0].headers["authorization"] == f"Bearer {upstream_sas_token}"
    assert upstream.requests[0].headers["authorization"] != f"Bearer {fastmcp_access_token}"
    for secret in (SIGNING_KEY, upstream_sas_token, upstream_refresh_token, fastmcp_access_token):
        assert secret not in caplog.text


async def test_oauth_proxy_file_tree_store_writes_under_xdg_data_home_for_readonly_rootfs(
    keypair: RSAKeyPair,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove OAuthProxy FileTreeStore writes strictly under XDG_DATA_HOME (/tmp in container)."""
    import fastmcp

    fake_home = tmp_path / "tmp_mount"
    fake_xdg_data = fake_home / ".local" / "share"
    expected_fastmcp_home = fake_xdg_data / "fastmcp"
    monkeypatch.setattr(fastmcp.settings, "home", expected_fastmcp_home)

    settings = _settings(
        mcp_base_url=f"{VIYA_ORIGIN}/sas-ram-mcp",
        mcp_http_path="/sas-ram-mcp",
        mcp_auth_mode="oauth-proxy",
        mcp_jwt_signing_key=SecretStr(SIGNING_KEY),
    )
    proxy = build_remote_auth(settings, inner_verifier=_inner(keypair))
    assert isinstance(proxy, OAuthProxy)
    assert proxy._default_file_store is not None
    store_dir = proxy._default_file_store._data_directory
    assert store_dir.is_relative_to(fake_home)
    assert store_dir.parent == expected_fastmcp_home / "oauth-proxy"
    assert await store_dir.exists()

    # Exercise an encrypted write to prove /tmp-backed FileTreeStore works end-to-end
    await proxy._client_storage.put(key="probe-key", value={"ok": True}, collection="probe-col")
    loaded = await proxy._client_storage.get(key="probe-key", collection="probe-col")
    assert loaded == {"ok": True}
