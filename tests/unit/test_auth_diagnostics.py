"""Offline unit and security tests for bounded opt-in upstream-401 auth diagnostics."""

from __future__ import annotations

import hashlib
import logging
import time
from typing import Any

import httpx
import httpx2
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair

from sas_ram_mcp.auth_diagnostics import (
    ABSENT_VALUE,
    DIAGNOSTIC_PREFIX,
    INVALID_VALUE,
    emit_upstream_401_auth_diagnostics,
    extract_token_diagnostic,
    extract_upstream_401_diagnostic,
)
from sas_ram_mcp.config import Settings
from sas_ram_mcp.remote_auth import build_remote_auth
from sas_ram_mcp.server import create_server

VIYA_ORIGIN = "https://viya.example.invalid"
RAM_BASE_URL = f"{VIYA_ORIGIN}/SASRetrievalAgentManager/api/v1"
MCP_PATH = "/sas-ram-mcp"
MCP_BASE_URL = f"{VIYA_ORIGIN}{MCP_PATH}"
ISSUER = f"{VIYA_ORIGIN}/SASLogon"
JWKS_URI = f"{VIYA_ORIGIN}/SASLogon/token_keys"


@pytest.fixture(scope="module")
def keypair() -> RSAKeyPair:
    return RSAKeyPair.generate()


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "base_url": RAM_BASE_URL,
        "mcp_base_url": MCP_BASE_URL,
        "mcp_http_path": MCP_PATH,
        "mcp_auth_mode": "resource-server",
        "mcp_token_issuer": ISSUER,
        "mcp_jwks_uri": JWKS_URI,
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[call-arg]


def _inner(keypair: RSAKeyPair) -> JWTVerifier:
    return JWTVerifier(public_key=keypair.public_key, issuer=ISSUER, algorithm="RS256")


def _http_client(app: Any, token: str) -> Client:
    def factory(**kwargs: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
            **kwargs,
        )

    return Client(
        StreamableHttpTransport(
            f"http://127.0.0.1:8000{MCP_PATH}",
            headers={"Authorization": f"Bearer {token}"},
            httpx_client_factory=factory,
        )
    )


def test_config_default_is_false_and_env_override_works(monkeypatch: pytest.MonkeyPatch) -> None:
    defaults = Settings(_env_file=None)  # type: ignore[call-arg]
    assert defaults.mcp_log_auth_diagnostics is False

    monkeypatch.setenv("SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS", "true")
    enabled = Settings(_env_file=None)  # type: ignore[call-arg]
    assert enabled.mcp_log_auth_diagnostics is True


def test_extract_token_diagnostic_allowlist_normalization_expiry_and_malformed_claims() -> None:
    now = 1_700_000_000.0

    # String aud, space-separated scope, valid TTL, nonce present (boolean only)
    snap_str = extract_token_diagnostic(
        {
            "iss": ISSUER,
            "aud": "sas.ram.api",
            "client_id": "synthetic-client",
            "azp": "synthetic-client",
            "scope": "openid profile",
            "exp": now + 300.9,
            "nonce": "SECRET_NONCE_VALUE_MUST_NOT_APPEAR",
            "sub": "SECRET_SUB_VALUE",
            "email": "secret@example.invalid",
            "name": "Secret User",
            "username": "secretuser",
            "groups": ["admin-secret"],
            "user_id": "uid-secret-999",
            "access_token": "SECRET_ACCESS_TOKEN_CLAIM",
            "refresh_token": "SECRET_REFRESH_TOKEN_CLAIM",
            "custom_claim": "SECRET_ARBITRARY_CLAIM",
        },
        now=now,
    )
    assert snap_str.iss == ISSUER
    assert snap_str.aud == "sas.ram.api"
    assert snap_str.client_id == "synthetic-client"
    assert snap_str.azp == "synthetic-client"
    assert snap_str.scope == "openid profile"
    assert snap_str.expired == "false"
    assert snap_str.ttl_seconds == "300"
    assert snap_str.nonce_present == "true"

    # List aud, list scp, expired token, absent nonce
    snap_list = extract_token_diagnostic(
        {
            "iss": ISSUER,
            "aud": ["aud-one", "aud-two"],
            "scp": ["openid", "ram.read"],
            "exp": now - 45.2,
        },
        now=now,
    )
    assert snap_list.aud == "aud-one,aud-two"
    assert snap_list.scope == "openid ram.read"
    assert snap_list.client_id == ABSENT_VALUE
    assert snap_list.azp == ABSENT_VALUE
    assert snap_list.expired == "true"
    assert snap_list.ttl_seconds == "-46"
    assert snap_list.nonce_present == "false"

    # Missing scope/scp, huge TTL clamped safely
    snap_missing = extract_token_diagnostic(
        {"iss": ISSUER, "exp": now + 10_000_000_000},
        now=now,
    )
    assert snap_missing.scope == ABSENT_VALUE
    assert snap_missing.aud == ABSENT_VALUE
    assert snap_missing.expired == "false"
    assert snap_missing.ttl_seconds == str(86_400 * 365)

    # Malformed optional claims never crash
    snap_bad = extract_token_diagnostic(
        {
            "iss": 123,
            "aud": [123, "ok"],
            "client_id": ["not-a-str"],
            "azp": {"nested": "bad"},
            "scope": {"not": "valid"},
            "exp": True,
            "nonce": "   ",
        },
        now=now,
    )
    assert snap_bad.iss == INVALID_VALUE
    assert snap_bad.aud == INVALID_VALUE
    assert snap_bad.client_id == INVALID_VALUE
    assert snap_bad.azp == INVALID_VALUE
    assert snap_bad.scope == INVALID_VALUE
    assert snap_bad.expired == "unknown"
    assert snap_bad.ttl_seconds == INVALID_VALUE
    assert snap_bad.nonce_present == "false"

    # None claims and non-finite exp do not crash
    snap_none = extract_token_diagnostic(None, now=now)
    assert snap_none.iss == ABSENT_VALUE
    assert snap_none.expired == "unknown"
    assert snap_none.ttl_seconds == ABSENT_VALUE
    snap_inf = extract_token_diagnostic({"exp": float("inf")}, now=now)
    assert snap_inf.expired == "unknown"
    assert snap_inf.ttl_seconds == INVALID_VALUE


def test_extract_upstream_401_diagnostic_sanitizes_and_bounds_www_authenticate() -> None:
    huge_desc = (
        "Token rejected: Bearer SECRET_LEAKED_TOK "
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig1234567890 " + ("A" * 300)
    )
    resp = httpx.Response(
        401,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "WWW-Authenticate": (
                f'Bearer realm="sas", error="invalid_token", error_description="{huge_desc}"'
            ),
            "SAS-Correlator": "corr-12345",
            "Set-Cookie": "JSESSIONID=SECRET_COOKIE_VAL; HttpOnly",
            "X-Arbitrary-Secret": "SECRET_ARBITRARY_HEADER_VAL",
        },
        text='{"secret_body": "UPSTREAM_RAW_BODY_SECRET"}',
    )
    diag = extract_upstream_401_diagnostic(resp)
    assert diag.status == 401
    assert diag.content_type == "application/json"
    assert diag.www_authenticate_scheme == "Bearer"
    assert diag.oauth_error == "invalid_token"
    assert len(diag.oauth_error_description) <= 163  # 160 + "..."
    assert diag.oauth_error_description.endswith("...")
    assert "SECRET_LEAKED_TOK" not in diag.oauth_error_description
    assert "eyJhbGciOiJSUzI1NiJ9" not in diag.oauth_error_description
    assert diag.correlation_id == "corr-12345"

    # Absent headers handled explicitly
    bare = httpx.Response(401)
    bare_diag = extract_upstream_401_diagnostic(bare)
    assert bare_diag.status == 401
    assert bare_diag.content_type == ABSENT_VALUE
    assert bare_diag.www_authenticate_scheme == ABSENT_VALUE
    assert bare_diag.oauth_error == ABSENT_VALUE
    assert bare_diag.oauth_error_description == ABSENT_VALUE
    assert bare_diag.correlation_id == ABSENT_VALUE


def test_emit_diagnostics_logs_expired_token_safely(caplog: pytest.LogCaptureFixture) -> None:
    now = 1_700_000_000.0
    with caplog.at_level(logging.INFO, logger="sas_ram_mcp.auth_diagnostics"):
        emit_upstream_401_auth_diagnostics(
            claims={"iss": ISSUER, "exp": now - 10, "nonce": "NONCE_SECRET_XYZ"},
            response=httpx.Response(401, headers={"X-Request-Id": "req-exp-1"}),
            now=now,
        )
    text = caplog.text
    assert f"{DIAGNOSTIC_PREFIX} token expired=true" in text
    assert f"{DIAGNOSTIC_PREFIX} token ttl_seconds=-10" in text
    assert f"{DIAGNOSTIC_PREFIX} token nonce_present=true" in text
    assert f"{DIAGNOSTIC_PREFIX} upstream correlation_id=req-exp-1" in text
    assert "NONCE_SECRET_XYZ" not in text


async def test_false_flag_produces_no_diagnostics_and_preserves_401_behavior(
    keypair: RSAKeyPair,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token = keypair.create_token(
        subject="sub-flag-off",
        issuer=ISSUER,
        expires_in_seconds=600,
        additional_claims={"client_id": "client-off", "scope": "openid"},
    )
    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("authorization", ""))
        return httpx.Response(
            401,
            headers={
                "WWW-Authenticate": 'Bearer error="invalid_token", error_description="expired"',
                "SAS-Correlator": "corr-off-1",
            },
        )

    settings = _settings(mcp_log_auth_diagnostics=False)
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    server = create_server(
        settings, remote=True, auth=auth, http_transport=httpx.MockTransport(handler)
    )
    app = server.http_app(path=MCP_PATH, transport="streamable-http", stateless_http=False)

    with caplog.at_level(logging.DEBUG):
        async with app.router.lifespan_context(app), _http_client(app, token) as client:
            res = await client.call_tool("ram_list_agents", {}, raise_on_error=False)

    assert res.is_error is True
    assert "authentication_error" in repr(res)
    assert "status=401" in repr(res)
    assert seen_auth == [f"Bearer {token}"]
    assert DIAGNOSTIC_PREFIX not in caplog.text


async def test_true_flag_emits_allowlisted_diagnostics_only_on_401_and_leaks_zero_secrets(
    keypair: RSAKeyPair,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sensitive_sub = "SENSITIVE_SUB_USER_12345"
    sensitive_email = "alice.sensitive@example.invalid"
    sensitive_name = "Alice Sensitive"
    sensitive_username = "alice_s"
    sensitive_group = "SECRET_FINANCE_GROUP"
    sensitive_uid = "UID_SECRET_98765"
    sensitive_nonce = "SECRET_NONCE_777888"
    sensitive_access_claim = "SECRET_NESTED_ACCESS_TOK"
    sensitive_refresh_claim = "SECRET_NESTED_REFRESH_TOK"
    sensitive_arbitrary_claim = "SECRET_ARBITRARY_CLAIM_VALUE"
    sensitive_cookie = "JSESSIONID=SECRET_UPSTREAM_COOKIE_XYZ"
    sensitive_header = "SECRET_ARBITRARY_RESP_HEADER_XYZ"
    sensitive_body = "UPSTREAM_SECRET_401_BODY_MARKER"

    token_a = keypair.create_token(
        subject=sensitive_sub,
        issuer=ISSUER,
        audience=["sas.ram", "sas.viya"],
        expires_in_seconds=600,
        additional_claims={
            "client_id": "client-alpha",
            "azp": "client-alpha",
            "scope": "openid sas.ram.read",
            "nonce": sensitive_nonce,
            "email": sensitive_email,
            "name": sensitive_name,
            "username": sensitive_username,
            "groups": [sensitive_group],
            "user_id": sensitive_uid,
            "access_token": sensitive_access_claim,
            "refresh_token": sensitive_refresh_claim,
            "arbitrary_extra": sensitive_arbitrary_claim,
        },
    )
    token_b = keypair.create_token(
        subject="SENSITIVE_SUB_USER_B",
        issuer=ISSUER,
        audience="aud-beta",
        expires_in_seconds=600,
        additional_claims={
            "client_id": "client-beta",
            "azp": "client-beta",
            "scope": "openid",
        },
    )
    token_prefix = token_a[:20]
    token_suffix = token_a[-20:]
    token_sha256 = hashlib.sha256(token_a.encode("utf-8")).hexdigest()
    token_sig = token_a.split(".")[2]

    seen_auth_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth_val = request.headers.get("authorization", "")
        seen_auth_headers.append(auth_val)
        if auth_val == f"Bearer {token_a}":
            return httpx.Response(
                401,
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "WWW-Authenticate": (
                        'Bearer realm="uaa", error="invalid_token", '
                        'error_description="Insufficient scope for SAS RAM"'
                    ),
                    "SAS-Correlator": "sas-corr-alpha-01",
                    "Set-Cookie": f"{sensitive_cookie}; Path=/; HttpOnly",
                    "X-Internal-Secret": sensitive_header,
                },
                text=f'{{"raw_detail": "{sensitive_body}"}}',
            )
        # Session B succeeds (200) — must emit ZERO SAFE_AUTH_DIAGNOSTIC lines
        return httpx.Response(
            200,
            json={
                "count": 1,
                "limit": 50,
                "start": 0,
                "name": "agents",
                "items": [{"id": "id-b", "name": "agent-for-b"}],
            },
        )

    settings = _settings(mcp_log_auth_diagnostics=True)
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    server = create_server(
        settings, remote=True, auth=auth, http_transport=httpx.MockTransport(handler)
    )
    app = server.http_app(path=MCP_PATH, transport="streamable-http", stateless_http=False)

    with caplog.at_level(logging.INFO):
        async with app.router.lifespan_context(app):
            # Session A: hits upstream 401 -> emits bounded SAFE_AUTH_DIAGNOSTIC set
            async with _http_client(app, token_a) as client_a:
                res_a = await client_a.call_tool("ram_list_agents", {}, raise_on_error=False)

            session_a_logs = [
                rec.message for rec in caplog.records if DIAGNOSTIC_PREFIX in rec.message
            ]
            assert len(session_a_logs) == 14

            # Session B: healthy 200 -> emits NO additional diagnostics and zero bleed from A
            caplog.clear()
            async with _http_client(app, token_b) as client_b:
                res_b = await client_b.call_tool("ram_list_agents", {})

            session_b_diag = [
                rec.message for rec in caplog.records if DIAGNOSTIC_PREFIX in rec.message
            ]
            assert session_b_diag == []

    # Upstream 401 remained a failure; Authorization forwarded verbatim for both sessions
    assert res_a.is_error is True
    assert "authentication_error" in repr(res_a)
    assert "status=401" in repr(res_a)
    assert res_b.is_error is False
    assert seen_auth_headers == [f"Bearer {token_a}", f"Bearer {token_b}"]

    # Verify exact expected allowlisted lines for Session A
    joined_a = "\n".join(session_a_logs)
    assert f"{DIAGNOSTIC_PREFIX} token iss={ISSUER}" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token aud=sas.ram,sas.viya" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token client_id=client-alpha" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token azp=client-alpha" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token scope=openid sas.ram.read" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token expired=false" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token ttl_seconds=" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} token nonce_present=true" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} upstream status=401" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} upstream content_type=application/json" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} upstream www_authenticate_scheme=Bearer" in joined_a
    assert f"{DIAGNOSTIC_PREFIX} upstream oauth_error=invalid_token" in joined_a
    assert (
        f"{DIAGNOSTIC_PREFIX} upstream oauth_error_description=Insufficient scope for SAS RAM"
        in joined_a
    )
    assert f"{DIAGNOSTIC_PREFIX} upstream correlation_id=sas-corr-alpha-01" in joined_a

    # Verify TTL is a sane positive integer near 600s
    ttl_line = next(line for line in session_a_logs if "token ttl_seconds=" in line)
    ttl_val = int(ttl_line.split("ttl_seconds=", 1)[1])
    assert 500 <= ttl_val <= 600

    # Strict never-log assertions across diagnostic output and MCP tool error output
    combined = joined_a + "\n" + repr(res_a)
    for forbidden in (
        token_a,
        token_b,
        token_prefix,
        token_suffix,
        token_sha256,
        token_sig,
        f"Bearer {token_a}",
        "Authorization:",
        sensitive_sub,
        sensitive_email,
        sensitive_name,
        sensitive_username,
        sensitive_group,
        sensitive_uid,
        sensitive_nonce,
        sensitive_access_claim,
        sensitive_refresh_claim,
        sensitive_arbitrary_claim,
        sensitive_cookie,
        "Set-Cookie",
        sensitive_header,
        "X-Internal-Secret",
        sensitive_body,
    ):
        assert forbidden not in combined, f"Forbidden value leaked: {forbidden!r}"


async def test_request_scoped_diagnostics_do_not_leak_across_two_401_sessions(
    keypair: RSAKeyPair,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token_a = keypair.create_token(
        subject="sub-iso-a",
        issuer=ISSUER,
        audience="aud-iso-a",
        expires_in_seconds=600,
        additional_claims={"client_id": "client-iso-a", "scope": "scope-iso-a"},
    )
    token_b = keypair.create_token(
        subject="sub-iso-b",
        issuer=ISSUER,
        audience="aud-iso-b",
        expires_in_seconds=600,
        additional_claims={"client_id": "client-iso-b", "scope": "scope-iso-b"},
    )
    now_ref = time.time()
    assert now_ref > 0

    def handler(request: httpx.Request) -> httpx.Response:
        corr = (
            "corr-iso-a"
            if request.headers.get("authorization") == f"Bearer {token_a}"
            else "corr-iso-b"
        )
        return httpx.Response(401, headers={"X-Request-Id": corr})

    settings = _settings(mcp_log_auth_diagnostics=True)
    auth = build_remote_auth(settings, inner_verifier=_inner(keypair))
    server = create_server(
        settings, remote=True, auth=auth, http_transport=httpx.MockTransport(handler)
    )
    app = server.http_app(path=MCP_PATH, transport="streamable-http", stateless_http=False)

    with caplog.at_level(logging.INFO):
        async with app.router.lifespan_context(app):
            async with _http_client(app, token_a) as client_a:
                await client_a.call_tool("ram_list_agents", {}, raise_on_error=False)
            logs_a = "\n".join(
                rec.message for rec in caplog.records if DIAGNOSTIC_PREFIX in rec.message
            )

            caplog.clear()
            async with _http_client(app, token_b) as client_b:
                await client_b.call_tool("ram_list_agents", {}, raise_on_error=False)
            logs_b = "\n".join(
                rec.message for rec in caplog.records if DIAGNOSTIC_PREFIX in rec.message
            )

    assert "client-iso-a" in logs_a and "client-iso-b" not in logs_a
    assert "aud-iso-a" in logs_a and "aud-iso-b" not in logs_a
    assert "corr-iso-a" in logs_a and "corr-iso-b" not in logs_a

    assert "client-iso-b" in logs_b and "client-iso-a" not in logs_b
    assert "aud-iso-b" in logs_b and "aud-iso-a" not in logs_b
    assert "corr-iso-b" in logs_b and "corr-iso-a" not in logs_b


async def test_production_logging_emits_safe_auth_diagnostic_without_caplog(
    keypair: RSAKeyPair,
) -> None:
    """Production-parity logging regression test (no caplog level override)."""
    import io
    import sys

    import uvicorn.config

    import sas_ram_mcp.main as main_mod

    pkg_logger = logging.getLogger("sas_ram_mcp")
    root_logger = logging.getLogger()
    httpx_logger = logging.getLogger("httpx")
    uvicorn_logger = logging.getLogger("uvicorn")
    fastmcp_logger = logging.getLogger("fastmcp")

    # Save prior logger states so this test leaves global logging clean for other tests.
    saved_pkg_level = pkg_logger.level
    saved_pkg_handlers = list(pkg_logger.handlers)
    saved_pkg_propagate = pkg_logger.propagate
    saved_root_level = root_logger.level
    saved_root_handlers = list(root_logger.handlers)

    sensitive_sub = "PROD_LOG_SENSITIVE_SUB"
    sensitive_email = "prodlog@example.invalid"
    sensitive_group = "PROD_LOG_SECRET_GROUP"
    sensitive_cookie = "JSESSIONID=PROD_LOG_SECRET_COOKIE"
    sensitive_body = "PROD_LOG_SECRET_BODY"
    sensitive_access = "PROD_LOG_SECRET_ACCESS"
    sensitive_refresh = "PROD_LOG_SECRET_REFRESH"

    token = keypair.create_token(
        subject=sensitive_sub,
        issuer=ISSUER,
        audience="sas.ram.prod",
        expires_in_seconds=600,
        additional_claims={
            "client_id": "prod-log-client",
            "azp": "prod-log-client",
            "scope": "openid",
            "email": sensitive_email,
            "groups": [sensitive_group],
            "access_token": sensitive_access,
            "refresh_token": sensitive_refresh,
        },
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            headers={
                "Content-Type": "application/json",
                "WWW-Authenticate": 'Bearer error="invalid_token", error_description="bad scope"',
                "SAS-Correlator": "prod-corr-001",
                "Set-Cookie": f"{sensitive_cookie}; HttpOnly",
            },
            text=f'{{"detail": "{sensitive_body}"}}',
        )

    try:
        # Reset package & root loggers to fresh Python defaults, then apply Uvicorn logging
        # exactly as FastMCP.run(transport="streamable-http") does in production.
        pkg_logger.handlers.clear()
        pkg_logger.setLevel(logging.NOTSET)
        pkg_logger.propagate = True
        root_logger.handlers.clear()
        root_logger.setLevel(logging.WARNING)
        uvicorn.config.Config(
            app=lambda s, r, se: None,
            host="0.0.0.0",
            port=8000,  # noqa: S104
        ).configure_logging()

        root_level_before = root_logger.level
        root_handlers_before = list(root_logger.handlers)
        httpx_level_before = httpx_logger.level
        uvicorn_level_before = uvicorn_logger.level
        fastmcp_level_before = fastmcp_logger.level

        buf_out, buf_err = io.StringIO(), io.StringIO()
        orig_out, orig_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = buf_out, buf_err
        try:
            configure_fn = getattr(main_mod, "configure_remote_logging", None)
            if configure_fn is not None:
                # Call twice to prove idempotency (no duplicate handlers or duplicate lines).
                configure_fn()
                configure_fn()

            # 1. Diagnostics enabled -> must emit literal SAFE_AUTH_DIAGNOSTIC to stderr
            settings_on = _settings(mcp_log_auth_diagnostics=True)
            auth_on = build_remote_auth(settings_on, inner_verifier=_inner(keypair))
            server_on = create_server(
                settings_on, remote=True, auth=auth_on, http_transport=httpx.MockTransport(handler)
            )
            app_on = server_on.http_app(
                path=MCP_PATH, transport="streamable-http", stateless_http=False
            )
            async with app_on.router.lifespan_context(app_on), _http_client(app_on, token) as cli:
                res_on = await cli.call_tool("ram_list_agents", {}, raise_on_error=False)

            stderr_on = buf_err.getvalue()
            stdout_on = buf_out.getvalue()

            # 2. Diagnostics disabled -> must emit zero SAFE_AUTH_DIAGNOSTIC lines
            buf_err.truncate(0)
            buf_err.seek(0)
            buf_out.truncate(0)
            buf_out.seek(0)
            settings_off = _settings(mcp_log_auth_diagnostics=False)
            auth_off = build_remote_auth(settings_off, inner_verifier=_inner(keypair))
            server_off = create_server(
                settings_off,
                remote=True,
                auth=auth_off,
                http_transport=httpx.MockTransport(handler),
            )
            app_off = server_off.http_app(
                path=MCP_PATH, transport="streamable-http", stateless_http=False
            )
            async with (
                app_off.router.lifespan_context(app_off),
                _http_client(app_off, token) as cli_off,
            ):
                res_off = await cli_off.call_tool("ram_list_agents", {}, raise_on_error=False)

            stderr_off = buf_err.getvalue()
            stdout_off = buf_out.getvalue()
        finally:
            sys.stdout, sys.stderr = orig_out, orig_err

        # Upstream 401 remains a failure in both cases
        assert res_on.is_error is True
        assert "status=401" in repr(res_on)
        assert res_off.is_error is True
        assert "status=401" in repr(res_off)

        # Literal SAFE_AUTH_DIAGNOSTIC must appear on stderr exactly once per field (14 lines)
        diag_lines = [
            line for line in (stderr_on + stdout_on).splitlines() if DIAGNOSTIC_PREFIX in line
        ]
        assert len(diag_lines) == 14, (
            f"Expected 14 SAFE_AUTH_DIAGNOSTIC lines on stderr, got {len(diag_lines)} "
            f"(effectiveLevel={logging.getLevelName(logging.getLogger('sas_ram_mcp.auth_diagnostics').getEffectiveLevel())})"
        )
        assert "SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS is enabled" in stderr_on

        # Diagnostics=false produces zero SAFE_AUTH_DIAGNOSTIC lines
        assert DIAGNOSTIC_PREFIX not in (stderr_off + stdout_off)

        # Package logger invariants; root & third-party loggers untouched
        assert pkg_logger.level == logging.INFO
        assert pkg_logger.propagate is False
        assert len(pkg_logger.handlers) == 1
        assert root_logger.level == root_level_before
        assert list(root_logger.handlers) == root_handlers_before
        assert httpx_logger.level == httpx_level_before
        assert uvicorn_logger.level == uvicorn_level_before
        assert fastmcp_logger.level == fastmcp_level_before

        # Strict never-log assertions on real stderr/stdout
        combined = stderr_on + stdout_on + stderr_off + stdout_off
        for forbidden in (
            token,
            f"Bearer {token}",
            "Authorization:",
            sensitive_sub,
            sensitive_email,
            sensitive_group,
            sensitive_cookie,
            "Set-Cookie",
            sensitive_body,
            sensitive_access,
            sensitive_refresh,
        ):
            assert forbidden not in combined, f"Forbidden value leaked: {forbidden!r}"
    finally:
        pkg_logger.handlers.clear()
        for h in saved_pkg_handlers:
            pkg_logger.addHandler(h)
        pkg_logger.setLevel(saved_pkg_level)
        pkg_logger.propagate = saved_pkg_propagate
        root_logger.handlers.clear()
        for h in saved_root_handlers:
            root_logger.addHandler(h)
        root_logger.setLevel(saved_root_level)


async def test_remote_startup_call_order_and_identity_allowlist_info_visibility(
    keypair: RSAKeyPair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify main() calls configure_remote_logging() before create_server() and INFO logs work."""
    import io
    import sys

    import sas_ram_mcp.main as main_mod

    pkg_logger = logging.getLogger("sas_ram_mcp")
    saved_level = pkg_logger.level
    saved_handlers = list(pkg_logger.handlers)
    saved_propagate = pkg_logger.propagate

    try:
        # 1. Verify remote startup call order: configure_remote_logging -> create_server -> run
        events: list[str] = []

        class _DummyServer:
            def run(self, **kwargs: Any) -> None:
                events.append(f"run:{kwargs.get('transport')}")

        monkeypatch.setattr(
            main_mod,
            "configure_remote_logging",
            lambda: events.append("configure_remote_logging") or pkg_logger,
        )
        monkeypatch.setattr(
            main_mod,
            "create_server",
            lambda _settings, *, remote=False: (
                events.append(f"create_server:remote={remote}") or _DummyServer()
            ),
        )
        main_mod.main(["--transport", "streamable-http"])
        assert events == [
            "configure_remote_logging",
            "create_server:remote=True",
            "run:streamable-http",
        ]

        # Local stdio mode must NOT call configure_remote_logging
        events.clear()
        main_mod.main(["--transport", "stdio"])
        assert events == ["create_server:remote=False", "run:stdio"]
    finally:
        monkeypatch.undo()
        pkg_logger.handlers.clear()
        for h in saved_handlers:
            pkg_logger.addHandler(h)
        pkg_logger.setLevel(saved_level)
        pkg_logger.propagate = saved_propagate

    # 2. Verify identity/allowlist INFO paths emit to stderr only when explicitly permitted
    try:
        pkg_logger.handlers.clear()
        pkg_logger.setLevel(logging.NOTSET)
        pkg_logger.propagate = True

        buf_err = io.StringIO()
        orig_err = sys.stderr
        sys.stderr = buf_err
        try:
            main_mod.configure_remote_logging()

            # Stage 8 allowlist confirmation INFO log visible when allowlist configured
            strict_auth = build_remote_auth(
                _settings(mcp_allowed_client_ids="verified-client"),
                inner_verifier=_inner(keypair),
            )
            assert strict_auth is not None

            # Default (mcp_log_client_identity=False) does NOT log observed client_id
            default_auth = build_remote_auth(
                _settings(mcp_allowed_client_ids=None, mcp_log_client_identity=False),
                inner_verifier=_inner(keypair),
            )
            tok = keypair.create_token(
                subject="sub-info-test",
                issuer=ISSUER,
                expires_in_seconds=600,
                additional_claims={"client_id": "quiet-client-id"},
            )
            assert await default_auth.token_verifier.verify_token(tok) is not None  # type: ignore[attr-defined]
            out_default = buf_err.getvalue()
            assert "explicit client allowlist (count=1)" in out_default
            assert "quiet-client-id" not in out_default

            # Opt-in (mcp_log_client_identity=True) logs observed client_id at INFO
            optin_auth = build_remote_auth(
                _settings(mcp_allowed_client_ids=None, mcp_log_client_identity=True),
                inner_verifier=_inner(keypair),
            )
            tok2 = keypair.create_token(
                subject="sub-info-test-2",
                issuer=ISSUER,
                expires_in_seconds=600,
                additional_claims={"client_id": "optin-client-id"},
            )
            assert await optin_auth.token_verifier.verify_token(tok2) is not None  # type: ignore[attr-defined]
            out_optin = buf_err.getvalue()
            assert "optin-client-id" in out_optin
            assert "sub-info-test-2" not in out_optin
        finally:
            sys.stderr = orig_err
    finally:
        monkeypatch.undo()
        pkg_logger.handlers.clear()
        for h in saved_handlers:
            pkg_logger.addHandler(h)
        pkg_logger.setLevel(saved_level)
        pkg_logger.propagate = saved_propagate
