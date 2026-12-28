"""Unit and integration tests for uvicorn access-log query-string redaction (TM-13)."""

from __future__ import annotations

import logging
import logging.config
from typing import Any

import pytest
import uvicorn.config
import uvicorn.logging
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.main import configure_remote_logging
from sas_ram_mcp.server import (
    UVICORN_ACCESS_LOGGER_NAME,
    UvicornAccessQueryRedactionFilter,
    create_server,
    install_uvicorn_access_log_filter,
)

UVICORN_ACCESS_MSG = '%s - "%s %s HTTP/%s" %d'


def _make_access_record(
    path: str,
    *,
    client_addr: str = "10.0.0.1:1234",
    method: str = "GET",
    http_version: str = "1.1",
    status: int = 302,
) -> logging.LogRecord:
    return logging.LogRecord(
        name=UVICORN_ACCESS_LOGGER_NAME,
        level=logging.INFO,
        pathname="h11_impl.py",
        lineno=1,
        msg=UVICORN_ACCESS_MSG,
        args=(client_addr, method, path, http_version, status),
        exc_info=None,
    )


@pytest.mark.parametrize(
    ("raw_path", "expected_path", "status"),
    [
        (
            "/authorize?response_type=code&client_id=synthetic-client-01"
            "&code_challenge=synthetic-challenge-val&state=synthetic-state-01"
            "&redirect_uri=http%3A%2F%2Flocalhost%3A9999%2Foauth%2Fcallback",
            "/authorize?[redacted]",
            302,
        ),
        (
            "/consent?txn_id=synthetic-txn-01",
            "/consent?[redacted]",
            200,
        ),
        (
            "/auth/callback?code=synthetic-auth-code-01&state=synthetic-state-01",
            "/auth/callback?[redacted]",
            302,
        ),
        (
            "/sas-ram-mcp?session_id=synthetic-session-01",
            "/sas-ram-mcp?[redacted]",
            200,
        ),
        (
            "/ram-mcp?token=synthetic-secret",
            "/ram-mcp?[redacted]",
            200,
        ),
    ],
)
def test_access_log_filter_redacts_oauth_and_general_query_strings(
    raw_path: str,
    expected_path: str,
    status: int,
) -> None:
    log_filter = UvicornAccessQueryRedactionFilter()
    record = _make_access_record(raw_path, status=status)

    assert log_filter.filter(record) is True

    formatter = uvicorn.logging.AccessFormatter(
        fmt='%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
        use_colors=False,
    )
    rendered = formatter.format(record)
    assert f'"GET {expected_path} HTTP/1.1"' in rendered
    assert "10.0.0.1:1234" in rendered
    assert str(status) in rendered
    for forbidden in (
        "code=",
        "state=",
        "txn_id=",
        "code_challenge=",
        "client_id=",
        "redirect_uri=",
        "session_id=",
        "synthetic-",
    ):
        assert forbidden not in rendered, f"Sensitive query token leaked: {forbidden!r}"


@pytest.mark.parametrize(
    "path",
    [
        "/health/live",
        "/health/ready",
        "/sas-ram-mcp",
        "/.well-known/oauth-protected-resource/sas-ram-mcp",
        "/.well-known/oauth-authorization-server",
    ],
)
def test_access_log_filter_preserves_paths_without_query_string(path: str) -> None:
    log_filter = UvicornAccessQueryRedactionFilter()
    record = _make_access_record(path, status=200)

    assert log_filter.filter(record) is True
    assert record.args == ("10.0.0.1:1234", "GET", path, "1.1", 200)
    assert record.getMessage() == f'10.0.0.1:1234 - "GET {path} HTTP/1.1" 200'


@pytest.mark.parametrize(
    ("msg", "args"),
    [
        ("plain message without args", ()),
        ("short tuple %s %s", ("10.0.0.1:1234", "GET")),
        ("non-string path %s %s %d", ("10.0.0.1:1234", "GET", 12345)),
        ("dict args %(path)s", ({"path": "/authorize?code=synthetic"},)),
        ("none args", None),
    ],
)
def test_access_log_filter_handles_unexpected_args_without_raising_or_dropping(
    msg: str,
    args: Any,
) -> None:
    log_filter = UvicornAccessQueryRedactionFilter()
    record = logging.LogRecord(
        name=UVICORN_ACCESS_LOGGER_NAME,
        level=logging.INFO,
        pathname="test.py",
        lineno=1,
        msg=msg,
        args=args,
        exc_info=None,
    )
    original_args = record.args

    assert log_filter.filter(record) is True
    assert record.args == original_args


def test_filter_installed_on_remote_server_creation_and_survives_uvicorn_dictconfig() -> None:
    access_logger = logging.getLogger(UVICORN_ACCESS_LOGGER_NAME)
    saved_filters = list(access_logger.filters)
    saved_level = access_logger.level
    saved_handlers = list(access_logger.handlers)
    saved_propagate = access_logger.propagate

    try:
        access_logger.filters.clear()

        # Local stdio mode does not run uvicorn and must not attach the filter.
        stdio_settings = Settings(
            base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1"
        )
        create_server(stdio_settings, remote=False)
        assert not any(
            isinstance(f, UvicornAccessQueryRedactionFilter) for f in access_logger.filters
        )

        # Remote Streamable HTTP mode attaches the filter automatically (idempotently).
        remote_settings = Settings(
            base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1",
            mcp_base_url="https://ram.example.com/sas-ram-mcp",
            mcp_http_path="/sas-ram-mcp",
            mcp_auth_mode="oauth-proxy",
            mcp_token_issuer="https://ram.example.com/SASLogon/oauth/token",
            mcp_jwks_uri="https://ram.example.com/SASLogon/token_keys",
            mcp_jwt_signing_key=SecretStr("a" * 48),
        )
        server = create_server(remote_settings, remote=True)
        app = server.http_app(path="/sas-ram-mcp", transport="streamable-http")
        assert app is not None

        # Calling configure_remote_logging() and install_uvicorn_access_log_filter() again
        # must remain idempotent (exactly one filter instance attached).
        configure_remote_logging()
        install_uvicorn_access_log_filter()
        attached = [
            f for f in access_logger.filters if isinstance(f, UvicornAccessQueryRedactionFilter)
        ]
        assert len(attached) == 1

        # Filter survives uvicorn's logging.config.dictConfig() initialization.
        logging.config.dictConfig(uvicorn.config.LOGGING_CONFIG)
        assert attached[0] in access_logger.filters

        # End-to-end record emitted through uvicorn.access logger is redacted.
        captured: list[str] = []

        class _CaptureHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured.append(self.format(record))

        handler = _CaptureHandler()
        handler.setFormatter(
            uvicorn.logging.AccessFormatter(
                fmt='%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
                use_colors=False,
            )
        )
        access_logger.addHandler(handler)
        try:
            access_logger.info(
                UVICORN_ACCESS_MSG,
                "10.0.0.1:1234",
                "GET",
                "/auth/callback?code=synthetic-code-99&state=synthetic-state-99",
                "1.1",
                302,
            )
        finally:
            access_logger.removeHandler(handler)

        assert len(captured) == 1
        assert '"/auth/callback?[redacted]' not in captured[0]  # includes HTTP method
        assert '"GET /auth/callback?[redacted] HTTP/1.1" 302' in captured[0]
        assert "code=" not in captured[0]
        assert "state=" not in captured[0]
        assert "synthetic-" not in captured[0]
    finally:
        access_logger.filters.clear()
        for f in saved_filters:
            access_logger.addFilter(f)
        access_logger.handlers.clear()
        for h in saved_handlers:
            access_logger.addHandler(h)
        access_logger.setLevel(saved_level)
        access_logger.propagate = saved_propagate
