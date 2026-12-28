"""Lifespan context lookup and safe MCP error translation helpers."""

import re
from collections.abc import Sequence

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.auth import RequestBearerAuthProvider
from sas_ram_mcp.auth_diagnostics import emit_upstream_401_auth_diagnostics
from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import (
    ConfigurationError,
    PolicyDisabledError,
    QueryInputTooLargeError,
    QueryOverloadError,
    RamApiError,
    RamAuthenticationError,
    RamResponseTooLargeError,
    RamTimeoutError,
    RamTransportError,
    SasRamMcpError,
)
from sas_ram_mcp.limits import QueryConcurrencyLimiter
from sas_ram_mcp.ram_client import RAMClient

_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+\S+")
_COOKIE_PATTERN = re.compile(r"(?i)\b(?:set-cookie|cookie|authorization)\s*:\s*[^\r\n;]+")
_TOKEN_KV_PATTERN = re.compile(
    r"(?i)\b(?:access_token|refresh_token|token|secret|password|passwd|api_key|apikey|credential)\s*[:=]\s*[^\s\],;]+"
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IDENTITY_KV_PATTERN = re.compile(
    r"(?i)\b(?:user_?email|user_?id|username|sub|x-forwarded-user)\s*[:=]\s*[^\s\],;]+"
)


def get_ram_client(ctx: Context) -> RAMClient:
    """Return the ``RAMClient`` appropriate for the current transport context.

    - stdio: the lifecycle-managed ``RAMClient`` using the local credential chain.
    - remote HTTP: a lightweight per-request ``RAMClient`` bound to the caller's
      validated bearer token over the shared credential-free HTTP client. Fails
      closed when no authenticated caller token is present.
    """
    lifespan_ctx = ctx.lifespan_context
    if not isinstance(lifespan_ctx, dict):
        raise ToolError("Server lifecycle is not initialized with a SAS RAM client.")

    if lifespan_ctx.get("remote") is True:
        access = get_access_token()
        raw = access.token.strip() if access is not None and access.token else ""
        shared_http = lifespan_ctx.get("shared_http")
        settings = lifespan_ctx.get("settings")
        if not raw:
            raise ToolError("[authentication_error] Authenticated SAS Viya identity required.")
        if not isinstance(shared_http, httpx.AsyncClient) or not isinstance(settings, Settings):
            raise ToolError("Invalid remote server lifecycle state.")
        on_upstream_401 = None
        if settings.mcp_log_auth_diagnostics and access is not None:
            verified_claims = access.claims

            def _emit_401_diag(resp: httpx.Response) -> None:
                emit_upstream_401_auth_diagnostics(claims=verified_claims, response=resp)

            on_upstream_401 = _emit_401_diag
        return RAMClient(
            settings,
            auth_provider=RequestBearerAuthProvider(SecretStr(raw)),
            http_client=shared_http,
            on_upstream_401=on_upstream_401,
        )

    if "ram_client" not in lifespan_ctx:
        raise ToolError("Server lifecycle is not initialized with a SAS RAM client.")
    client = lifespan_ctx["ram_client"]
    if not isinstance(client, RAMClient):
        raise ToolError("Invalid SAS RAM client bound in server lifecycle.")
    return client


def get_query_limiter(ctx: Context) -> QueryConcurrencyLimiter | None:
    """Return the process-scoped ``QueryConcurrencyLimiter`` from server lifespan, if present."""
    lifespan_ctx = ctx.lifespan_context
    if isinstance(lifespan_ctx, dict):
        limiter = lifespan_ctx.get("query_limiter")
        if isinstance(limiter, QueryConcurrencyLimiter):
            return limiter
    return None


def _sanitize_text(text: str, sensitive_values: Sequence[str]) -> str:
    sanitized = _BEARER_PATTERN.sub("Bearer [REDACTED]", text)
    sanitized = _COOKIE_PATTERN.sub("[REDACTED_HEADER]", sanitized)
    sanitized = _TOKEN_KV_PATTERN.sub("token=[REDACTED]", sanitized)
    sanitized = _EMAIL_PATTERN.sub("[REDACTED_EMAIL]", sanitized)
    sanitized = _IDENTITY_KV_PATTERN.sub("[REDACTED_IDENTITY]", sanitized)
    for secret in sensitive_values:
        if secret and len(secret) >= 4:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def _format_api_error_parts(
    exc: RamApiError,
    *,
    sensitive_values: Sequence[str],
) -> str:
    parts = [f"status={exc.status_code}"]
    if exc.operation:
        parts.append(f"operation={exc.operation}")
    if exc.error_code is not None:
        parts.append(f"error_code={exc.error_code}")
    if exc.request_id:
        parts.append(f"request_id={exc.request_id}")
    parts.append(_sanitize_text(exc.api_message, sensitive_values))
    if exc.details:
        safe_details = "; ".join(_sanitize_text(detail, sensitive_values) for detail in exc.details)
        parts.append(f"details=[{safe_details}]")
    return " | ".join(parts)


def translate_tool_error(
    exc: SasRamMcpError | ValidationError,
    *,
    tool_name: str,
    sensitive_values: Sequence[str] = (),
    write_verify_tool: str | None = None,
) -> ToolError:
    """Translate client/validation exceptions into safe MCP ``ToolError`` instances."""
    if isinstance(exc, ConfigurationError):
        return ToolError(
            f"[{tool_name}] [configuration_error] {_sanitize_text(str(exc), sensitive_values)}"
        )

    if isinstance(exc, RamAuthenticationError):
        detail = _format_api_error_parts(exc, sensitive_values=sensitive_values)
        return ToolError(f"[{tool_name}] [authentication_error] {detail}")

    if isinstance(exc, RamResponseTooLargeError):
        parts = [f"status={exc.status_code}"]
        if exc.operation:
            parts.append(f"operation={exc.operation}")
        if exc.request_id:
            parts.append(f"request_id={exc.request_id}")
        parts.append(f"SAS RAM API response exceeded configured maximum of {exc.max_bytes} bytes.")
        return ToolError(f"[{tool_name}] [response_too_large] {' | '.join(parts)}")

    if isinstance(exc, RamApiError):
        detail = _format_api_error_parts(exc, sensitive_values=sensitive_values)
        return ToolError(f"[{tool_name}] [api_error] {detail}")

    if isinstance(exc, RamTimeoutError):
        op_part = f"operation={exc.operation} | " if exc.operation else ""
        if write_verify_tool:
            return ToolError(
                f"[{tool_name}] [timeout_error] {op_part}"
                f"Request to SAS RAM timed out; result unknown: verify with the corresponding "
                f"list tool ({write_verify_tool}) before retrying."
            )
        return ToolError(f"[{tool_name}] [timeout_error] {op_part}Request to SAS RAM timed out.")

    if isinstance(exc, RamTransportError):
        op_part = f"operation={exc.operation} | " if exc.operation else ""
        if write_verify_tool:
            return ToolError(
                f"[{tool_name}] [transport_error] {op_part}"
                f"Network transport failure communicating with SAS RAM; result unknown: verify "
                f"with the corresponding list tool ({write_verify_tool}) before retrying."
            )
        return ToolError(
            f"[{tool_name}] [transport_error] {op_part}"
            "Network transport failure communicating with SAS RAM."
        )

    if isinstance(exc, PolicyDisabledError):
        return ToolError(
            f"[{tool_name}] [policy_disabled] {_sanitize_text(str(exc), sensitive_values)}"
        )

    if isinstance(exc, QueryInputTooLargeError):
        return ToolError(
            f"[{tool_name}] [validation_error] "
            f"Query content exceeds the configured maximum length of {exc.max_chars} "
            f"Unicode characters (received {exc.actual_chars})."
        )

    if isinstance(exc, QueryOverloadError):
        return ToolError(
            f"[{tool_name}] [overload_error] "
            "Server is temporarily at maximum concurrent query capacity. "
            "Retry after in-flight queries complete."
        )

    if isinstance(exc, ValidationError):
        issues: list[str] = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", ())) or "input"
            msg = _sanitize_text(str(err.get("msg", "Invalid value")), sensitive_values)
            issues.append(f"{loc}: {msg}")
        summary = "; ".join(issues) if issues else "Invalid input parameters."
        return ToolError(f"[{tool_name}] [validation_error] {summary}")

    return ToolError(f"[{tool_name}] [client_error] {_sanitize_text(str(exc), sensitive_values)}")
