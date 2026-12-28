"""Typed error hierarchy for the SAS RAM MCP Server."""


class SasRamMcpError(Exception):
    """Base exception for all SAS RAM MCP Server errors."""


class ConfigurationError(SasRamMcpError):
    """Raised when required server or client configuration is missing or invalid."""


class AuthenticationError(SasRamMcpError):
    """Raised when authentication credentials are missing, invalid, or rejected."""


class PolicyDisabledError(SasRamMcpError):
    """Raised when a requested capability is disabled by server safety policy."""


class QueryInputTooLargeError(SasRamMcpError):
    """Raised when query content exceeds the configured maximum character length."""

    def __init__(self, *, actual_chars: int, max_chars: int) -> None:
        self.actual_chars = actual_chars
        self.max_chars = max_chars
        super().__init__(
            f"Query content exceeds the configured maximum length of {max_chars} "
            f"Unicode characters (received {actual_chars})."
        )


class QueryOverloadError(SasRamMcpError):
    """Raised when the server's concurrent query limit is reached (fail-fast)."""


class LoginError(SasRamMcpError):
    """Raised when interactive SASLogon discovery, login, or cache write fails."""


class RamApiError(SasRamMcpError):
    """Raised when the SAS Retrieval Agent Manager REST API returns an error response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        error_code: int | float | None = None,
        details: list[str] | None = None,
        request_id: str | None = None,
        operation: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.api_message = message
        self.details = list(details) if details else []
        self.request_id = request_id
        self.operation = operation

        parts = [f"HTTP {status_code}"]
        if operation:
            parts.append(f"operation={operation}")
        if error_code is not None:
            parts.append(f"error_code={error_code}")
        if request_id:
            parts.append(f"request_id={request_id}")
        parts.append(message)
        super().__init__(" | ".join(parts))


class RamAuthenticationError(RamApiError, AuthenticationError):
    """Raised when SAS RAM rejects authentication (HTTP 401)."""


class RamResponseTooLargeError(RamApiError):
    """Raised when an upstream SAS RAM HTTP response exceeds the configured byte limit."""

    def __init__(
        self,
        *,
        status_code: int,
        max_bytes: int,
        received_bytes: int | None = None,
        request_id: str | None = None,
        operation: str | None = None,
    ) -> None:
        self.max_bytes = max_bytes
        self.received_bytes = received_bytes
        size_hint = f" (at least {received_bytes} bytes)" if received_bytes is not None else ""
        super().__init__(
            f"SAS RAM API response exceeded configured maximum of {max_bytes} bytes{size_hint}.",
            status_code=status_code,
            request_id=request_id,
            operation=operation,
        )


class RamTimeoutError(SasRamMcpError):
    """Raised when an HTTP request to SAS RAM times out."""

    def __init__(self, message: str, *, operation: str | None = None) -> None:
        super().__init__(message)
        self.operation = operation


class RamTransportError(SasRamMcpError):
    """Raised when a low-level HTTP transport error occurs talking to SAS RAM."""

    def __init__(self, message: str, *, operation: str | None = None) -> None:
        super().__init__(message)
        self.operation = operation
