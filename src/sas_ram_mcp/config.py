"""Runtime configuration for the SAS RAM MCP Server."""

import re
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sas_ram_mcp.errors import ConfigurationError

DEFAULT_CLIENT_REGISTRATION_TTL_SECONDS = 2_592_000  # 30 days
MIN_CLIENT_REGISTRATION_TTL_SECONDS = 3_600  # 1 hour
MAX_CLIENT_REGISTRATION_TTL_SECONDS = 31_536_000  # 365 days
_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]+$")


def validate_client_registration_ttl_seconds(value: object) -> int:
    """Validate ``SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`` with sanitized errors."""
    if isinstance(value, bool):
        raise ConfigurationError(
            "SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS must be an integer between "
            f"{MIN_CLIENT_REGISTRATION_TTL_SECONDS} and {MAX_CLIENT_REGISTRATION_TTL_SECONDS} "
            "seconds (not a boolean)."
        )
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        cleaned = value.strip()
        if not _ASCII_INT_RE.fullmatch(cleaned):
            raise ConfigurationError(
                "SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS must be an integer between "
                f"{MIN_CLIENT_REGISTRATION_TTL_SECONDS} and "
                f"{MAX_CLIENT_REGISTRATION_TTL_SECONDS} seconds."
            )
        parsed = int(cleaned)
    else:
        raise ConfigurationError(
            "SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS must be an integer between "
            f"{MIN_CLIENT_REGISTRATION_TTL_SECONDS} and {MAX_CLIENT_REGISTRATION_TTL_SECONDS} "
            "seconds."
        )

    if not (MIN_CLIENT_REGISTRATION_TTL_SECONDS <= parsed <= MAX_CLIENT_REGISTRATION_TTL_SECONDS):
        raise ConfigurationError(
            "SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS must be between "
            f"{MIN_CLIENT_REGISTRATION_TTL_SECONDS} and {MAX_CLIENT_REGISTRATION_TTL_SECONDS} "
            "seconds."
        )
    return parsed


class Settings(BaseSettings):
    """Application settings loaded from environment variables or a local `.env` file.

    Write and destructive MCP capabilities default to ``False`` and TLS verification
    defaults to ``True``.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    base_url: str | None = Field(
        default=None,
        validation_alias="SAS_RAM_BASE_URL",
        description="Base URL of the SAS Retrieval Agent Manager REST API.",
    )
    verify_ssl: bool = Field(
        default=True,
        validation_alias="SAS_RAM_VERIFY_SSL",
        description="Whether to verify TLS certificates when connecting to SAS RAM.",
    )
    ca_bundle: Path | None = Field(
        default=None,
        validation_alias="SAS_RAM_CA_BUNDLE",
        description="Optional path to a custom CA bundle file for TLS verification.",
    )
    request_timeout: float = Field(
        default=30.0,
        gt=0.0,
        validation_alias="SAS_RAM_REQUEST_TIMEOUT",
        description="HTTP request timeout in seconds for ordinary API operations.",
    )
    query_timeout: float = Field(
        default=120.0,
        gt=0.0,
        validation_alias="SAS_RAM_QUERY_TIMEOUT",
        description="HTTP request timeout in seconds for POST /query operations.",
    )
    access_token: SecretStr | None = Field(
        default=None,
        validation_alias="SAS_RAM_ACCESS_TOKEN",
        description="Optional ephemeral bearer token for local development.",
    )
    mcpram_credentials_file: Path | None = Field(
        default=None,
        validation_alias="SAS_RAM_CREDENTIALS_FILE",
        description="Optional override path for MCPRAM credential cache.",
    )
    sas_cli_credentials_file: Path | None = Field(
        default=None,
        validation_alias="SAS_CLI_CREDENTIALS_FILE",
        description="Optional override path for SAS Viya CLI credentials.json.",
    )
    sas_cli_profile: str = Field(
        default="Default",
        validation_alias="SAS_CLI_PROFILE",
        description="Active SAS Viya CLI profile name when reading SAS CLI credentials.",
    )
    enable_write: bool = Field(
        default=False,
        validation_alias="SAS_RAM_MCP_ENABLE_WRITE",
        description="Safety gate for opt-in WRITE MCP tools. Must default to False.",
    )
    enable_destructive: bool = Field(
        default=False,
        validation_alias="SAS_RAM_MCP_ENABLE_DESTRUCTIVE",
        description="Safety gate for future destructive MCP tools. Must default to False.",
    )
    mcp_max_query_chars: int = Field(
        default=16_000,
        ge=1,
        validation_alias="SAS_RAM_MCP_MAX_QUERY_CHARS",
        description=(
            "MCPRAM defensive maximum query content length in Unicode characters "
            "(validated before calling SAS RAM POST /query)."
        ),
    )
    mcp_max_concurrent_queries: int = Field(
        default=4,
        ge=1,
        validation_alias="SAS_RAM_MCP_MAX_CONCURRENT_QUERIES",
        description=(
            "Maximum concurrent in-flight POST /query calls allowed per server process/pod "
            "(excess requests fail fast with overload_error)."
        ),
    )
    mcp_max_response_bytes: int = Field(
        default=1_048_576,
        ge=65_536,
        le=16_777_216,
        validation_alias="SAS_RAM_MCP_MAX_RESPONSE_BYTES",
        description=(
            "Maximum allowed upstream SAS RAM HTTP response body size in bytes "
            "(validated before JSON parsing; range 65536..16777216, default 1048576)."
        ),
    )
    mcp_max_field_chars: int = Field(
        default=2_000,
        ge=200,
        le=20_000,
        validation_alias="SAS_RAM_MCP_MAX_FIELD_CHARS",
        description=(
            "Maximum Unicode character length per content field when include_content=true "
            "on observability tools (range 200..20000, default 2000)."
        ),
    )
    mcp_max_upload_bytes: int = Field(
        default=1_048_576,
        ge=1_024,
        le=1_048_576,
        validation_alias="SAS_RAM_MCP_MAX_UPLOAD_BYTES",
        description=(
            "Maximum allowed decoded byte size for in-call source file uploads "
            "(range 1024..1048576, default 1048576)."
        ),
    )
    mcp_host: str = Field(
        default="127.0.0.1",
        validation_alias="SAS_RAM_MCP_HOST",
        description="Bind address for Streamable HTTP mode (loopback by default).",
    )
    mcp_port: int = Field(
        default=8000,
        ge=1,
        le=65535,
        validation_alias="SAS_RAM_MCP_PORT",
        description="Bind port for Streamable HTTP mode.",
    )
    mcp_http_path: str = Field(
        default="/mcp",
        validation_alias="SAS_RAM_MCP_HTTP_PATH",
        description="URL path of the Streamable HTTP MCP endpoint.",
    )
    mcp_landing_page_enabled: bool = Field(
        default=True,
        validation_alias="SAS_RAM_MCP_LANDING_PAGE_ENABLED",
        description=(
            "Static HTML browser landing page at fixed GET /ram-mcp in remote Streamable "
            "HTTP mode (default True; set False to opt out; requires restart to change)."
        ),
    )
    mcp_base_url: str | None = Field(
        default=None,
        validation_alias="SAS_RAM_MCP_BASE_URL",
        description="Public base URL of this MCP server (OAuth metadata and callback).",
    )
    mcp_auth_mode: Literal["resource-server", "oauth-proxy"] = Field(
        default="resource-server",
        validation_alias="SAS_RAM_MCP_AUTH_MODE",
        description=(
            "Remote authentication mode for Streamable HTTP: 'oauth-proxy' "
            "(recommended for SAS Viya / SASLogon; bridges RFC 8414, DCR, and CIMD) or "
            "'resource-server' (application default; alternative profile for RFC 8414 + "
            "DCR-compliant Authorization Servers)."
        ),
    )
    mcp_allowed_client_ids: str | None = Field(
        default=None,
        validation_alias="SAS_RAM_MCP_ALLOWED_CLIENT_IDS",
        description=(
            "Optional comma-separated allowlist of trusted OAuth client_id/azp values "
            "accepted in resource-server mode (unset allows any valid token issued by "
            "the exact trusted SASLogon issuer)."
        ),
    )
    mcp_log_client_identity: bool = Field(
        default=False,
        validation_alias="SAS_RAM_MCP_LOG_CLIENT_IDENTITY",
        description=(
            "Privacy-sensitive diagnostic opt-in (default False). When True in "
            "resource-server issuer-trust onboarding mode, logs unique verified "
            "(client_id, azp) pairs once per process (bounded cap; never logs tokens "
            "or user subject). Disable in hardened production."
        ),
    )
    mcp_log_auth_diagnostics: bool = Field(
        default=False,
        validation_alias="SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS",
        description=(
            "Temporary troubleshooting opt-in (default False). When True in remote mode, "
            "logs a strict safe allowlist of verified token metadata and sanitized upstream "
            "HTTP 401 response metadata ONLY when SAS RAM returns HTTP 401. Never logs "
            "tokens, Authorization headers, user identity, cookies, or response bodies. "
            "Disable immediately after bounded Stage 6 evidence capture."
        ),
    )
    mcp_oauth_client_id: str = Field(
        default="sas-ram-mcp",
        validation_alias="SAS_RAM_MCP_OAUTH_CLIENT_ID",
        description="Public SASLogon OAuth client ID registered for the remote MCP server.",
    )
    mcp_oauth_token_auth_method: Literal["none", "client_secret_basic"] = Field(
        default="none",
        validation_alias="SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD",
        description=(
            "Token endpoint auth method for the public SASLogon OAuth client "
            "('none' sends client_id in form body; 'client_secret_basic' sends HTTP Basic "
            "with an empty secret for public-client compatibility). No silent fallback."
        ),
    )
    mcp_jwt_signing_key: SecretStr | None = Field(
        default=None,
        validation_alias="SAS_RAM_MCP_JWT_SIGNING_KEY",
        description=(
            "MCP server secret used by FastMCP OAuthProxy to sign/encrypt MCP-issued "
            "tokens and session state (NOT a SASLogon OAuth client_secret)."
        ),
    )
    mcp_token_issuer: str | None = Field(
        default=None,
        validation_alias="SAS_RAM_MCP_TOKEN_ISSUER",
        description=(
            "Authoritative OIDC issuer string for SASLogon JWT verification "
            "(required in remote mode unless provided via verified OIDC discovery)."
        ),
    )
    mcp_jwks_uri: str | None = Field(
        default=None,
        validation_alias="SAS_RAM_MCP_JWKS_URI",
        description=(
            "Authoritative HTTPS JWKS URI for SASLogon JWT signature verification "
            "(required in remote mode unless provided via verified OIDC discovery)."
        ),
    )
    mcp_allow_raw_bearer: bool = Field(
        default=False,
        validation_alias="SAS_RAM_MCP_ALLOW_RAW_BEARER",
        description="Accept validated SASLogon bearer tokens not issued via the MCP OAuth flow.",
    )
    mcp_client_registration_ttl_seconds: int = Field(
        default=DEFAULT_CLIENT_REGISTRATION_TTL_SECONDS,
        validation_alias="SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS",
        description=(
            "Bounded lifetime in seconds for dynamically registered (DCR) OAuth clients "
            "in oauth-proxy mode (range 3600..31536000, default 2592000 / 30 days). "
            "Renewed on each successful token exchange or refresh; ignored in stdio and "
            "resource-server modes."
        ),
    )

    @field_validator("mcp_client_registration_ttl_seconds", mode="before")
    @classmethod
    def _validate_client_registration_ttl_seconds(cls, value: object) -> int:
        return validate_client_registration_ttl_seconds(value)

    @field_validator(
        "mcp_max_query_chars",
        "mcp_max_concurrent_queries",
        "mcp_max_response_bytes",
        "mcp_max_field_chars",
        "mcp_max_upload_bytes",
        mode="before",
    )
    @classmethod
    def _reject_bool_for_positive_int(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Limit settings must be positive integers, not booleans.")
        return value

    @field_validator("mcp_http_path")
    @classmethod
    def _normalize_http_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith("/") or "//" in cleaned or ".." in cleaned:
            raise ValueError("SAS_RAM_MCP_HTTP_PATH must be an absolute path such as /mcp.")
        return cleaned.rstrip("/") or "/"

    @field_validator("mcp_base_url")
    @classmethod
    def _normalize_mcp_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip().rstrip("/")
        return stripped or None

    @field_validator("base_url")
    @classmethod
    def _normalize_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip().rstrip("/")
        return stripped or None

    def allowed_client_ids_tuple(self) -> tuple[str, ...] | None:
        """Parse ``SAS_RAM_MCP_ALLOWED_CLIENT_IDS`` into a deduplicated tuple or ``None``."""
        if self.mcp_allowed_client_ids is None:
            return None
        items = [part.strip() for part in self.mcp_allowed_client_ids.split(",") if part.strip()]
        if not items:
            return None
        return tuple(dict.fromkeys(items))

    def ssl_verify_target(self) -> bool | str:
        """Return the TLS verification target suitable for ``httpx.AsyncClient``."""
        if self.ca_bundle is not None:
            return str(self.ca_bundle)
        return self.verify_ssl
