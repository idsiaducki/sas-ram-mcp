"""Remote Streamable HTTP authentication boundary (per-user SAS Viya identity)."""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import fastmcp
from fastmcp.server.auth import (
    AccessToken,
    AuthProvider,
    MultiAuth,
    RemoteAuthProvider,
    TokenVerifier,
)
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.jwt import JWTVerifier
from pydantic import AnyHttpUrl

from sas_ram_mcp.config import Settings, validate_client_registration_ttl_seconds
from sas_ram_mcp.credentials import normalize_https_endpoint
from sas_ram_mcp.errors import ConfigurationError, LoginError
from sas_ram_mcp.login import OidcDiscoveryMetadata, derive_viya_origin

logger = logging.getLogger(__name__)

SASLOGON_PREFIX = "/SASLogon"
OAUTH_CALLBACK_PATH = "/auth/callback"
ALLOWED_JWT_ALGORITHM = "RS256"
FASTMCP_HOME_ENV_VAR = "FASTMCP_HOME"
DEFAULT_OAUTH_STATE_ROOT = Path("/var/lib/sas-ram-mcp")
_STATE_PROBE_PREFIX = ".mcpram-write-probe-"
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
_FORBIDDEN_ENCODED_PATH_RE = re.compile(r"%(2e|2f|5c|00)", re.IGNORECASE)


@dataclass(frozen=True)
class SasLogonEndpoints:
    """Resolved SASLogon endpoints and authoritative JWT verification metadata.

    ``issuer`` and ``jwks_uri`` are NEVER guessed from ``token_endpoint`` or
    SASLogon path conventions; they must come from an explicit configuration
    value (``SAS_RAM_MCP_TOKEN_ISSUER`` / ``SAS_RAM_MCP_JWKS_URI``) or from a
    verified :class:`OidcDiscoveryMetadata` document.
    """

    origin: str
    authorization_server: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    issuer: str


def is_loopback_host(host: str | None) -> bool:
    """Return True for localhost or loopback IP literals."""
    if not host:
        return False
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_public_base_url(url: str | None) -> str:
    """Validate ``SAS_RAM_MCP_BASE_URL`` strictly for OAuth metadata and callback construction.

    Enforces:
    - absolute ``https://`` URL (``http://`` permitted only for explicit loopback hosts)
    - no userinfo (``user:pass@``), query strings, fragments, backslashes, or control characters
    - valid port (if specified) and unambiguous hostname
    - no path traversal (``..``, ``.`` segments, ``//``, or percent-encoded ``%2e``/``%2f``/``%5c``)
    """
    if not url or not url.strip():
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL is required for Streamable HTTP mode.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ConfigurationError(
            "SAS_RAM_MCP_BASE_URL must not contain whitespace or control characters."
        )
    if "\\" in url:
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL must not contain backslashes.")
    if "?" in url or "#" in url:
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL must not include a query or fragment.")

    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL must be an absolute HTTP(S) URL.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL must not contain userinfo.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL contains a malformed port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL port must be between 1 and 65535.")

    hostname = parsed.hostname
    if not hostname or hostname.endswith(".") or ".." in hostname:
        raise ConfigurationError("SAS_RAM_MCP_BASE_URL must contain a valid hostname.")
    if parsed.scheme != "https" and not is_loopback_host(hostname):
        raise ConfigurationError(
            "SAS_RAM_MCP_BASE_URL must use https:// unless it targets a loopback host."
        )

    path = parsed.path
    if path:
        if "//" in path or _FORBIDDEN_ENCODED_PATH_RE.search(path):
            raise ConfigurationError(
                "SAS_RAM_MCP_BASE_URL path must be normalized without '//' or encoded traversal."
            )
        segments = [seg for seg in path.split("/") if seg]
        if any(seg in {".", ".."} for seg in segments):
            raise ConfigurationError(
                "SAS_RAM_MCP_BASE_URL must not contain path traversal segments."
            )

    return url.rstrip("/")


def _validate_https_url(url: str, *, field_name: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        raise ConfigurationError(f"{field_name} must not be empty.")
    if "?" in cleaned or "#" in cleaned or "\\" in cleaned:
        raise ConfigurationError(f"{field_name} must not include a query, fragment, or backslash.")
    parsed = urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigurationError(f"{field_name} must not contain userinfo.")
    try:
        normalize_https_endpoint(cleaned)
    except ValueError as exc:
        raise ConfigurationError(f"{field_name} must be a valid HTTPS URL.") from exc
    if parsed.hostname:
        try:
            ip = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            ip = None
        if ip is not None and (ip.is_link_local or ip.is_unspecified or ip.is_multicast):
            raise ConfigurationError(
                f"{field_name} must not target link-local, metadata, or unspecified IP addresses."
            )
    return cleaned


def resolve_saslogon_endpoints(
    settings: Settings,
    *,
    discovery: OidcDiscoveryMetadata | None = None,
) -> SasLogonEndpoints:
    """Resolve SASLogon endpoints from explicit config and/or verified OIDC discovery.

    Fail-closed rules:
    - ``issuer`` MUST come from ``SAS_RAM_MCP_TOKEN_ISSUER`` or ``discovery.issuer``
      and is preserved verbatim without trailing-slash normalization or inference from
      ``token_endpoint``.
    - ``jwks_uri`` MUST come from ``SAS_RAM_MCP_JWKS_URI`` or ``discovery.jwks_uri``
      and MUST be a valid HTTPS URL; it is never guessed.
    """
    if not settings.base_url:
        raise ConfigurationError(
            "SAS_RAM_BASE_URL is required to derive the SASLogon authorization server."
        )
    try:
        origin = derive_viya_origin(settings.base_url)
    except LoginError as exc:
        raise ConfigurationError(str(exc)) from exc

    raw_issuer = (
        settings.mcp_token_issuer
        if settings.mcp_token_issuer is not None and settings.mcp_token_issuer.strip()
        else (discovery.issuer if discovery is not None else None)
    )
    if not raw_issuer or not raw_issuer.strip():
        raise ConfigurationError(
            "Authoritative OIDC issuer is required for remote mode: set "
            "SAS_RAM_MCP_TOKEN_ISSUER or supply verified OIDC discovery metadata with "
            "'issuer' (issuer is never derived from token_endpoint)."
        )
    issuer = raw_issuer.strip()

    raw_jwks_uri = (
        settings.mcp_jwks_uri
        if settings.mcp_jwks_uri is not None and settings.mcp_jwks_uri.strip()
        else (discovery.jwks_uri if discovery is not None else None)
    )
    if not raw_jwks_uri or not raw_jwks_uri.strip():
        raise ConfigurationError(
            "Authoritative JWKS URI is required for remote mode: set "
            "SAS_RAM_MCP_JWKS_URI or supply verified OIDC discovery metadata with "
            "'jwks_uri' (JWKS URI is never guessed)."
        )
    jwks_uri = _validate_https_url(raw_jwks_uri, field_name="SAS_RAM_MCP_JWKS_URI")

    logon = f"{origin}{SASLOGON_PREFIX}"
    authorization_endpoint = (
        discovery.authorization_endpoint if discovery is not None else f"{logon}/oauth/authorize"
    )
    token_endpoint = discovery.token_endpoint if discovery is not None else f"{logon}/oauth/token"
    return SasLogonEndpoints(
        origin=origin,
        authorization_server=logon,
        authorization_endpoint=authorization_endpoint,
        token_endpoint=token_endpoint,
        jwks_uri=jwks_uri,
        issuer=issuer,
    )


def _is_numeric_timestamp(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class SasViyaTokenVerifier(TokenVerifier):
    """Validates SAS Viya (SASLogon / UAA) JWT bearer tokens with strict claim checks.

    Accepted SASLogon claim contract:
    - Cryptographic signature, ``RS256`` algorithm restriction, exact ``iss`` match,
      ``exp``, and ``nbf`` are enforced by the inner ``JWTVerifier``.
    - ``exp`` is REQUIRED to be present and numeric (tokens without ``exp`` are rejected).
    - ``nbf``, if present, must be numeric.
    - ``sub`` and ``iss`` are REQUIRED to be non-empty strings.
    - ``client_id`` / ``azp`` validation:
      - If present, ``client_id`` and ``azp`` must each be non-empty strings.
      - If both ``client_id`` and ``azp`` are present, they MUST agree (mismatch rejects).
      - When ``allowed_client_ids`` is configured (non-empty), at least one of
        ``client_id`` or ``azp`` must be present and belong to ``allowed_client_ids``.
      - When ``allowed_client_ids`` is ``None`` (default in ``resource-server`` mode),
        any token passing exact trusted ``iss``, ``RS256`` JWKS signature, ``exp``,
        ``nbf``, and ``sub`` checks is accepted for downstream SAS RAM authorization.
    """

    def __init__(
        self,
        inner: TokenVerifier,
        *,
        allowed_client_ids: Sequence[str] | None = None,
        base_url: str | None = None,
        log_client_identity: bool = False,
    ) -> None:
        super().__init__(base_url=base_url, required_scopes=inner.required_scopes)
        self._inner = inner
        cleaned = tuple(cid.strip() for cid in (allowed_client_ids or ()) if cid.strip())
        self._allowed_client_ids: frozenset[str] | None = frozenset(cleaned) if cleaned else None
        self._log_client_identity = log_client_identity
        # Bounded set of already-logged (client_id, azp) pairs when explicit diagnostic
        # opt-in (SAS_RAM_MCP_LOG_CLIENT_IDENTITY=true) is enabled during onboarding.
        self._observed_clients: set[tuple[str | None, str | None]] = set()
        self._max_observed_clients = 64

    @property
    def client_allowlist_enabled(self) -> bool:
        """Return True when an explicit OAuth client_id/azp allowlist is enforced."""
        return self._allowed_client_ids is not None

    def __repr__(self) -> str:
        return (
            f"SasViyaTokenVerifier(client_allowlist_enabled={self._allowed_client_ids is not None})"
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or not token.strip():
            return None
        access = await self._inner.verify_token(token)
        if access is None:
            return None

        claims = access.claims
        if not isinstance(claims, dict):
            return None

        iss = claims.get("iss")
        if not isinstance(iss, str) or not iss.strip():
            return None

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            return None

        exp = claims.get("exp")
        if not _is_numeric_timestamp(exp):
            return None

        if (
            "nbf" in claims
            and claims["nbf"] is not None
            and not _is_numeric_timestamp(claims["nbf"])
        ):
            return None

        raw_client_id = claims.get("client_id")
        raw_azp = claims.get("azp")
        if raw_client_id is not None and (
            not isinstance(raw_client_id, str) or not raw_client_id.strip()
        ):
            return None
        if raw_azp is not None and (not isinstance(raw_azp, str) or not raw_azp.strip()):
            return None
        if raw_client_id is not None and raw_azp is not None and raw_client_id != raw_azp:
            return None

        if self._allowed_client_ids is not None:
            presented = raw_client_id or raw_azp
            if presented not in self._allowed_client_ids:
                logger.warning("resource-server auth rejected token for non-allowlisted client")
                return None
        elif self._log_client_identity:
            observed = (raw_client_id, raw_azp)
            if (
                observed not in self._observed_clients
                and len(self._observed_clients) < self._max_observed_clients
            ):
                self._observed_clients.add(observed)
                logger.info(
                    "resource-server diagnostic observed verified client (client_id=%r, azp=%r)",
                    raw_client_id,
                    raw_azp,
                )

        return access


def build_token_verifier(
    settings: Settings,
    *,
    inner: TokenVerifier | None = None,
    discovery: OidcDiscoveryMetadata | None = None,
    allowed_client_ids: Sequence[str] | None = None,
    log_client_identity: bool = False,
) -> SasViyaTokenVerifier:
    """Build the SASLogon JWT verifier (RS256 JWKS signature, exact issuer, exp/nbf, claims)."""
    endpoints = resolve_saslogon_endpoints(settings, discovery=discovery)
    verifier = inner or JWTVerifier(
        jwks_uri=endpoints.jwks_uri,
        issuer=endpoints.issuer,
        algorithm=ALLOWED_JWT_ALGORITHM,
        ssrf_safe=True,
    )
    return SasViyaTokenVerifier(
        verifier,
        allowed_client_ids=allowed_client_ids,
        log_client_identity=log_client_identity,
    )


def _derive_resource_base_url(public_url: str, mcp_http_path: str) -> str | None:
    """Avoid doubling ``mcp_http_path`` in RFC 9728 ``resource`` when ``public_url`` includes it.

    When ``SAS_RAM_MCP_BASE_URL`` is the complete public MCP resource URL (e.g.
    ``https://example.sas.com/mcp``) and ``SAS_RAM_MCP_HTTP_PATH`` is ``/mcp``,
    FastMCP's ``_get_resource_url("/mcp")`` would otherwise concatenate ``/mcp``
    twice (``https://example.sas.com/mcp/mcp``). Passing the stripped prefix as
    ``resource_base_url`` preserves callback ``<public_url>/auth/callback`` while
    keeping ``resource`` equal to ``<public_url>`` and RFC 9728 metadata at
    ``/.well-known/oauth-protected-resource/mcp``.
    """
    if mcp_http_path and mcp_http_path != "/":
        parsed = urlsplit(public_url)
        if parsed.path.rstrip("/") == mcp_http_path or parsed.path.rstrip("/").endswith(
            mcp_http_path
        ):
            stripped = public_url[: -len(mcp_http_path)].rstrip("/")
            if stripped:
                return stripped
    return None


def verify_oauth_proxy_state_home(
    *,
    effective_home: Path | None = None,
    expected_root: Path = DEFAULT_OAUTH_STATE_ROOT,
) -> Path:
    """Verify the FastMCP OAuthProxy persistent state directory fail-closed.

    Checks that the configured expected root and effective FastMCP home exist,
    are directories (not symlinks escaping the configured root), are writable,
    and support create + fsync + unlink of a temporary probe file. Never logs
    or includes filesystem contents, OAuth state, tokens, or secrets in errors.
    """
    home_path = Path(fastmcp.settings.home) if effective_home is None else Path(effective_home)
    root_path = Path(expected_root)

    if root_path.is_symlink():
        raise ConfigurationError("OAuth proxy persistent state root must not be a symbolic link.")
    try:
        resolved_root = root_path.resolve(strict=True)
    except OSError as exc:
        raise ConfigurationError("OAuth proxy persistent state directory does not exist.") from exc
    if not resolved_root.is_dir():
        raise ConfigurationError("OAuth proxy persistent state path is not a directory.")

    try:
        resolved_home = home_path.resolve(strict=True)
    except OSError as exc:
        raise ConfigurationError("OAuth proxy persistent state directory does not exist.") from exc
    if not resolved_home.is_dir():
        raise ConfigurationError("OAuth proxy persistent state path is not a directory.")

    if resolved_home != resolved_root and not resolved_home.is_relative_to(resolved_root):
        raise ConfigurationError(
            "OAuth proxy persistent state path resolves outside the configured persistent root."
        )

    if not os.access(resolved_home, os.R_OK | os.W_OK | os.X_OK):
        raise ConfigurationError("OAuth proxy persistent state directory is not writable.")

    probe_fd: int | None = None
    probe_path: Path | None = None
    try:
        probe_fd, probe_name = tempfile.mkstemp(
            prefix=_STATE_PROBE_PREFIX,
            dir=str(resolved_home),
        )
        probe_path = Path(probe_name)
        os.write(probe_fd, b"ok")
        os.fsync(probe_fd)
        os.close(probe_fd)
        probe_fd = None
    except OSError as exc:
        raise ConfigurationError(
            "OAuth proxy persistent state directory failed write/fsync probe."
        ) from exc
    finally:
        if probe_fd is not None:
            with contextlib.suppress(OSError):
                os.close(probe_fd)
        if probe_path is not None:
            try:
                probe_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise ConfigurationError(
                    "OAuth proxy persistent state directory failed probe cleanup."
                ) from exc

    return resolved_home


def _check_oauth_proxy_persistent_home_if_configured() -> None:
    """Enforce persistent state verification in oauth-proxy mode when configured.

    Triggered whenever ``FASTMCP_HOME`` is set in the process environment (such
    as ``FASTMCP_HOME=/var/lib/sas-ram-mcp`` in the Kubernetes ``oauth-proxy``
    overlay) or when ``fastmcp.settings.home`` targets the persistent root
    ``/var/lib/sas-ram-mcp``. Never called in ``stdio`` or ``resource-server``
    modes.
    """
    env_home = os.environ.get(FASTMCP_HOME_ENV_VAR)
    effective_home = Path(fastmcp.settings.home)
    if env_home is not None:
        cleaned = env_home.strip()
        if not cleaned:
            raise ConfigurationError(
                "OAuth proxy persistent state root is not configured (FASTMCP_HOME is empty)."
            )
        verify_oauth_proxy_state_home(
            effective_home=effective_home,
            expected_root=Path(cleaned),
        )
        return
    if effective_home == DEFAULT_OAUTH_STATE_ROOT:
        verify_oauth_proxy_state_home(
            effective_home=effective_home,
            expected_root=DEFAULT_OAUTH_STATE_ROOT,
        )


def build_remote_auth(
    settings: Settings,
    *,
    inner_verifier: TokenVerifier | None = None,
    discovery: OidcDiscoveryMetadata | None = None,
) -> AuthProvider:
    """Build the fail-closed remote auth provider for Streamable HTTP mode.

    Raises :class:`ConfigurationError` before accepting traffic whenever required
    remote verification settings (``SAS_RAM_BASE_URL``, ``SAS_RAM_MCP_BASE_URL``,
    authoritative ``issuer`` and ``jwks_uri``, and ``SAS_RAM_MCP_JWT_SIGNING_KEY``
    in ``oauth-proxy`` mode) are missing or invalid.
    """
    public_url = validate_public_base_url(settings.mcp_base_url)
    resource_base_url = _derive_resource_base_url(public_url, settings.mcp_http_path)
    endpoints = resolve_saslogon_endpoints(settings, discovery=discovery)
    if settings.mcp_log_auth_diagnostics:
        logger.warning(
            "SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS is enabled for bounded upstream-401 "
            "troubleshooting. Disable it (false) immediately after evidence capture."
        )

    if settings.mcp_auth_mode == "resource-server":
        allowed_clients = settings.allowed_client_ids_tuple()
        if allowed_clients is None:
            logger.warning(
                "resource-server auth is running in issuer-trust compatibility mode "
                "(SAS_RAM_MCP_ALLOWED_CLIENT_IDS is unset). Configure an explicit "
                "client allowlist after verifying target MCP client IDs."
            )
        else:
            logger.info(
                "resource-server auth initialized with explicit client allowlist (count=%d)",
                len(allowed_clients),
            )
        if settings.mcp_log_client_identity:
            logger.warning(
                "SAS_RAM_MCP_LOG_CLIENT_IDENTITY is enabled for bounded onboarding diagnostics. "
                "Disable it (false) once verified client IDs are configured."
            )
        resource_verifier = build_token_verifier(
            settings,
            inner=inner_verifier,
            discovery=discovery,
            allowed_client_ids=allowed_clients,
            log_client_identity=settings.mcp_log_client_identity,
        )
        return RemoteAuthProvider(
            token_verifier=resource_verifier,
            authorization_servers=[AnyHttpUrl(endpoints.authorization_server)],
            base_url=public_url,
            resource_base_url=resource_base_url,
            resource_name="SAS RAM MCP Server",
        )

    signing_key = settings.mcp_jwt_signing_key
    if signing_key is None or len(signing_key.get_secret_value()) < 32:
        raise ConfigurationError(
            "SAS_RAM_MCP_JWT_SIGNING_KEY (at least 32 characters) is required for oauth-proxy mode."
        )
    _check_oauth_proxy_persistent_home_if_configured()
    proxy_verifier = build_token_verifier(
        settings,
        inner=inner_verifier,
        discovery=discovery,
        allowed_client_ids=(
            None if settings.mcp_allow_raw_bearer else (settings.mcp_oauth_client_id,)
        ),
    )
    token_auth_method = settings.mcp_oauth_token_auth_method
    client_registration_ttl_seconds = validate_client_registration_ttl_seconds(
        settings.mcp_client_registration_ttl_seconds
    )
    # Public client contract: never send a non-empty SASLogon client_secret.
    # For 'client_secret_basic' public-client compatibility, pass an empty string ""
    # (not None, which would otherwise format as literal "None" in Basic auth).
    upstream_secret: str | None = "" if token_auth_method == "client_secret_basic" else None
    proxy = OAuthProxy(
        upstream_authorization_endpoint=endpoints.authorization_endpoint,
        upstream_token_endpoint=endpoints.token_endpoint,
        upstream_client_id=settings.mcp_oauth_client_id,
        upstream_client_secret=upstream_secret,
        token_verifier=proxy_verifier,
        base_url=public_url,
        resource_base_url=resource_base_url,
        redirect_path=OAUTH_CALLBACK_PATH,
        forward_pkce=True,
        forward_resource=False,
        valid_scopes=["openid"],
        extra_authorize_params={"scope": "openid"},
        jwt_signing_key=signing_key.get_secret_value(),
        token_endpoint_auth_method=token_auth_method,
        client_registration_ttl_seconds=client_registration_ttl_seconds,
    )
    if settings.mcp_allow_raw_bearer:
        raw_verifier = build_token_verifier(
            settings,
            inner=inner_verifier,
            discovery=discovery,
            allowed_client_ids=settings.allowed_client_ids_tuple(),
        )
        return MultiAuth(server=proxy, verifiers=[raw_verifier])
    return proxy
