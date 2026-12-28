"""Interactive local login helper using verified SASLogon OAuth 2.0 discovery & PKCE."""

from __future__ import annotations

import base64
import contextlib
import getpass
import hashlib
import hmac
import json
import logging
import os
import secrets
import stat
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.credentials import (
    extract_display_host,
    normalize_https_endpoint,
)
from sas_ram_mcp.errors import LoginError

logger = logging.getLogger(__name__)

DEFAULT_OAUTH_CLIENT_ID = "sas.cli"
OIDC_DISCOVERY_PATH = "/SASLogon/.well-known/openid-configuration"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _default_mcpram_cache_path() -> Path:
    return Path.home() / ".sas-ram-mcp" / "credentials.json"


@dataclass(frozen=True)
class PkcePair:
    """RFC 7636 S256 PKCE verifier/challenge pair; ``__repr__`` hides the verifier."""

    code_verifier: SecretStr
    code_challenge: str
    code_challenge_method: str = "S256"

    def __repr__(self) -> str:
        return (
            f"PkcePair(code_challenge_method={self.code_challenge_method!r}, "
            f"code_challenge_present={bool(self.code_challenge)})"
        )


def generate_pkce_pair() -> PkcePair:
    """Generate a cryptographically random RFC 7636 S256 PKCE pair."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PkcePair(
        code_verifier=SecretStr(verifier),
        code_challenge=challenge,
        code_challenge_method="S256",
    )


def generate_state() -> str:
    """Generate a cryptographically random OAuth state token."""
    return secrets.token_urlsafe(32)


def validate_state(expected: str, received: str | None) -> None:
    """Validate an OAuth state value using constant-time comparison."""
    if not received or not hmac.compare_digest(expected, received):
        raise LoginError("OAuth state mismatch; aborting login.")


class OidcDiscoveryMetadata(BaseModel):
    """Subset of SASLogon OpenID Connect discovery metadata required for login and verification."""

    model_config = ConfigDict(extra="ignore")

    issuer: str | None = None
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str | None = None
    response_types_supported: list[str] = Field(default_factory=list)
    code_challenge_methods_supported: list[str] = Field(default_factory=list)
    token_endpoint_auth_methods_supported: list[str] = Field(default_factory=list)


class TokenExchangeResult(BaseModel):
    """Validated OAuth token response from SASLogon; ``__repr__`` hides secrets."""

    model_config = ConfigDict(extra="ignore")

    access_token: SecretStr
    token_type: str
    expires_in: int | None = None
    refresh_token: SecretStr | None = None

    def __repr__(self) -> str:
        return (
            f"TokenExchangeResult(token_type={self.token_type!r}, "
            f"expires_in={self.expires_in!r}, "
            f"has_refresh_token={self.refresh_token is not None})"
        )


@dataclass(frozen=True)
class LoginOutcome:
    """Safe summary returned after a successful interactive login."""

    endpoint: str
    cache_path: Path
    expires_at: datetime | None
    client_id: str
    pkce_used: bool


def derive_viya_origin(url: str) -> str:
    """Normalize a Viya or SAS RAM URL to its HTTPS origin (``https://host[:port]``)."""
    try:
        norm = normalize_https_endpoint(url)
    except ValueError as exc:
        raise LoginError(f"Invalid target endpoint URL: {exc}") from exc
    if norm.port == 443:
        return f"https://{norm.host}"
    return f"https://{norm.host}:{norm.port}"


def discover_saslogon(
    endpoint: str,
    *,
    settings: Settings,
    http_client: httpx.Client | None = None,
) -> OidcDiscoveryMetadata:
    """Fetch and validate SASLogon OIDC discovery metadata over verified TLS."""
    origin = derive_viya_origin(endpoint)
    discovery_url = f"{origin}{OIDC_DISCOVERY_PATH}"

    owns_client = http_client is None
    client = http_client or httpx.Client(
        verify=settings.ssl_verify_target(),
        timeout=settings.request_timeout,
        follow_redirects=False,
    )
    try:
        try:
            response = client.get(discovery_url, headers={"Accept": "application/json"})
        except httpx.TimeoutException as exc:
            raise LoginError("Timed out querying SASLogon OIDC discovery metadata.") from exc
        except httpx.TransportError as exc:
            raise LoginError(
                "Network or TLS error querying SASLogon OIDC discovery metadata."
            ) from exc

        if response.status_code != 200:
            raise LoginError(f"SASLogon OIDC discovery failed with HTTP {response.status_code}.")

        try:
            raw = response.json()
        except ValueError as exc:
            raise LoginError("SASLogon OIDC discovery returned invalid JSON.") from exc

        if not isinstance(raw, dict):
            raise LoginError("SASLogon OIDC discovery response must be a JSON object.")

        try:
            meta = OidcDiscoveryMetadata.model_validate(raw)
        except ValidationError as exc:
            raise LoginError(
                "SASLogon OIDC discovery metadata is missing required endpoints."
            ) from exc

        endpoints_to_check: list[tuple[str, str]] = [
            ("authorization_endpoint", meta.authorization_endpoint),
            ("token_endpoint", meta.token_endpoint),
        ]
        if meta.jwks_uri is not None:
            endpoints_to_check.append(("jwks_uri", meta.jwks_uri))
        for ep_name, ep_url in endpoints_to_check:
            try:
                normalize_https_endpoint(ep_url)
            except ValueError as exc:
                raise LoginError(f"SASLogon discovery {ep_name} is not a valid HTTPS URL.") from exc

        if "code" not in meta.response_types_supported:
            raise LoginError(
                "SASLogon does not advertise support for OAuth authorization code flow "
                "(response_type=code)."
            )
        return meta
    finally:
        if owns_client:
            client.close()


def build_authorization_url(
    metadata: OidcDiscoveryMetadata,
    *,
    client_id: str = DEFAULT_OAUTH_CLIENT_ID,
    pkce: PkcePair | None = None,
    state: str | None = None,
) -> str:
    """Construct the SASLogon authorization URL (contains no secrets)."""
    if not client_id.strip():
        raise LoginError("OAuth client_id must not be empty.")
    params: dict[str, str] = {
        "client_id": client_id.strip(),
        "response_type": "code",
    }
    if pkce is not None:
        params["code_challenge"] = pkce.code_challenge
        params["code_challenge_method"] = pkce.code_challenge_method
    if state is not None:
        params["state"] = state
    return f"{metadata.authorization_endpoint}?{urlencode(params)}"


def _map_token_error(status_code: int, raw_body: Any) -> LoginError:
    oauth_error: str | None = None
    if isinstance(raw_body, dict):
        raw_err = raw_body.get("error")
        if isinstance(raw_err, str):
            oauth_error = raw_err.strip().lower()

    if oauth_error in {"invalid_client", "unauthorized_client"}:
        return LoginError(
            f"SASLogon rejected the OAuth client (HTTP {status_code}, error={oauth_error}). "
            "Verify that the requested public client is registered in SAS Viya."
        )
    if oauth_error == "access_denied":
        return LoginError(f"Authorization was denied by the user or SASLogon (HTTP {status_code}).")
    if oauth_error == "invalid_grant":
        return LoginError(
            f"Authorization code was invalid, expired, or already used (HTTP {status_code})."
        )
    if oauth_error == "invalid_request":
        return LoginError(
            f"SASLogon rejected the token request parameters (HTTP {status_code}, "
            "error=invalid_request; check redirect_uri or PKCE parameters)."
        )
    return LoginError(f"SASLogon token exchange failed with HTTP {status_code}.")


def exchange_authorization_code(
    metadata: OidcDiscoveryMetadata,
    *,
    code: str,
    settings: Settings,
    client_id: str = DEFAULT_OAUTH_CLIENT_ID,
    pkce: PkcePair | None = None,
    http_client: httpx.Client | None = None,
) -> TokenExchangeResult:
    """Exchange a single-use authorization code at SASLogon's token endpoint."""
    cleaned_code = code.strip()
    if not cleaned_code:
        raise LoginError("Authorization code must not be empty.")

    basic_token = base64.b64encode(f"{client_id.strip()}:".encode()).decode("ascii")
    form_data: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": cleaned_code,
    }
    if pkce is not None:
        form_data["code_verifier"] = pkce.code_verifier.get_secret_value()

    owns_client = http_client is None
    client = http_client or httpx.Client(
        verify=settings.ssl_verify_target(),
        timeout=settings.request_timeout,
        follow_redirects=False,
    )
    try:
        try:
            response = client.post(
                metadata.token_endpoint,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Authorization": f"Basic {basic_token}",
                },
                data=form_data,
            )
        except httpx.TimeoutException as exc:
            raise LoginError("Timed out exchanging authorization code with SASLogon.") from exc
        except httpx.TransportError as exc:
            raise LoginError(
                "Network or TLS error exchanging authorization code with SASLogon."
            ) from exc

        try:
            raw = response.json()
        except ValueError:
            raw = None

        if response.status_code != 200:
            raise _map_token_error(response.status_code, raw)

        if not isinstance(raw, dict):
            raise LoginError("SASLogon token endpoint returned a malformed JSON response.")

        try:
            token_result = TokenExchangeResult.model_validate(raw)
        except ValidationError as exc:
            raise LoginError(
                "SASLogon token response is missing required access_token or token_type fields."
            ) from exc

        if not token_result.access_token.get_secret_value().strip():
            raise LoginError("SASLogon returned an empty access_token.")

        if token_result.token_type.strip().lower() != "bearer":
            raise LoginError(
                f"Unsupported OAuth token_type returned by SASLogon: {token_result.token_type!r}."
            )
        return token_result
    finally:
        if owns_client:
            client.close()


def write_mcpram_cache_atomic(
    cache_path: Path,
    *,
    endpoint: str,
    access_token: SecretStr,
    expires_at: datetime | None,
) -> Path:
    """Atomically write the version 1 MCPRAM credential cache with ``0600`` permissions."""
    origin = derive_viya_origin(endpoint)
    token_value = access_token.get_secret_value().strip()
    if not token_value:
        raise LoginError("Cannot write an empty access token to credential cache.")

    parent = cache_path.parent
    try:
        if parent.exists():
            parent_st = parent.lstat()
            if stat.S_ISLNK(parent_st.st_mode):
                raise LoginError("Refusing to write credentials into a symlinked directory.")
            if not stat.S_ISDIR(parent_st.st_mode):
                raise LoginError("Credential cache parent path is not a directory.")
        else:
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            if os.name == "posix":
                parent.chmod(0o700)
    except LoginError:
        raise
    except OSError as exc:
        raise LoginError(
            f"Unable to prepare credential cache directory: {type(exc).__name__}."
        ) from exc

    try:
        existing_st = cache_path.lstat()
    except FileNotFoundError:
        existing_st = None
    except OSError as exc:
        raise LoginError(
            f"Unable to inspect existing credential cache path: {type(exc).__name__}."
        ) from exc

    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode):
            raise LoginError("Refusing to overwrite a symlinked credential cache file.")
        if not stat.S_ISREG(existing_st.st_mode):
            raise LoginError("Credential cache target exists and is not a regular file.")

    payload: dict[str, Any] = {
        "version": 1,
        "endpoint": origin,
        "access_token": token_value,
        "token_type": "Bearer",
        "expires_at": (
            expires_at.astimezone(UTC).isoformat().replace("+00:00", "Z")
            if expires_at is not None
            else None
        ),
    }
    encoded = (json.dumps(payload, indent=2) + "\n").encode("utf-8")

    tmp_path = parent / f".credentials.{secrets.token_hex(8)}.tmp"
    fd: int | None = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp_path, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            tmp_path.chmod(0o600)
        os.replace(tmp_path, cache_path)
        if os.name == "posix":
            cache_path.chmod(0o600)
    except OSError as exc:
        raise LoginError(
            f"Failed to write credential cache securely: {type(exc).__name__}."
        ) from exc
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()

    return cache_path


def delete_mcpram_cache(cache_path: Path | None = None) -> tuple[bool, str]:
    """Safely delete only the MCPRAM credential cache file (never ``~/.sas``)."""
    target = cache_path if cache_path is not None else _default_mcpram_cache_path()
    if target.parent.name == ".sas":
        raise LoginError("Refusing to delete SAS Viya CLI credentials.")
    if target.name != "credentials.json":
        raise LoginError("Refusing to delete unexpected file name; expected 'credentials.json'.")

    try:
        st = target.lstat()
    except FileNotFoundError:
        return False, f"No MCPRAM credential cache found at {target}."
    except OSError as exc:
        raise LoginError(f"Unable to inspect credential cache file: {type(exc).__name__}.") from exc

    if stat.S_ISLNK(st.st_mode):
        raise LoginError("Refusing to delete a symlinked credential cache file.")
    if not stat.S_ISREG(st.st_mode):
        raise LoginError("Refusing to delete a non-regular credential cache target.")

    try:
        target.unlink()
    except OSError as exc:
        raise LoginError(
            f"Failed to delete MCPRAM credential cache: {type(exc).__name__}."
        ) from exc
    return True, f"Removed MCPRAM credential cache: {target}"


def run_interactive_login(
    *,
    settings: Settings,
    endpoint: str | None = None,
    client_id: str = DEFAULT_OAUTH_CLIENT_ID,
    open_browser: bool = True,
    http_client: httpx.Client | None = None,
    browser_opener: Callable[[str], bool] = webbrowser.open,
    code_reader: Callable[[str], str] = getpass.getpass,
    output: Callable[[str], None] = print,
    now_fn: Callable[[], datetime] = _utc_now,
) -> LoginOutcome:
    """Run interactive SASLogon authorization-code login and store MCPRAM cache."""
    raw_endpoint = endpoint or settings.base_url
    if not raw_endpoint:
        raise LoginError(
            "Target SAS Viya endpoint is required. Pass --endpoint https://<viya-host> "
            "or set SAS_RAM_BASE_URL."
        )

    origin = derive_viya_origin(raw_endpoint)
    metadata = discover_saslogon(origin, settings=settings, http_client=http_client)
    use_pkce = "S256" in metadata.code_challenge_methods_supported
    pkce = generate_pkce_pair() if use_pkce else None
    auth_url = build_authorization_url(metadata, client_id=client_id, pkce=pkce)

    output("SAS RAM MCP Login")
    output(f"  Target : {extract_display_host(origin) or origin}")
    output(f"  Client : {client_id} (public, PKCE={'S256' if use_pkce else 'none'})")

    opened = False
    if open_browser:
        try:
            opened = bool(browser_opener(auth_url))
        except Exception:
            opened = False

    if opened:
        output("Opening browser for SAS Viya authentication...")
    else:
        output("Open this URL in your browser (including Windows browser from WSL):")
    output(f"  {auth_url}")
    output("After signing in to SAS Viya, copy the authorization code shown on the page.")

    try:
        auth_code = code_reader("Paste authorization code (input hidden): ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise LoginError("Login cancelled before authorization code was provided.") from exc

    token_result = exchange_authorization_code(
        metadata,
        code=auth_code,
        settings=settings,
        client_id=client_id,
        pkce=pkce,
        http_client=http_client,
    )

    expires_at: datetime | None = None
    if token_result.expires_in is not None and token_result.expires_in > 0:
        expires_at = now_fn() + timedelta(seconds=token_result.expires_in)

    target_cache = settings.mcpram_credentials_file or _default_mcpram_cache_path()
    written_path = write_mcpram_cache_atomic(
        target_cache,
        endpoint=origin,
        access_token=token_result.access_token,
        expires_at=expires_at,
    )

    logger.debug("Stored MCPRAM credentials for %s", origin)
    output("Authenticated successfully.")
    output(f"  Credentials stored securely: {written_path}")
    if expires_at is not None:
        output(f"  Expires (UTC): {expires_at.astimezone(UTC).isoformat().replace('+00:00', 'Z')}")
    output("  Verify with  : sas-ram-mcp auth status")

    return LoginOutcome(
        endpoint=origin,
        cache_path=written_path,
        expires_at=expires_at,
        client_id=client_id,
        pkce_used=use_pkce,
    )
