"""Local credential discovery, validation, and provider chain for stdio mode."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

DEFAULT_EXPIRY_SKEW_SECONDS = 60

ProviderState = Literal[
    "configured",
    "missing",
    "present",
    "invalid",
    "expired",
    "unsupported",
    "endpoint_mismatch",
    "unsafe_permissions",
    "unsafe_symlink",
]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _default_mcpram_cache_path() -> Path:
    return Path.home() / ".sas-ram-mcp" / "credentials.json"


def _default_sas_cli_cache_path() -> Path:
    return Path.home() / ".sas" / "credentials.json"


def _parse_utc_timestamp(raw: str | datetime, field_name: str) -> datetime:
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            raise ValueError(f"{field_name} must not be empty.")
        parsed = datetime.fromisoformat(cleaned)
    elif isinstance(raw, datetime):
        parsed = raw
    else:
        raise ValueError(f"{field_name} must be an ISO-8601 timestamp string.")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must include a timezone offset or 'Z'.")
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class NormalizedEndpoint:
    """Normalized HTTPS endpoint identity for host/port matching."""

    scheme: str
    host: str
    port: int


def normalize_https_endpoint(url: str) -> NormalizedEndpoint:
    """Validate and normalize an HTTPS endpoint URL for host matching."""
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError("Endpoint URL must not be empty.")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise ValueError("Only HTTPS endpoints are accepted for cached credentials.")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Endpoint URL is missing a valid hostname.")
    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise ValueError("Endpoint URL contains an invalid port.") from exc
    return NormalizedEndpoint(scheme=scheme, host=hostname.lower(), port=port)


def extract_display_host(url: str | None) -> str | None:
    """Extract a safe scheme/host[:port] display string from a URL, or None."""
    if not url or not url.strip():
        return None
    parsed = urlsplit(url.strip())
    if not parsed.scheme or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname.lower()
    if port is None or (parsed.scheme.lower() == "https" and port == 443):
        return f"{parsed.scheme.lower()}://{host}"
    return f"{parsed.scheme.lower()}://{host}:{port}"


def check_endpoint_compatibility(
    *,
    credential_endpoint: str | None,
    base_url: str | None,
) -> tuple[bool | None, str]:
    """Compare a cached credential endpoint against ``SAS_RAM_BASE_URL``.

    Returns ``(compatible, reason)`` where ``compatible`` is:
    - ``True``: matched or no endpoint constraint on credential
    - ``False``: mismatch or non-HTTPS endpoint
    - ``None``: credential has an endpoint, but ``base_url`` is unset
    """
    if credential_endpoint is None:
        return True, "Credential does not restrict endpoint."

    try:
        cred_norm = normalize_https_endpoint(credential_endpoint)
    except ValueError as exc:
        return False, str(exc)

    if not base_url or not base_url.strip():
        return None, "SAS_RAM_BASE_URL is not configured; endpoint compatibility unchecked."

    try:
        target_norm = normalize_https_endpoint(base_url)
    except ValueError as exc:
        return False, f"Configured SAS_RAM_BASE_URL is invalid for HTTPS matching: {exc}"

    if cred_norm != target_norm:
        return (
            False,
            f"Credential endpoint '{cred_norm.host}:{cred_norm.port}' does not match "
            f"configured target '{target_norm.host}:{target_norm.port}'.",
        )
    return True, "Credential endpoint matches configured SAS RAM host."


class McpRamCacheDocument(BaseModel):
    """Versioned schema for ``~/.sas-ram-mcp/credentials.json``."""

    model_config = ConfigDict(extra="forbid")

    version: int
    access_token: SecretStr
    token_type: str = "Bearer"
    endpoint: str | None = None
    expires_at: datetime | None = None

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: int) -> int:
        if isinstance(value, bool) or value != 1:
            raise ValueError(f"Unsupported MCPRAM cache schema version: {value!r}.")
        return value

    @field_validator("access_token")
    @classmethod
    def _validate_token(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("access_token must not be empty or whitespace.")
        return value

    @field_validator("token_type")
    @classmethod
    def _validate_token_type(cls, value: str) -> str:
        if value.strip().lower() != "bearer":
            raise ValueError("Only Bearer token_type is supported.")
        return "Bearer"

    @field_validator("endpoint")
    @classmethod
    def _validate_endpoint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            raise ValueError("endpoint must not be empty when provided.")
        normalize_https_endpoint(value)
        return value.strip().rstrip("/")

    @field_validator("expires_at", mode="before")
    @classmethod
    def _validate_expires_at(cls, value: object) -> datetime | None:
        if value is None:
            return None
        if isinstance(value, (str, datetime)):
            return _parse_utc_timestamp(value, "expires_at")
        raise ValueError("expires_at must be an ISO-8601 timestamp string.")


class SasCliProfileCredentials(BaseModel):
    """Verified SAS Viya CLI profile entry inside ``~/.sas/credentials.json``."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    access_token: SecretStr = Field(alias="access-token")
    expiry: datetime | None = None
    refresh_token: SecretStr | None = Field(default=None, alias="refresh-token")

    @field_validator("access_token")
    @classmethod
    def _validate_access_token(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("SAS CLI profile access-token must not be empty.")
        return value

    @field_validator("expiry", mode="before")
    @classmethod
    def _validate_expiry(cls, value: object) -> datetime | None:
        if value is None:
            return None
        if isinstance(value, (str, datetime)):
            return _parse_utc_timestamp(value, "expiry")
        raise ValueError("expiry must be an ISO-8601 timestamp string.")


@dataclass(frozen=True)
class CredentialRecord:
    """Resolved access token metadata; ``__repr__`` never exposes token values."""

    access_token: SecretStr
    provider_name: str
    token_type: str = "Bearer"
    endpoint: str | None = None
    expires_at: datetime | None = None
    profile: str | None = None

    def __repr__(self) -> str:
        return (
            f"CredentialRecord(provider_name={self.provider_name!r}, "
            f"token_type={self.token_type!r}, "
            f"endpoint={extract_display_host(self.endpoint)!r}, "
            f"expires_at={self.expires_at.isoformat() if self.expires_at else None!r}, "
            f"profile={self.profile!r})"
        )


@dataclass(frozen=True)
class ProviderDiagnostic:
    """Safe, non-secret diagnostic snapshot for a credential provider."""

    provider_name: str
    state: ProviderState
    detail: str
    source_path: str | None = None
    endpoint_host: str | None = None
    endpoint_compatible: bool | None = None
    expires_at: datetime | None = None
    profile: str | None = None


@dataclass(frozen=True)
class CredentialResolution:
    """Outcome from a single ``CredentialProvider`` lookup."""

    credential: CredentialRecord | None
    diagnostic: ProviderDiagnostic


@dataclass(frozen=True)
class ChainedCredentialResult:
    """Aggregated outcome from ``ChainedCredentialProvider``."""

    credential: CredentialRecord | None
    selected_provider: str | None
    diagnostics: tuple[ProviderDiagnostic, ...] = field(default_factory=tuple)


class CredentialProvider(Protocol):
    """Protocol for local stdio credential providers."""

    @property
    def name(self) -> str:
        """Stable identifier for this credential provider."""
        ...

    def resolve(self, *, base_url: str | None = None) -> CredentialResolution:
        """Resolve credentials and return a safe diagnostic."""
        ...


def _inspect_regular_private_file(path: Path) -> tuple[ProviderState | None, str | None]:
    """Validate that ``path`` exists, is not a symlink, and is owner-only on POSIX."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return "missing", "Credential file does not exist."
    except OSError as exc:
        return "invalid", f"Unable to stat credential file: {type(exc).__name__}."

    if stat.S_ISLNK(st.st_mode):
        return "unsafe_symlink", "Refusing symlinked credential file."
    if not stat.S_ISREG(st.st_mode):
        return "invalid", "Credential path is not a regular file."

    if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        return (
            "unsafe_permissions",
            "Credential file permissions are too permissive; expected owner-only (0600 or 0400).",
        )
    return None, None


def _is_expired(expires_at: datetime | None, *, now: datetime, skew_seconds: int) -> bool:
    if expires_at is None:
        return False
    return expires_at <= now + timedelta(seconds=skew_seconds)


class EnvironmentCredentialProvider:
    """Highest-precedence provider reading an explicit runtime token."""

    def __init__(self, explicit_token: SecretStr | None = None) -> None:
        self._explicit_token = explicit_token

    @property
    def name(self) -> str:
        return "environment"

    def __repr__(self) -> str:
        configured = self._read_token() is not None
        return f"EnvironmentCredentialProvider(configured={configured})"

    def _read_token(self) -> SecretStr | None:
        candidate = self._explicit_token
        if candidate is None:
            env_val = os.environ.get("SAS_RAM_ACCESS_TOKEN")
            if env_val is not None:
                candidate = SecretStr(env_val)
        if candidate is None:
            return None
        cleaned = candidate.get_secret_value().strip()
        if not cleaned:
            return None
        return SecretStr(cleaned)

    def resolve(self, *, base_url: str | None = None) -> CredentialResolution:
        _ = base_url
        token = self._read_token()
        if token is None:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="missing",
                    detail="SAS_RAM_ACCESS_TOKEN is not configured.",
                ),
            )
        record = CredentialRecord(
            access_token=token,
            provider_name=self.name,
            token_type="Bearer",
        )
        return CredentialResolution(
            credential=record,
            diagnostic=ProviderDiagnostic(
                provider_name=self.name,
                state="configured",
                detail="Using explicit SAS_RAM_ACCESS_TOKEN from runtime environment.",
            ),
        )


class McpRamCacheCredentialProvider:
    """Credential provider for ``~/.sas-ram-mcp/credentials.json`` (schema version 1)."""

    def __init__(
        self,
        cache_path: Path | None = None,
        *,
        expiry_skew_seconds: int = DEFAULT_EXPIRY_SKEW_SECONDS,
        now_fn: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._cache_path = cache_path
        self._expiry_skew_seconds = expiry_skew_seconds
        self._now_fn = now_fn

    @property
    def name(self) -> str:
        return "mcpram_cache"

    @property
    def cache_path(self) -> Path:
        return self._cache_path if self._cache_path is not None else _default_mcpram_cache_path()

    def __repr__(self) -> str:
        return f"McpRamCacheCredentialProvider(cache_path={str(self.cache_path)!r})"

    def resolve(self, *, base_url: str | None = None) -> CredentialResolution:
        path = self.cache_path
        path_str = str(path)
        file_err_state, file_err_msg = _inspect_regular_private_file(path)
        if file_err_state is not None:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state=file_err_state,
                    detail=file_err_msg or "Invalid credential file.",
                    source_path=path_str,
                ),
            )

        try:
            raw_data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="invalid",
                    detail="MCPRAM credential cache is unreadable or contains malformed JSON.",
                    source_path=path_str,
                ),
            )

        if not isinstance(raw_data, dict):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="unsupported",
                    detail="MCPRAM credential cache root must be a JSON object.",
                    source_path=path_str,
                ),
            )

        version_val = raw_data.get("version")
        if version_val is not None and (isinstance(version_val, bool) or version_val != 1):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="unsupported",
                    detail=f"Unsupported MCPRAM credential cache version: {version_val!r}.",
                    source_path=path_str,
                ),
            )

        try:
            doc = McpRamCacheDocument.model_validate(raw_data)
        except ValidationError as exc:
            first_loc = ".".join(str(p) for p in exc.errors()[0].get("loc", ())) or "schema"
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="invalid",
                    detail=f"Invalid MCPRAM credential cache field '{first_loc}'.",
                    source_path=path_str,
                ),
            )

        endpoint_host = extract_display_host(doc.endpoint)
        compatible, compat_reason = check_endpoint_compatibility(
            credential_endpoint=doc.endpoint,
            base_url=base_url,
        )
        if compatible is False:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="endpoint_mismatch",
                    detail=compat_reason,
                    source_path=path_str,
                    endpoint_host=endpoint_host,
                    endpoint_compatible=False,
                    expires_at=doc.expires_at,
                ),
            )

        if _is_expired(doc.expires_at, now=self._now_fn(), skew_seconds=self._expiry_skew_seconds):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="expired",
                    detail=(
                        "Cached MCPRAM access token is expired or within the expiry skew window; "
                        "please authenticate again."
                    ),
                    source_path=path_str,
                    endpoint_host=endpoint_host,
                    endpoint_compatible=compatible,
                    expires_at=doc.expires_at,
                ),
            )

        record = CredentialRecord(
            access_token=doc.access_token,
            provider_name=self.name,
            token_type=doc.token_type,
            endpoint=doc.endpoint,
            expires_at=doc.expires_at,
        )
        return CredentialResolution(
            credential=record,
            diagnostic=ProviderDiagnostic(
                provider_name=self.name,
                state="present",
                detail="Loaded valid MCPRAM cached access token.",
                source_path=path_str,
                endpoint_host=endpoint_host,
                endpoint_compatible=compatible,
                expires_at=doc.expires_at,
            ),
        )


class SasCliCacheCredentialProvider:
    """Credential provider for SAS Viya CLI ``~/.sas/credentials.json``."""

    def __init__(
        self,
        credentials_path: Path | None = None,
        *,
        config_path: Path | None = None,
        profile: str | None = None,
        expiry_skew_seconds: int = DEFAULT_EXPIRY_SKEW_SECONDS,
        now_fn: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._credentials_path = credentials_path
        self._config_path = config_path
        self._profile = profile
        self._expiry_skew_seconds = expiry_skew_seconds
        self._now_fn = now_fn

    @property
    def name(self) -> str:
        return "sas_cli_cache"

    @property
    def credentials_path(self) -> Path:
        if self._credentials_path is not None:
            return self._credentials_path
        return _default_sas_cli_cache_path()

    @property
    def config_path(self) -> Path:
        if self._config_path is not None:
            return self._config_path
        return self.credentials_path.with_name("config.json")

    @property
    def active_profile(self) -> str:
        if self._profile and self._profile.strip():
            return self._profile.strip()
        env_profile = os.environ.get("SAS_CLI_PROFILE", "").strip()
        return env_profile or "Default"

    def __repr__(self) -> str:
        return (
            f"SasCliCacheCredentialProvider("
            f"credentials_path={str(self.credentials_path)!r}, "
            f"profile={self.active_profile!r})"
        )

    def _read_profile_endpoint(self, profile_name: str) -> tuple[str | None, str | None]:
        """Read ``sas-endpoint`` from sibling ``config.json`` when present.

        Returns ``(endpoint, error_detail)``.
        """
        cfg_path = self.config_path
        try:
            st = cfg_path.lstat()
        except FileNotFoundError:
            return None, None
        except OSError:
            return None, "Unable to inspect SAS CLI config.json."

        if stat.S_ISLNK(st.st_mode):
            return None, "Refusing symlinked SAS CLI config.json."
        if not stat.S_ISREG(st.st_mode):
            return None, "SAS CLI config.json path is not a regular file."

        try:
            raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None, "SAS CLI config.json is unreadable or contains malformed JSON."

        if not isinstance(raw_cfg, dict):
            return None, "SAS CLI config.json root must be a JSON object."

        profile_cfg = raw_cfg.get(profile_name)
        if not isinstance(profile_cfg, dict):
            return None, None

        raw_endpoint = profile_cfg.get("sas-endpoint")
        if raw_endpoint is None:
            return None, None
        if not isinstance(raw_endpoint, str) or not raw_endpoint.strip():
            return None, "SAS CLI config.json sas-endpoint must be a non-empty string."
        return raw_endpoint.strip().rstrip("/"), None

    def resolve(self, *, base_url: str | None = None) -> CredentialResolution:
        path = self.credentials_path
        path_str = str(path)
        profile_name = self.active_profile

        file_err_state, file_err_msg = _inspect_regular_private_file(path)
        if file_err_state is not None:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state=file_err_state,
                    detail=file_err_msg or "Invalid SAS CLI credential file.",
                    source_path=path_str,
                    profile=profile_name,
                ),
            )

        try:
            raw_data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="invalid",
                    detail="SAS CLI credentials.json is unreadable or contains malformed JSON.",
                    source_path=path_str,
                    profile=profile_name,
                ),
            )

        if not isinstance(raw_data, dict):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="unsupported",
                    detail="SAS CLI credentials.json root must be a profile map object.",
                    source_path=path_str,
                    profile=profile_name,
                ),
            )

        profile_entry = raw_data.get(profile_name)
        if profile_entry is None:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="missing",
                    detail=f"SAS CLI profile '{profile_name}' not found in credentials.json.",
                    source_path=path_str,
                    profile=profile_name,
                ),
            )

        if not isinstance(profile_entry, dict) or "access-token" not in profile_entry:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="unsupported",
                    detail=(
                        f"SAS CLI profile '{profile_name}' does not match the supported "
                        "access-token schema."
                    ),
                    source_path=path_str,
                    profile=profile_name,
                ),
            )

        try:
            parsed_profile = SasCliProfileCredentials.model_validate(profile_entry)
        except ValidationError:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="invalid",
                    detail=f"Invalid credential fields for SAS CLI profile '{profile_name}'.",
                    source_path=path_str,
                    profile=profile_name,
                ),
            )

        cli_endpoint, cfg_error = self._read_profile_endpoint(profile_name)
        if cfg_error is not None:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="invalid",
                    detail=cfg_error,
                    source_path=path_str,
                    profile=profile_name,
                    expires_at=parsed_profile.expiry,
                ),
            )

        endpoint_host = extract_display_host(cli_endpoint)
        compatible, compat_reason = check_endpoint_compatibility(
            credential_endpoint=cli_endpoint,
            base_url=base_url,
        )
        if compatible is False:
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="endpoint_mismatch",
                    detail=compat_reason,
                    source_path=path_str,
                    endpoint_host=endpoint_host,
                    endpoint_compatible=False,
                    expires_at=parsed_profile.expiry,
                    profile=profile_name,
                ),
            )

        if _is_expired(
            parsed_profile.expiry,
            now=self._now_fn(),
            skew_seconds=self._expiry_skew_seconds,
        ):
            return CredentialResolution(
                credential=None,
                diagnostic=ProviderDiagnostic(
                    provider_name=self.name,
                    state="expired",
                    detail=(
                        f"SAS CLI access token for profile '{profile_name}' is expired or within "
                        "the expiry skew window; please authenticate again."
                    ),
                    source_path=path_str,
                    endpoint_host=endpoint_host,
                    endpoint_compatible=compatible,
                    expires_at=parsed_profile.expiry,
                    profile=profile_name,
                ),
            )

        record = CredentialRecord(
            access_token=parsed_profile.access_token,
            provider_name=self.name,
            token_type="Bearer",
            endpoint=cli_endpoint,
            expires_at=parsed_profile.expiry,
            profile=profile_name,
        )
        return CredentialResolution(
            credential=record,
            diagnostic=ProviderDiagnostic(
                provider_name=self.name,
                state="present",
                detail=f"Loaded valid SAS CLI access token for profile '{profile_name}'.",
                source_path=path_str,
                endpoint_host=endpoint_host,
                endpoint_compatible=compatible,
                expires_at=parsed_profile.expiry,
                profile=profile_name,
            ),
        )


class ChainedCredentialProvider:
    """Evaluates credential providers in strict precedence order."""

    def __init__(self, providers: tuple[CredentialProvider, ...]) -> None:
        self._providers = providers

    @property
    def providers(self) -> tuple[CredentialProvider, ...]:
        return self._providers

    def __repr__(self) -> str:
        names = [provider.name for provider in self._providers]
        return f"ChainedCredentialProvider(providers={names!r})"

    def resolve_all(self, *, base_url: str | None = None) -> ChainedCredentialResult:
        """Evaluate every provider and select the first usable credential."""
        diagnostics: list[ProviderDiagnostic] = []
        selected: CredentialRecord | None = None
        selected_name: str | None = None

        for provider in self._providers:
            res = provider.resolve(base_url=base_url)
            diagnostics.append(res.diagnostic)
            if selected is None and res.credential is not None:
                selected = res.credential
                selected_name = provider.name

        return ChainedCredentialResult(
            credential=selected,
            selected_provider=selected_name,
            diagnostics=tuple(diagnostics),
        )


def build_default_credential_chain(settings: Any) -> ChainedCredentialProvider:
    """Build the standard local stdio credential chain from ``Settings``."""
    return ChainedCredentialProvider(
        providers=(
            EnvironmentCredentialProvider(explicit_token=settings.access_token),
            McpRamCacheCredentialProvider(cache_path=settings.mcpram_credentials_file),
            SasCliCacheCredentialProvider(
                credentials_path=settings.sas_cli_credentials_file,
                profile=settings.sas_cli_profile,
            ),
        )
    )
