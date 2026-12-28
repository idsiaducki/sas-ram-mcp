"""Path-ID validation, URI userinfo stripping, and unconditional secret redaction."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, field_validator

from sas_ram_mcp.limits import (
    MAX_DESCRIPTION_LENGTH,
    MAX_RESOURCE_NAME_LENGTH,
    MAX_UPLOAD_FILENAME_LENGTH,
)

MAX_PATH_ID_LENGTH = 128
SECRET_REDACTED_MARKER = "[REDACTED]"

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "secret",
    "credential",
    "password",
    "passwd",
    "passphrase",
    "token",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
    "privatekey",
    "private_key",
    "clientsecret",
    "client_secret",
    "authorization",
    "connectionstring",
    "connection_string",
    "sas_key",
    "saskey",
)

_ENV_CONTAINER_KEYS: frozenset[str] = frozenset(
    {
        "env",
        "envvars",
        "env_vars",
        "environment",
        "environmentvariables",
        "environment_variables",
    }
)

_ENV_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.+)$")


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _is_sensitive_key(key: str) -> bool:
    norm = _normalize_key(key)
    collapsed = norm.replace("_", "")
    return any(tok in norm or tok in collapsed for tok in _SENSITIVE_KEY_TOKENS)


def _is_env_container_key(key: str) -> bool:
    norm = _normalize_key(key)
    return norm in _ENV_CONTAINER_KEYS or norm.replace("_", "") in _ENV_CONTAINER_KEYS


def _is_marked_secret_entry(mapping: dict[str, Any]) -> bool:
    for flag_key in ("secret", "isSecret", "is_secret", "sensitive", "isSensitive", "credential"):
        val = mapping.get(flag_key)
        if val is True:
            return True
    entry_type = mapping.get("type")
    if isinstance(entry_type, str) and entry_type.strip().lower() in {
        "secret",
        "credential",
        "password",
        "token",
    }:
        return True
    name_val = mapping.get("name") or mapping.get("key")
    return isinstance(name_val, str) and _is_sensitive_key(name_val)


def _redact_env_container(value: Any) -> Any:
    """Redact values inside an environment-variable list or mapping."""
    if isinstance(value, dict):
        return {k: SECRET_REDACTED_MARKER for k in value}
    if isinstance(value, list):
        redacted_list: list[Any] = []
        for entry in value:
            if isinstance(entry, dict):
                cleaned: dict[str, Any] = {}
                for k, v in entry.items():
                    norm_k = _normalize_key(str(k))
                    if norm_k in {"value", "val", "secret", "secretvalue", "secret_value"} or (
                        _is_sensitive_key(str(k))
                    ):
                        cleaned[k] = SECRET_REDACTED_MARKER
                    else:
                        cleaned[k] = redact_nested_secrets(v)
                redacted_list.append(cleaned)
            elif isinstance(entry, str):
                match = _ENV_ASSIGNMENT_RE.match(entry.strip())
                if match:
                    redacted_list.append(f"{match.group(1)}={SECRET_REDACTED_MARKER}")
                else:
                    redacted_list.append(SECRET_REDACTED_MARKER)
            else:
                redacted_list.append(SECRET_REDACTED_MARKER)
        return redacted_list
    return SECRET_REDACTED_MARKER


def redact_nested_secrets(value: Any) -> Any:
    """Recursively replace secret/credential fields and env-var values with ``[REDACTED]``.

    Unconditional: cannot be disabled by any caller parameter.
    """
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        entry_is_secret = _is_marked_secret_entry(value)
        for key, item in value.items():
            key_str = str(key)
            norm_key = _normalize_key(key_str)
            if isinstance(item, bool) and norm_key in {
                "issecret",
                "is_secret",
                "issensitive",
                "is_sensitive",
            }:
                result[key] = item
            elif _is_sensitive_key(key_str):
                result[key] = SECRET_REDACTED_MARKER
            elif _is_env_container_key(key_str):
                result[key] = _redact_env_container(item)
            elif entry_is_secret and norm_key in {"value", "val"}:
                result[key] = SECRET_REDACTED_MARKER
            else:
                result[key] = redact_nested_secrets(item)
        return result
    if isinstance(value, list):
        return [redact_nested_secrets(item) for item in value]
    return value


def strip_uri_userinfo(uri: str | None) -> str | None:
    """Strip embedded userinfo (``user:password@`` or ``user@``) from a URI string."""
    if uri is None:
        return None
    if "://" in uri:
        parsed = urlsplit(uri)
        if "@" in parsed.netloc:
            host_port = parsed.netloc.rsplit("@", 1)[1]
            return urlunsplit(
                (parsed.scheme, host_port, parsed.path, parsed.query, parsed.fragment)
            )
        return uri
    # Handle SCP-like remote URIs such as ``user:password@git.example.com:org/repo.git``
    if "@" in uri:
        before_at, after_at = uri.rsplit("@", 1)
        if "/" not in before_at and after_at:
            return after_at
    return uri


class _PathIdModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str

    @field_validator("value")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not value:
            raise ValueError("Path identifier must not be empty.")
        if len(value) > MAX_PATH_ID_LENGTH:
            raise ValueError(
                f"Path identifier exceeds maximum length of {MAX_PATH_ID_LENGTH} characters."
            )
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("Path identifier must not contain whitespace or control characters.")
        if "/" in value or "\\" in value:
            raise ValueError("Path identifier must not contain path separators ('/' or '\\\\').")
        if ".." in value or value == ".":
            raise ValueError("Path identifier must not contain path traversal segments.")
        if "%" in value or "?" in value or "#" in value:
            raise ValueError("Path identifier must not contain '%', '?', or '#' characters.")
        return value


def validate_path_id(value: str, *, field_name: str = "id") -> str:
    """Validate a path segment identifier locally before constructing any upstream URL.

    Raises ``pydantic.ValidationError`` on invalid input so callers receive a clean
    ``[validation_error]`` before any HTTP request is attempted.
    """
    _ = field_name
    validated = _PathIdModel.model_validate({"value": value})
    return quote(validated.value, safe="-_.~")


# Conservative text-only upload allowlist (MCPRAM policy; OpenAPI documents no allowlist).
ALLOWED_UPLOAD_EXTENSION_CONTENT_TYPES: dict[str, str] = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".csv": "text/csv",
    ".json": "application/json",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
    ".xml": "application/xml",
}
ALLOWED_UPLOAD_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "text/plain",
        "text/markdown",
        "text/csv",
        "application/json",
        "application/yaml",
        "text/yaml",
        "application/xml",
        "text/xml",
    }
)


def _has_control_chars(value: str, *, allow_newline_tab: bool = False) -> bool:
    for ch in value:
        code = ord(ch)
        if code == 127:
            return True
        if code < 32:
            if allow_newline_tab and ch in ("\n", "\t"):
                continue
            return True
    return False


class _ResourceNameModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Name must not be empty or whitespace.")
        if len(value) > MAX_RESOURCE_NAME_LENGTH:
            raise ValueError(
                f"Name exceeds maximum length of {MAX_RESOURCE_NAME_LENGTH} characters."
            )
        if _has_control_chars(value, allow_newline_tab=False):
            raise ValueError("Name must not contain control characters.")
        return stripped


def validate_resource_name(value: str) -> str:
    """Validate a tag or source name locally (bounded length, non-blank, no control chars)."""
    return _ResourceNameModel.model_validate({"name": value}).name


class _DescriptionModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        if len(value) > MAX_DESCRIPTION_LENGTH:
            raise ValueError(
                f"Description exceeds maximum length of {MAX_DESCRIPTION_LENGTH} characters."
            )
        if _has_control_chars(value, allow_newline_tab=True):
            raise ValueError("Description must not contain control characters.")
        return value


def validate_optional_description(value: str | None) -> str | None:
    """Validate an optional tag or source description locally."""
    if value is None:
        return None
    return _DescriptionModel.model_validate({"description": value}).description


class _UploadFilenameModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str

    @field_validator("filename")
    @classmethod
    def _validate_filename(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Filename must not be empty.")
        if value != value.strip():
            raise ValueError("Filename must not have leading or trailing whitespace.")
        if len(value) > MAX_UPLOAD_FILENAME_LENGTH:
            raise ValueError(
                f"Filename exceeds maximum length of {MAX_UPLOAD_FILENAME_LENGTH} characters."
            )
        if _has_control_chars(value, allow_newline_tab=False):
            raise ValueError("Filename must not contain control characters.")
        if "/" in value or "\\" in value:
            raise ValueError("Filename must not contain path separators ('/' or '\\\\').")
        if ".." in value or value in (".", ".."):
            raise ValueError("Filename must not contain path traversal segments.")
        if value.startswith("."):
            raise ValueError("Hidden filenames starting with '.' are not allowed.")
        dot_idx = value.rfind(".")
        if dot_idx <= 0 or dot_idx == len(value) - 1:
            allowed = ", ".join(sorted(ALLOWED_UPLOAD_EXTENSION_CONTENT_TYPES))
            raise ValueError(f"Filename must include an allowed extension ({allowed}).")
        ext = value[dot_idx:].lower()
        if ext not in ALLOWED_UPLOAD_EXTENSION_CONTENT_TYPES:
            allowed = ", ".join(sorted(ALLOWED_UPLOAD_EXTENSION_CONTENT_TYPES))
            raise ValueError(f"File extension '{ext}' is not allowed. Allowed: {allowed}.")
        return value


def validate_upload_filename(filename: str) -> tuple[str, str]:
    """Validate an upload filename and return ``(safe_filename, default_content_type)``."""
    safe_name = _UploadFilenameModel.model_validate({"filename": filename}).filename
    ext = safe_name[safe_name.rfind(".") :].lower()
    return safe_name, ALLOWED_UPLOAD_EXTENSION_CONTENT_TYPES[ext]


class _UploadContentTypeModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content_type: str

    @field_validator("content_type")
    @classmethod
    def _validate_content_type(cls, value: str) -> str:
        if _has_control_chars(value, allow_newline_tab=False):
            raise ValueError("Content type must not contain control characters.")
        base_type = value.split(";", 1)[0].strip().lower()
        if base_type not in ALLOWED_UPLOAD_CONTENT_TYPES:
            allowed = ", ".join(sorted(ALLOWED_UPLOAD_CONTENT_TYPES))
            raise ValueError(f"Content type '{base_type}' is not allowed. Allowed: {allowed}.")
        return base_type


def validate_upload_content_type(
    content_type: str | None,
    *,
    default_content_type: str,
) -> str:
    """Validate an optional upload MIME type against the conservative text allowlist."""
    if content_type is None:
        return default_content_type
    return _UploadContentTypeModel.model_validate({"content_type": content_type}).content_type


class _UploadPayloadModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    encoding: str
    content: str
    max_bytes: int

    @field_validator("encoding")
    @classmethod
    def _validate_encoding(cls, value: str) -> str:
        if value not in ("utf-8", "base64"):
            raise ValueError("encoding must be 'utf-8' or 'base64'.")
        return value


def decode_and_validate_upload_bytes(
    content: str,
    *,
    encoding: str,
    max_bytes: int,
) -> bytes:
    """Decode upload content (UTF-8 or strict base64) and enforce ``max_bytes`` before network.

    Raises ``pydantic.ValidationError`` on invalid encoding, invalid base64, empty content,
    or decoded size exceeding ``max_bytes``, without echoing any content bytes.
    """
    validated = _UploadPayloadModel.model_validate(
        {"encoding": encoding, "content": content, "max_bytes": max_bytes}
    )

    class _UploadBytesCheck(BaseModel):
        model_config = ConfigDict(extra="forbid")
        decoded: bytes

        @field_validator("decoded", mode="before")
        @classmethod
        def _decode_and_check(cls, _v: object) -> bytes:
            if validated.encoding == "utf-8":
                raw = validated.content.encode("utf-8")
            else:
                # Fail fast before allocating if base64 string cannot fit within max_bytes.
                compact_len = len(validated.content.strip())
                max_b64_len = ((validated.max_bytes + 2) // 3) * 4 + 64
                if compact_len > max_b64_len:
                    raise ValueError(
                        f"Upload content exceeds the configured maximum of "
                        f"{validated.max_bytes} bytes."
                    )
                try:
                    raw = base64.b64decode(validated.content, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError("Invalid base64 upload content.") from exc

            if len(raw) == 0:
                raise ValueError("Upload content must not be empty.")
            if len(raw) > validated.max_bytes:
                raise ValueError(
                    f"Upload content exceeds the configured maximum of "
                    f"{validated.max_bytes} bytes (decoded {len(raw)} bytes)."
                )
            return raw

    return _UploadBytesCheck.model_validate({"decoded": b""}).decoded
