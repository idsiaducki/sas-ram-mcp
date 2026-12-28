"""Bounded, opt-in, privacy-preserving auth diagnostics for upstream SAS RAM HTTP 401.

This module is strictly observational and is invoked ONLY when:
1. ``SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS=true`` (default ``false``),
2. an incoming bearer token has already passed MCPRAM verification, and
3. an outbound SAS RAM request returns HTTP 401.

Security invariants:
- Strictly allowlists ONLY non-identifying token claims (``iss``, ``aud``, ``client_id``,
  ``azp``, ``scope``/``scp``, ``exp``-derived ``expired``/``ttl_seconds``, and boolean
  ``nonce_present``) and sanitized upstream 401 metadata (``status``, ``content_type``,
  sanitized ``WWW-Authenticate`` scheme/error/error_description, and safe correlation ID).
- Never logs raw JWTs, Authorization headers, token prefixes/suffixes/hashes/signatures,
  ``sub``, ``email``, ``name``, ``username``, ``groups``, ``user_id``, session IDs,
  cookies, ``access_token``, ``refresh_token``, arbitrary claims, arbitrary headers,
  or response bodies.
- Never uses ``repr()`` on arbitrary claim values or serializes raw dicts/headers.
"""

from __future__ import annotations

import logging
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)

DIAGNOSTIC_PREFIX = "SAFE_AUTH_DIAGNOSTIC"
ABSENT_VALUE = "<absent>"
INVALID_VALUE = "<invalid>"

_MAX_FIELD_LEN = 128
_MAX_LIST_FIELD_LEN = 256
_MAX_DESC_LEN = 160
_MAX_LIST_ITEMS = 32
_MAX_TTL_ABS_SECONDS = 86_400 * 365  # +/- 1 year clamp

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_JWT_LIKE_RE = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_BEARER_LIKE_RE = re.compile(r"(?i)\bBearer\s+\S+")
_TOKEN_KV_RE = re.compile(r"(?i)\b(?:access_token|refresh_token|id_token|token)\s*=\s*\S+")
_AUTH_SCHEME_RE = re.compile(r"^\s*([A-Za-z0-9!#$%&'*+\-.^_`|~]{1,32})(?:\s+(.*))?$")
_WWW_AUTH_PARAM_RE = re.compile(
    r'(?:^|[\s,])([A-Za-z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))'
)

_SAFE_CORRELATION_HEADERS: tuple[str, ...] = (
    "sas-correlator",
    "x-sas-correlator",
    "x-request-id",
    "x-correlation-id",
    "traceparent",
    "x-trace-id",
)


@dataclass(frozen=True)
class TokenDiagnosticSnapshot:
    """Strictly allowlisted, non-identifying metadata extracted from verified JWT claims."""

    iss: str
    aud: str
    client_id: str
    azp: str
    scope: str
    expired: str
    ttl_seconds: str
    nonce_present: str


@dataclass(frozen=True)
class Upstream401DiagnosticSnapshot:
    """Strictly allowlisted, sanitized metadata extracted from an upstream HTTP 401 response."""

    status: int
    content_type: str
    www_authenticate_scheme: str
    oauth_error: str
    oauth_error_description: str
    correlation_id: str


def _sanitize_scalar(value: str, *, max_len: int = _MAX_FIELD_LEN) -> str:
    cleaned = _CONTROL_CHARS_RE.sub(" ", value).strip()
    if not cleaned:
        return ABSENT_VALUE
    cleaned = _JWT_LIKE_RE.sub("[REDACTED]", cleaned)
    cleaned = _BEARER_LIKE_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _TOKEN_KV_RE.sub("token=[REDACTED]", cleaned)
    if len(cleaned) > max_len:
        cleaned = f"{cleaned[:max_len]}..."
    return cleaned


def _extract_optional_str_claim(claims: Mapping[str, object], key: str) -> str:
    if key not in claims or claims[key] is None:
        return ABSENT_VALUE
    raw = claims[key]
    if not isinstance(raw, str):
        return INVALID_VALUE
    return _sanitize_scalar(raw)


def _extract_aud_claim(claims: Mapping[str, object]) -> str:
    if "aud" not in claims or claims["aud"] is None:
        return ABSENT_VALUE
    raw = claims["aud"]
    if isinstance(raw, str):
        return _sanitize_scalar(raw, max_len=_MAX_LIST_FIELD_LEN)
    if isinstance(raw, list):
        items: list[str] = []
        for entry in raw[:_MAX_LIST_ITEMS]:
            if not isinstance(entry, str):
                return INVALID_VALUE
            sanitized = _sanitize_scalar(entry, max_len=_MAX_FIELD_LEN)
            if sanitized != ABSENT_VALUE:
                items.append(sanitized)
        if not items:
            return ABSENT_VALUE
        joined = ",".join(items)
        if len(raw) > _MAX_LIST_ITEMS:
            joined = f"{joined},..."
        return _sanitize_scalar(joined, max_len=_MAX_LIST_FIELD_LEN)
    return INVALID_VALUE


def _extract_scope_claim(claims: Mapping[str, object]) -> str:
    raw: object = None
    if "scope" in claims and claims["scope"] is not None:
        raw = claims["scope"]
    elif "scp" in claims and claims["scp"] is not None:
        raw = claims["scp"]
    else:
        return ABSENT_VALUE

    if isinstance(raw, str):
        parts = [part for part in raw.split() if part]
        if not parts:
            return ABSENT_VALUE
        bounded = parts[:_MAX_LIST_ITEMS]
        joined = " ".join(bounded)
        if len(parts) > _MAX_LIST_ITEMS:
            joined = f"{joined} ..."
        return _sanitize_scalar(joined, max_len=_MAX_LIST_FIELD_LEN)

    if isinstance(raw, list):
        parts = []
        for entry in raw[:_MAX_LIST_ITEMS]:
            if not isinstance(entry, str):
                return INVALID_VALUE
            stripped = entry.strip()
            if stripped:
                parts.append(stripped)
        if not parts:
            return ABSENT_VALUE
        joined = " ".join(parts)
        if len(raw) > _MAX_LIST_ITEMS:
            joined = f"{joined} ..."
        return _sanitize_scalar(joined, max_len=_MAX_LIST_FIELD_LEN)

    return INVALID_VALUE


def _extract_exp_fields(
    claims: Mapping[str, object],
    *,
    now: float,
) -> tuple[str, str]:
    raw_exp = claims.get("exp")
    if raw_exp is None:
        return "unknown", ABSENT_VALUE
    if isinstance(raw_exp, bool) or not isinstance(raw_exp, (int, float)):
        return "unknown", INVALID_VALUE
    if not math.isfinite(raw_exp):
        return "unknown", INVALID_VALUE

    delta = raw_exp - now
    expired_str = "true" if delta <= 0 else "false"
    ttl_int = int(math.floor(delta))
    ttl_clamped = max(-_MAX_TTL_ABS_SECONDS, min(_MAX_TTL_ABS_SECONDS, ttl_int))
    return expired_str, str(ttl_clamped)


def _extract_nonce_present(claims: Mapping[str, object]) -> str:
    if "nonce" not in claims:
        return "false"
    raw = claims["nonce"]
    if raw is None:
        return "false"
    if isinstance(raw, str):
        return "true" if bool(raw.strip()) else "false"
    return "true"


def extract_token_diagnostic(
    claims: Mapping[str, object] | None,
    *,
    now: float | None = None,
) -> TokenDiagnosticSnapshot:
    """Extract strictly allowlisted token metadata from verified JWT claims."""
    if not isinstance(claims, Mapping):
        return TokenDiagnosticSnapshot(
            iss=ABSENT_VALUE,
            aud=ABSENT_VALUE,
            client_id=ABSENT_VALUE,
            azp=ABSENT_VALUE,
            scope=ABSENT_VALUE,
            expired="unknown",
            ttl_seconds=ABSENT_VALUE,
            nonce_present="false",
        )

    current_ts = time.time() if now is None else now
    expired_str, ttl_str = _extract_exp_fields(claims, now=current_ts)
    return TokenDiagnosticSnapshot(
        iss=_extract_optional_str_claim(claims, "iss"),
        aud=_extract_aud_claim(claims),
        client_id=_extract_optional_str_claim(claims, "client_id"),
        azp=_extract_optional_str_claim(claims, "azp"),
        scope=_extract_scope_claim(claims),
        expired=expired_str,
        ttl_seconds=ttl_str,
        nonce_present=_extract_nonce_present(claims),
    )


def _parse_www_authenticate(raw_header: str | None) -> tuple[str, str, str]:
    """Safely parse scheme, error, and error_description from WWW-Authenticate."""
    if not raw_header or not raw_header.strip():
        return ABSENT_VALUE, ABSENT_VALUE, ABSENT_VALUE

    # Bound header input before regex parsing to prevent excessive work on huge headers.
    bounded = _CONTROL_CHARS_RE.sub(" ", raw_header[:1024]).strip()
    scheme_match = _AUTH_SCHEME_RE.match(bounded)
    if not scheme_match:
        return INVALID_VALUE, ABSENT_VALUE, ABSENT_VALUE

    scheme = _sanitize_scalar(scheme_match.group(1), max_len=32)
    remainder = scheme_match.group(2) or ""
    oauth_error = ABSENT_VALUE
    oauth_error_desc = ABSENT_VALUE

    if remainder:
        for match in _WWW_AUTH_PARAM_RE.finditer(remainder):
            param_name = match.group(1).lower()
            raw_val = match.group(2) if match.group(2) is not None else (match.group(3) or "")
            # Unescape simple quoted-pair escapes inside quoted-string values.
            unescaped = re.sub(r"\\(.)", r"\1", raw_val)
            if param_name == "error" and oauth_error == ABSENT_VALUE:
                oauth_error = _sanitize_scalar(unescaped, max_len=64)
            elif param_name == "error_description" and oauth_error_desc == ABSENT_VALUE:
                oauth_error_desc = _sanitize_scalar(unescaped, max_len=_MAX_DESC_LEN)

    return scheme, oauth_error, oauth_error_desc


def _extract_safe_content_type(response: httpx.Response) -> str:
    raw = response.headers.get("content-type")
    if not isinstance(raw, str) or not raw.strip():
        return ABSENT_VALUE
    # Keep media type (and optional charset) bounded and single-line.
    media_type = raw.split(";", 1)[0]
    return _sanitize_scalar(media_type, max_len=64)


def _extract_safe_correlation_id(response: httpx.Response) -> str:
    for header_name in _SAFE_CORRELATION_HEADERS:
        val = response.headers.get(header_name)
        if isinstance(val, str) and val.strip():
            return _sanitize_scalar(val, max_len=_MAX_FIELD_LEN)
    return ABSENT_VALUE


def extract_upstream_401_diagnostic(response: httpx.Response) -> Upstream401DiagnosticSnapshot:
    """Extract strictly allowlisted, sanitized metadata from an upstream HTTP 401 response."""
    scheme, oauth_error, oauth_error_desc = _parse_www_authenticate(
        response.headers.get("www-authenticate")
    )
    return Upstream401DiagnosticSnapshot(
        status=int(response.status_code),
        content_type=_extract_safe_content_type(response),
        www_authenticate_scheme=scheme,
        oauth_error=oauth_error,
        oauth_error_description=oauth_error_desc,
        correlation_id=_extract_safe_correlation_id(response),
    )


def emit_upstream_401_auth_diagnostics(
    *,
    claims: Mapping[str, object] | None,
    response: httpx.Response,
    now: float | None = None,
) -> None:
    """Emit bounded, strictly allowlisted auth diagnostics for an upstream SAS RAM 401.

    Never raises; diagnostic failures must never alter authentication or error behavior.
    """
    try:
        token_diag = extract_token_diagnostic(claims, now=now)
        upstream_diag = extract_upstream_401_diagnostic(response)

        logger.info("%s token iss=%s", DIAGNOSTIC_PREFIX, token_diag.iss)
        logger.info("%s token aud=%s", DIAGNOSTIC_PREFIX, token_diag.aud)
        logger.info("%s token client_id=%s", DIAGNOSTIC_PREFIX, token_diag.client_id)
        logger.info("%s token azp=%s", DIAGNOSTIC_PREFIX, token_diag.azp)
        logger.info("%s token scope=%s", DIAGNOSTIC_PREFIX, token_diag.scope)
        logger.info("%s token expired=%s", DIAGNOSTIC_PREFIX, token_diag.expired)
        logger.info("%s token ttl_seconds=%s", DIAGNOSTIC_PREFIX, token_diag.ttl_seconds)
        logger.info("%s token nonce_present=%s", DIAGNOSTIC_PREFIX, token_diag.nonce_present)

        logger.info("%s upstream status=%d", DIAGNOSTIC_PREFIX, upstream_diag.status)
        logger.info("%s upstream content_type=%s", DIAGNOSTIC_PREFIX, upstream_diag.content_type)
        logger.info(
            "%s upstream www_authenticate_scheme=%s",
            DIAGNOSTIC_PREFIX,
            upstream_diag.www_authenticate_scheme,
        )
        logger.info("%s upstream oauth_error=%s", DIAGNOSTIC_PREFIX, upstream_diag.oauth_error)
        logger.info(
            "%s upstream oauth_error_description=%s",
            DIAGNOSTIC_PREFIX,
            upstream_diag.oauth_error_description,
        )
        logger.info(
            "%s upstream correlation_id=%s", DIAGNOSTIC_PREFIX, upstream_diag.correlation_id
        )
    except Exception:
        # Diagnostics are strictly observational and must never disrupt error handling.
        return
