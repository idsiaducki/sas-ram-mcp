"""Offline unit and security regression tests for SASLogon interactive login & logout."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import respx
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import LoginError
from sas_ram_mcp.login import (
    OIDC_DISCOVERY_PATH,
    OidcDiscoveryMetadata,
    build_authorization_url,
    delete_mcpram_cache,
    discover_saslogon,
    exchange_authorization_code,
    generate_pkce_pair,
    generate_state,
    run_interactive_login,
    validate_state,
    write_mcpram_cache_atomic,
)
from sas_ram_mcp.main import format_auth_status_payload, login_main, run_auth_logout

VIYA_ORIGIN = "https://example.sas.com"
BASE_URL = f"{VIYA_ORIGIN}/SASRetrievalAgentManager/api/v1"
DISCOVERY_URL = f"{VIYA_ORIGIN}{OIDC_DISCOVERY_PATH}"
AUTH_ENDPOINT = f"{VIYA_ORIGIN}/SASLogon/oauth/authorize"
TOKEN_ENDPOINT = f"{VIYA_ORIGIN}/SASLogon/oauth/token"
FIXED_NOW = datetime(2026, 11, 25, 16, 0, 0, tzinfo=UTC)


def _now() -> datetime:
    return FIXED_NOW


def _discovery_payload(
    *,
    response_types: list[str] | None = None,
    code_challenge_methods: list[str] | None = None,
) -> dict[str, object]:
    return {
        "issuer": TOKEN_ENDPOINT,
        "authorization_endpoint": AUTH_ENDPOINT,
        "token_endpoint": TOKEN_ENDPOINT,
        "response_types_supported": (
            response_types if response_types is not None else ["code", "id_token"]
        ),
        "code_challenge_methods_supported": (
            code_challenge_methods if code_challenge_methods is not None else ["S256", "plain"]
        ),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }


def _make_settings(tmp_path: Path, *, base_url: str | None = BASE_URL) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=base_url,
        mcpram_credentials_file=tmp_path / ".sas-ram-mcp" / "credentials.json",
        sas_cli_credentials_file=tmp_path / ".sas" / "credentials.json",
    )


def test_pkce_s256_correctness_and_state_validation() -> None:
    """PKCE S256 follows RFC 7636 and state comparison rejects mismatches."""
    pkce = generate_pkce_pair()
    verifier = pkce.code_verifier.get_secret_value()
    expected_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert pkce.code_challenge_method == "S256"
    assert pkce.code_challenge == expected_challenge
    assert 43 <= len(verifier) <= 128
    assert verifier not in repr(pkce)

    state = generate_state()
    validate_state(state, state)
    with pytest.raises(LoginError, match="state mismatch"):
        validate_state(state, "different-state")
    with pytest.raises(LoginError, match="state mismatch"):
        validate_state(state, None)


def test_discover_saslogon_valid_and_unsupported_flows(tmp_path: Path) -> None:
    """Discovery accepts valid SASLogon metadata and rejects unsupported or HTTP flows."""
    settings = _make_settings(tmp_path)

    with respx.mock(assert_all_called=True) as router:
        router.get(DISCOVERY_URL).mock(return_value=httpx.Response(200, json=_discovery_payload()))
        meta = discover_saslogon(BASE_URL, settings=settings)

    assert meta.authorization_endpoint == AUTH_ENDPOINT
    assert meta.token_endpoint == TOKEN_ENDPOINT
    assert "S256" in meta.code_challenge_methods_supported

    # Unsupported flow: no 'code' in response_types_supported
    with respx.mock(assert_all_called=True) as router:
        router.get(DISCOVERY_URL).mock(
            return_value=httpx.Response(
                200,
                json=_discovery_payload(response_types=["id_token"]),
            )
        )
        with pytest.raises(LoginError, match="authorization code flow"):
            discover_saslogon(VIYA_ORIGIN, settings=settings)

    # Non-HTTPS endpoint in discovery is rejected
    with respx.mock(assert_all_called=True) as router:
        router.get(DISCOVERY_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "authorization_endpoint": "http://example.sas.com/SASLogon/oauth/authorize",
                    "token_endpoint": TOKEN_ENDPOINT,
                    "response_types_supported": ["code"],
                },
            )
        )
        with pytest.raises(LoginError, match="HTTPS"):
            discover_saslogon(VIYA_ORIGIN, settings=settings)

    # Timeout during discovery
    with respx.mock(assert_all_called=True) as router:
        router.get(DISCOVERY_URL).mock(side_effect=httpx.ReadTimeout("timeout"))
        with pytest.raises(LoginError, match="Timed out"):
            discover_saslogon(VIYA_ORIGIN, settings=settings)


def test_build_authorization_url_uses_public_client_and_pkce() -> None:
    """Authorization URL includes client_id, response_type=code, and PKCE S256 challenge."""
    meta = OidcDiscoveryMetadata.model_validate(_discovery_payload())
    pkce = generate_pkce_pair()
    url = build_authorization_url(meta, client_id="sas.cli", pkce=pkce)

    parts = urlsplit(url)
    query = parse_qs(parts.query)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == AUTH_ENDPOINT
    assert query["client_id"] == ["sas.cli"]
    assert query["response_type"] == ["code"]
    assert query["code_challenge"] == [pkce.code_challenge]
    assert query["code_challenge_method"] == ["S256"]
    assert pkce.code_verifier.get_secret_value() not in url


def test_exchange_authorization_code_errors_and_malformed_responses(tmp_path: Path) -> None:
    """Token exchange handles client errors, denial, timeout, malformed JSON, and bad types."""
    settings = _make_settings(tmp_path)
    meta = OidcDiscoveryMetadata.model_validate(_discovery_payload())
    pkce = generate_pkce_pair()

    cases = [
        (401, {"error": "invalid_client"}, "OAuth client"),
        (400, {"error": "access_denied"}, "denied"),
        (400, {"error": "invalid_grant"}, "invalid, expired, or already used"),
        (400, {"error": "invalid_request"}, "invalid_request"),
    ]
    for status_code, body, expected_msg in cases:
        with respx.mock(assert_all_called=True) as router:
            router.post(TOKEN_ENDPOINT).mock(return_value=httpx.Response(status_code, json=body))
            with pytest.raises(LoginError, match=expected_msg):
                exchange_authorization_code(meta, code="code-1", settings=settings, pkce=pkce)

    # Malformed non-JSON HTML error must not leak HTML
    with respx.mock(assert_all_called=True) as router:
        router.post(TOKEN_ENDPOINT).mock(
            return_value=httpx.Response(502, text="<html><body>Bad Gateway</body></html>")
        )
        with pytest.raises(LoginError) as html_exc:
            exchange_authorization_code(meta, code="code-1", settings=settings, pkce=pkce)
    assert "<html>" not in str(html_exc.value)

    # Unsupported token_type
    with respx.mock(assert_all_called=True) as router:
        router.post(TOKEN_ENDPOINT).mock(
            return_value=httpx.Response(
                200,
                json={"access_token": "tok-1", "token_type": "MAC", "expires_in": 3600},
            )
        )
        with pytest.raises(LoginError, match="Unsupported OAuth token_type"):
            exchange_authorization_code(meta, code="code-1", settings=settings, pkce=pkce)

    # Missing access_token
    with respx.mock(assert_all_called=True) as router:
        router.post(TOKEN_ENDPOINT).mock(
            return_value=httpx.Response(200, json={"token_type": "Bearer"})
        )
        with pytest.raises(LoginError, match="missing required"):
            exchange_authorization_code(meta, code="code-1", settings=settings, pkce=pkce)

    # Timeout
    with respx.mock(assert_all_called=True) as router:
        router.post(TOKEN_ENDPOINT).mock(side_effect=httpx.ReadTimeout("timeout"))
        with pytest.raises(LoginError, match="Timed out"):
            exchange_authorization_code(meta, code="code-1", settings=settings, pkce=pkce)


def test_interactive_login_end_to_end_cache_write_and_auth_status(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Full mocked login writes 0600 cache atomically, updates auth status, and hides secrets."""
    fake_access = "FAKE_ACCESS_TOKEN_SECRET_999111"
    fake_refresh = "FAKE_REFRESH_TOKEN_SECRET_888222"
    fake_code = "FAKE_AUTH_CODE_SECRET_777333"
    settings = _make_settings(tmp_path)
    lines: list[str] = []

    with (
        caplog.at_level(logging.DEBUG, logger="sas_ram_mcp"),
        respx.mock(assert_all_called=True) as router,
    ):
        router.get(DISCOVERY_URL).mock(return_value=httpx.Response(200, json=_discovery_payload()))
        token_route = router.post(TOKEN_ENDPOINT).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": fake_access,
                    "refresh_token": fake_refresh,
                    "token_type": "bearer",
                    "expires_in": 3600,
                },
            )
        )

        outcome = run_interactive_login(
            settings=settings,
            open_browser=False,
            code_reader=lambda _prompt: fake_code,
            output=lines.append,
            now_fn=_now,
        )

    assert token_route.call_count == 1
    sent_req = token_route.calls[0].request
    expected_basic = base64.b64encode(b"sas.cli:").decode("ascii")
    assert sent_req.headers["authorization"] == f"Basic {expected_basic}"
    form = parse_qs(sent_req.content.decode("utf-8"))
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == [fake_code]
    assert "code_verifier" in form
    sent_verifier = form["code_verifier"][0]

    assert outcome.endpoint == VIYA_ORIGIN
    assert outcome.pkce_used is True
    assert outcome.expires_at == FIXED_NOW + timedelta(seconds=3600)
    assert outcome.cache_path.is_file()

    if os.name == "posix":
        mode = stat.S_IMODE(outcome.cache_path.lstat().st_mode)
        assert mode == 0o600
        dir_mode = stat.S_IMODE(outcome.cache_path.parent.lstat().st_mode)
        assert dir_mode == 0o700

    # No temporary files left behind
    leftover = [p for p in outcome.cache_path.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftover == []

    # Auth status now reports mcpram_cache usable and compatible
    # Use a fresh settings pointing to the written cache
    status_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        mcpram_credentials_file=outcome.cache_path,
        sas_cli_credentials_file=tmp_path / ".sas" / "credentials.json",
    )
    # Write a future expiry for real-clock auth status check
    write_mcpram_cache_atomic(
        outcome.cache_path,
        endpoint=VIYA_ORIGIN,
        access_token=SecretStr(fake_access),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    status_payload, exit_code = format_auth_status_payload(status_settings)
    assert exit_code == 0
    assert status_payload["selected_provider"] == "mcpram_cache"
    assert status_payload["usable_credential"] is True
    assert status_payload["endpoint_compatibility"] == "compatible"

    # Security regression: none of the secrets appear in stdout, logs, or status payload
    all_output = "\n".join(lines) + "\n" + json.dumps(status_payload) + "\n" + caplog.text
    for secret in (fake_access, fake_refresh, fake_code, sent_verifier):
        assert secret not in all_output


def test_atomic_cache_write_rejects_symlinks_and_cleans_up_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Atomic cache writer refuses symlink targets and leaves no temp file on failure."""
    real_target = tmp_path / "real.json"
    real_target.write_text("{}", encoding="utf-8")
    symlink_path = tmp_path / "creds_link.json"
    symlink_path.symlink_to(real_target)

    with pytest.raises(LoginError, match="symlink"):
        write_mcpram_cache_atomic(
            symlink_path,
            endpoint=VIYA_ORIGIN,
            access_token=SecretStr("tok-symlink-test"),
            expires_at=None,
        )

    # Simulate os.replace failure and confirm temp file is removed
    dest = tmp_path / "cache" / "credentials.json"

    def _boom(_src: Path, _dst: Path) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(LoginError, match="Failed to write"):
        write_mcpram_cache_atomic(
            dest,
            endpoint=VIYA_ORIGIN,
            access_token=SecretStr("tok-fail-cleanup"),
            expires_at=None,
        )
    assert not dest.exists()
    assert list(dest.parent.glob("*.tmp")) == []


def test_logout_deletes_only_mcpram_cache_and_never_sas_cli(tmp_path: Path) -> None:
    """auth logout removes only MCPRAM credentials.json and protects ~/.sas."""
    mcpram_cache = tmp_path / ".sas-ram-mcp" / "credentials.json"
    sas_cli_cache = tmp_path / ".sas" / "credentials.json"
    write_mcpram_cache_atomic(
        mcpram_cache,
        endpoint=VIYA_ORIGIN,
        access_token=SecretStr("tok-to-delete"),
        expires_at=None,
    )
    sas_cli_cache.parent.mkdir(parents=True, exist_ok=True)
    sas_cli_cache.write_text('{"Default": {"access-token": "keep"}}', encoding="utf-8")

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        mcpram_credentials_file=mcpram_cache,
        sas_cli_credentials_file=sas_cli_cache,
    )
    assert run_auth_logout(settings) == 0
    assert not mcpram_cache.exists()
    assert sas_cli_cache.exists()

    # Refuses to delete ~/.sas/credentials.json even if explicitly passed
    with pytest.raises(LoginError, match="SAS Viya CLI"):
        delete_mcpram_cache(sas_cli_cache)

    # Refuses to delete symlink
    real_file = tmp_path / ".sas-ram-mcp" / "real.json"
    real_file.write_text("{}", encoding="utf-8")
    mcpram_cache.symlink_to(real_file)
    with pytest.raises(LoginError, match="symlink"):
        delete_mcpram_cache(mcpram_cache)


def test_login_cli_exits_nonzero_without_endpoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """sas-ram-mcp-login exits with code 1 and makes no network call when endpoint is absent."""
    monkeypatch.delenv("SAS_RAM_BASE_URL", raising=False)
    monkeypatch.chdir(tmp_path)

    with respx.mock(assert_all_called=False) as router:
        with pytest.raises(SystemExit) as exc_info:
            login_main(["--no-browser"])
        assert router.calls.call_count == 0

    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "Target SAS Viya endpoint is required" in captured.err


def test_parent_shell_sas_ram_env_is_isolated_from_offline_tests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Autouse isolation strips parent-shell SAS_RAM_BASE_URL so offline tests never hit network."""
    assert "SAS_RAM_BASE_URL" not in os.environ
    monkeypatch.chdir(tmp_path)
    assert Settings(_env_file=None).base_url is None  # type: ignore[call-arg]

    with respx.mock(assert_all_called=False) as router:
        with pytest.raises(SystemExit) as exc_info:
            login_main(["--no-browser"])
        assert router.calls.call_count == 0

    assert exc_info.value.code == 1
    assert "Target SAS Viya endpoint is required" in capsys.readouterr().err
