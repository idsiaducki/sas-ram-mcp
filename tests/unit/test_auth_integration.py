"""Auth integration, CLI status, and non-disclosure tests for Phase 4A."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from _expected_tools import EXPECTED_SHIPPED_TOOLS
from fastmcp import Client
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.main import format_auth_status_payload, run_auth_status
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"


def _write_private_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)
    return path


async def test_ram_client_uses_mcpram_cache_and_sas_cli_cache_when_env_absent(
    tmp_path: Path,
) -> None:
    """RAMClient resolves Bearer token from cache chain when SAS_RAM_ACCESS_TOKEN is unset."""
    mcpram_token = "SECRET_MCPRAM_CACHE_TOKEN_777"
    cli_token = "SECRET_SAS_CLI_CACHE_TOKEN_888"
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    mcpram_path = _write_private_json(
        tmp_path / ".sas-ram-mcp" / "credentials.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": mcpram_token,
            "expires_at": future,
        },
    )
    cli_path = _write_private_json(
        tmp_path / ".sas" / "credentials.json",
        {
            "Default": {
                "access-token": cli_token,
                "expiry": future,
            }
        },
    )

    settings_mcpram = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        mcpram_credentials_file=mcpram_path,
        sas_cli_credentials_file=cli_path,
    )

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"version": "1", "links": []})
        )
        async with RAMClient(settings_mcpram) as client:
            await client.get_root()

    assert route.calls[0].request.headers["authorization"] == f"Bearer {mcpram_token}"

    settings_cli = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        mcpram_credentials_file=tmp_path / ".sas-ram-mcp" / "missing.json",
        sas_cli_credentials_file=cli_path,
    )

    with respx.mock(assert_all_called=True) as router:
        route_cli = router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"version": "1", "links": []})
        )
        async with RAMClient(settings_cli) as client:
            await client.get_root()

    assert route_cli.calls[0].request.headers["authorization"] == f"Bearer {cli_token}"


async def test_ram_client_omits_authorization_when_no_provider_usable(tmp_path: Path) -> None:
    """Authorization header is absent when no provider has usable credentials."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        mcpram_credentials_file=tmp_path / ".sas-ram-mcp" / "missing.json",
        sas_cli_credentials_file=tmp_path / ".sas" / "missing.json",
    )

    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"{BASE_URL}/").mock(
            return_value=httpx.Response(200, json={"version": "1", "links": []})
        )
        async with RAMClient(settings) as client:
            await client.get_root()

    assert "authorization" not in route.calls[0].request.headers


async def test_server_starts_without_credentials_and_makes_no_network_calls(
    tmp_path: Path,
) -> None:
    """Server construction and startup succeed with zero credentials and zero network calls."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        mcpram_credentials_file=tmp_path / "missing_mcpram.json",
        sas_cli_credentials_file=tmp_path / "missing_sas.json",
    )

    with respx.mock(assert_all_called=False) as router:
        server = create_server(settings)
        async with Client(server) as client:
            tools = await client.list_tools()
            assert {t.name for t in tools} == EXPECTED_SHIPPED_TOOLS
        assert router.calls.call_count == 0


def test_cli_auth_status_reports_safely_and_never_discloses_tokens(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """auth status reports configured/expired/unsupported safely without writing or leaking."""
    fake_secret = "FAKE_SUPER_SECRET_TOKEN_DO_NOT_PRINT_999"
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    mcpram_path = _write_private_json(
        tmp_path / ".sas-ram-mcp" / "credentials.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": fake_secret,
            "expires_at": future,
        },
    )

    with caplog.at_level(logging.DEBUG, logger="sas_ram_mcp"):
        # 1. Valid cache -> exit 0, no token printed
        settings_ok = Settings(
            _env_file=None,  # type: ignore[call-arg]
            base_url=BASE_URL,
            mcpram_credentials_file=mcpram_path,
            sas_cli_credentials_file=tmp_path / ".sas" / "credentials.json",
        )
        exit_ok = run_auth_status(settings_ok, as_json=True)
        out_ok = capsys.readouterr()
        assert exit_ok == 0
        parsed = json.loads(out_ok.out)
        assert parsed["selected_provider"] == "mcpram_cache"
        assert parsed["usable_credential"] is True
        assert parsed["endpoint_compatibility"] == "compatible"
        assert fake_secret not in out_ok.out
        assert fake_secret not in out_ok.err

        # 2. No credentials -> exit 1, does not write cache files
        missing_mcpram = tmp_path / "never_created" / "credentials.json"
        settings_missing = Settings(
            _env_file=None,  # type: ignore[call-arg]
            base_url=BASE_URL,
            access_token=SecretStr("   "),
            mcpram_credentials_file=missing_mcpram,
            sas_cli_credentials_file=tmp_path / "missing_sas.json",
        )
        payload_missing, exit_missing = format_auth_status_payload(settings_missing)
        assert exit_missing == 1
        assert payload_missing["selected_provider"] == "none"
        assert payload_missing["usable_credential"] is False
        assert not missing_mcpram.exists()

    assert fake_secret not in caplog.text


def test_cli_subprocess_auth_status_isolated_home(tmp_path: Path) -> None:
    """Running CLI 'auth status' with isolated HOME never writes files and exits 1 when empty."""
    proc = subprocess.run(
        [sys.executable, "-m", "sas_ram_mcp", "auth", "status"],
        cwd=tmp_path,
        env={
            "HOME": str(tmp_path),
            "PATH": "",
            "SAS_RAM_BASE_URL": BASE_URL,
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 1
    assert "Selected provider     : none" in proc.stdout
    assert not (tmp_path / ".sas-ram-mcp").exists()
    assert not (tmp_path / ".sas").exists()


async def test_security_regression_cached_token_absent_from_all_surfaces(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Distinctive cached token never appears in stdout, stderr, repr, exceptions, MCP, or logs."""
    fake_secret = "UNIQUE_CACHED_TOKEN_SECRET_VALUE_424242"
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    mcpram_path = _write_private_json(
        tmp_path / ".sas-ram-mcp" / "credentials.json",
        {
            "version": 1,
            "endpoint": "https://ram.example.com",
            "access_token": fake_secret,
            "expires_at": future,
        },
    )
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        mcpram_credentials_file=mcpram_path,
        sas_cli_credentials_file=tmp_path / ".sas" / "credentials.json",
    )

    with caplog.at_level(logging.DEBUG, logger="sas_ram_mcp"):
        run_auth_status(settings, as_json=False)
        with respx.mock(assert_all_called=True) as router:
            router.get(f"{BASE_URL}/").mock(
                return_value=httpx.Response(
                    401,
                    json={
                        "errorCode": 401,
                        "message": f"Rejected Bearer {fake_secret}",
                        "details": [f"token={fake_secret}"],
                    },
                )
            )
            async with RAMClient(settings) as ram_client:
                assert fake_secret not in repr(ram_client)
                assert fake_secret not in repr(settings)
                server = create_server(settings, ram_client=ram_client)
                async with Client(server) as client:
                    res = await client.call_tool("ram_status", {}, raise_on_error=False)
                    assert res.is_error is True
                    mcp_err = res.content[0].text  # type: ignore[union-attr]
                    assert fake_secret not in mcp_err

    captured = capsys.readouterr()
    assert fake_secret not in captured.out
    assert fake_secret not in captured.err
    assert fake_secret not in caplog.text
