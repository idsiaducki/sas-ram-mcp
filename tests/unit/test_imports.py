"""Package import, version, and configuration metadata smoke tests."""

from __future__ import annotations

import importlib
import subprocess
import sys
import tomllib
from pathlib import Path

import sas_ram_mcp
from sas_ram_mcp.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_package_imports() -> None:
    """All core modules import cleanly without side effects."""
    modules = [
        "sas_ram_mcp",
        "sas_ram_mcp.__main__",
        "sas_ram_mcp.auth",
        "sas_ram_mcp.config",
        "sas_ram_mcp.credentials",
        "sas_ram_mcp.errors",
        "sas_ram_mcp.login",
        "sas_ram_mcp.main",
        "sas_ram_mcp.ram_client",
        "sas_ram_mcp.ram_client.client",
        "sas_ram_mcp.ram_client.models",
        "sas_ram_mcp.remote_auth",
        "sas_ram_mcp.server",
        "sas_ram_mcp.tools",
        "sas_ram_mcp.tools._errors",
        "sas_ram_mcp.tools.discovery",
        "sas_ram_mcp.tools.queries",
        "sas_ram_mcp.tools.schemas",
        "sas_ram_mcp.tools.sources",
        "sas_ram_mcp.tools.status",
        "sas_ram_mcp.tools.writes",
    ]
    for module_name in modules:
        imported = importlib.import_module(module_name)
        assert imported is not None


def test_package_version_classifier_and_cli_version_consistency() -> None:
    """Package metadata, __version__, and CLI --version all report 1.0.1 consistently."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["version"] == "1.0.1"
    assert sas_ram_mcp.__version__ == "1.0.1"
    classifiers = project["classifiers"]
    assert not any("Pre-Alpha" in item for item in classifiers)
    assert "Development Status :: 5 - Production/Stable" in classifiers

    res = subprocess.run(
        [sys.executable, "-m", "sas_ram_mcp", "--version"],
        text=True,
        capture_output=True,
        check=True,
    )
    assert res.stdout.strip() == "sas-ram-mcp 1.0.1"


def test_auth_mode_description_recommends_oauth_proxy_for_saslogon() -> None:
    """SAS_RAM_MCP_AUTH_MODE description identifies oauth-proxy as recommended for SASLogon."""
    field = Settings.model_fields["mcp_auth_mode"]
    assert field.default == "resource-server"
    desc = (field.description or "").lower()
    assert "oauth-proxy" in desc
    assert "recommended for sas viya / saslogon" in desc
    assert "alternative profile" in desc
    assert "(recommended default" not in desc
