"""Package import smoke tests."""

import importlib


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
