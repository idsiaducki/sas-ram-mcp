"""FastMCP server assembly, lifecycle ownership, and stdio entry-point tests."""

import sys
from pathlib import Path
from unittest.mock import patch

import respx
from _expected_tools import EXPECTED_SHIPPED_TOOLS
from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.main import build_parser
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools import MILESTONE_1_TOOLS


async def test_server_exposes_only_milestone_1_tools_and_safe_metadata() -> None:
    """Only approved read-only/query tools are exposed, with safe annotations."""
    secret = "tok_must_not_appear_in_metadata"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1",
        access_token=SecretStr(secret),
    )

    with respx.mock(assert_all_called=False) as router:
        server = create_server(settings)
        async with Client(server) as client:
            tools = await client.list_tools()

        assert router.calls.call_count == 0

    tool_names = {t.name for t in tools}
    assert tool_names == EXPECTED_SHIPPED_TOOLS
    assert set(MILESTONE_1_TOOLS).issubset(tool_names)

    by_name = {tool.name: tool for tool in tools}
    for name in ("ram_status", "ram_list_agents", "ram_list_collections"):
        ann = by_name[name].annotations
        assert ann is not None
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False

    for name in ("ram_query_agent", "ram_query_collections"):
        ann = by_name[name].annotations
        assert ann is not None
        assert ann.read_only_hint is False
        assert ann.destructive_hint is False
        assert ann.idempotent_hint is False

    for tool in tools:
        desc = tool.description or ""
        lower_desc = desc.lower()
        assert desc.strip() != ""
        assert secret not in desc
        assert "SecretStr" not in desc
        assert "customer-specific-marker" not in lower_desc
        assert "internal-environment.example.invalid" not in lower_desc
        assert "credentials.json" not in lower_desc

    assert "availability" in (by_name["ram_status"].description or "").lower()
    assert "do not repeatedly list agents" in (by_name["ram_list_agents"].description or "").lower()
    assert (
        "do not repeatedly list collections"
        in (by_name["ram_list_collections"].description or "").lower()
    )

    agent_desc = (by_name["ram_query_agent"].description or "").lower()
    assert "preferred" in agent_desc
    assert "do not automatically query collections" in agent_desc
    assert "synchronous=true" in agent_desc
    assert "persistent=true" in agent_desc
    assert "persistent=false" in agent_desc

    col_desc = (by_name["ram_query_collections"].description or "").lower()
    assert "fallback" in col_desc
    assert "do not query a collection redundantly" in col_desc
    assert "synchronous=true" in col_desc
    assert "persistent=true" in col_desc
    assert "persistent=false" in col_desc


async def test_server_shutdown_closes_owned_ram_client() -> None:
    """When ram_client is not injected, server lifespan creates and closes one RAMClient."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1",
    )
    created_clients: list[RAMClient] = []
    real_ram_client = RAMClient

    def _capture_client(cfg: Settings) -> RAMClient:
        instance = real_ram_client(cfg)
        created_clients.append(instance)
        return instance

    with patch("sas_ram_mcp.server.RAMClient", side_effect=_capture_client):
        server = create_server(settings)
        async with Client(server) as client:
            assert len(created_clients) == 1
            assert created_clients[0].is_closed is False
            await client.list_tools()

    assert len(created_clients) == 1
    assert created_clients[0].is_closed is True


async def test_server_does_not_close_injected_ram_client() -> None:
    """Caller retains ownership of an injected RAMClient across server shutdown."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1",
    )
    async with RAMClient(settings) as injected_client:
        server = create_server(settings, ram_client=injected_client)
        async with Client(server) as client:
            await client.list_tools()
            assert injected_client.is_closed is False

        # Server exited, injected client must still be open for caller management
        assert injected_client.is_closed is False

    assert injected_client.is_closed is True


def test_cli_parser_supports_stdio_transport() -> None:
    """CLI parser defaults to stdio and accepts --transport stdio."""
    parser = build_parser()
    assert parser.parse_args([]).transport == "stdio"
    assert parser.parse_args(["--transport", "stdio"]).transport == "stdio"


async def test_stdio_subprocess_lists_tools_and_fails_safely_without_base_url(
    tmp_path: Path,
) -> None:
    """Subprocess stdio server starts without SAS_RAM_BASE_URL and fails safely on tool calls."""
    transport = StdioTransport(
        command=sys.executable,
        args=["-m", "sas_ram_mcp", "--transport", "stdio"],
        env={
            "HOME": str(tmp_path),
            "PATH": "",
            "SAS_RAM_BASE_URL": "",
            "SAS_RAM_VERIFY_SSL": "true",
            "SAS_RAM_MCP_ENABLE_WRITE": "false",
            "SAS_RAM_MCP_ENABLE_DESTRUCTIVE": "false",
        },
        keep_alive=False,
    )

    async with Client(transport, timeout=10.0) as client:
        tools = await client.list_tools()
        assert {tool.name for tool in tools} == EXPECTED_SHIPPED_TOOLS

        result = await client.call_tool("ram_status", {}, raise_on_error=False)
        assert result.is_error is True
        error_text = result.content[0].text  # type: ignore[union-attr]
        assert "configuration_error" in error_text
        assert "SAS_RAM_BASE_URL" in error_text
