"""Contract test ensuring docs/openapi-coverage.md stays in sync with spec and tools."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from fastmcp import Client
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools.registry import (
    SHIPPED_TOOL_SPECS,
    ToolRiskClass,
    get_registered_tool_specs,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_openapi_coverage.py"
COVERAGE_DOC = REPO_ROOT / "docs" / "openapi-coverage.md"
SPEC_PATH = REPO_ROOT / "spec" / "SASRetrievalAgentManager-v1-openapi.yml"


def _load_coverage_module() -> object:
    spec = importlib.util.spec_from_file_location("generate_openapi_coverage", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


async def test_openapi_coverage_matrix_is_fresh_and_matches_registered_tools() -> None:
    """docs/openapi-coverage.md must match every registered MCP tool and the OpenAPI spec."""
    assert SCRIPT_PATH.is_file()
    assert COVERAGE_DOC.is_file()

    actual = COVERAGE_DOC.read_text(encoding="utf-8")
    if SPEC_PATH.is_file():
        module = _load_coverage_module()
        expected = module.render_coverage_markdown()  # type: ignore[attr-defined]
        assert actual == expected, (
            "docs/openapi-coverage.md is out of date; re-run scripts/generate_openapi_coverage.py"
        )

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1",
        access_token=SecretStr("coverage-check-token"),
    )
    server = create_server(settings)
    registered_specs = get_registered_tool_specs(server)
    async with Client(server) as client:
        listed_names = {tool.name for tool in await client.list_tools()}

    assert set(registered_specs.keys()) == listed_names
    assert set(registered_specs.keys()) == {
        spec.name
        for spec in SHIPPED_TOOL_SPECS
        if spec.risk_class in (ToolRiskClass.READ_ONLY, ToolRiskClass.EXECUTION)
    }

    write_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url="https://ram.example.com/SASRetrievalAgentManager/api/v1",
        access_token=SecretStr("coverage-check-token"),
        enable_write=True,
    )
    write_server = create_server(write_settings)
    write_registered_specs = get_registered_tool_specs(write_server)
    async with Client(write_server) as client:
        write_listed_names = {tool.name for tool in await client.list_tools()}

    assert set(write_registered_specs.keys()) == write_listed_names
    assert set(write_registered_specs.keys()) == {spec.name for spec in SHIPPED_TOOL_SPECS}

    # Verify every registered tool appears in docs/openapi-coverage.md alongside its operationId.
    for tool_name, tool_spec in write_registered_specs.items():
        assert f"`{tool_name}`" in actual
        assert f"`{tool_spec.operation_id}`" in actual
        assert f"`{tool_spec.risk_class.value}`" in actual
