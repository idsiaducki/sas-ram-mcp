"""Tests for the risk-aware tool registration framework and defense-in-depth gates."""

from __future__ import annotations

import httpx
import pytest
import respx
from _expected_tools import EXPECTED_SHIPPED_TOOLS, EXPECTED_WRITE_TOOLS
from fastmcp import Client, Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import PolicyDisabledError
from sas_ram_mcp.ram_client import RAMClient
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools.registry import (
    EXCLUDED_OPERATIONS,
    EXCLUDED_REQUEST_VARIANTS,
    SHIPPED_TOOL_SPECS,
    ToolRegistrationSpec,
    ToolRiskClass,
    enforce_risk_gate,
    get_registered_tool_specs,
    is_risk_class_enabled,
    register_risk_gated_tool,
    wrap_risk_gated_handler,
)

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"

# Synthetic test-only specs (never shipped in src/).
_SYNTHETIC_WRITE_SPEC = ToolRegistrationSpec(
    name="ram_synthetic_write_test",
    operation_id="createTag",
    risk_class=ToolRiskClass.WRITE,
    method="POST",
    path="/tags",
    milestone="test",
)
_SYNTHETIC_DESTRUCTIVE_SPEC = ToolRegistrationSpec(
    name="ram_synthetic_destructive_test",
    operation_id="deleteTag",
    risk_class=ToolRiskClass.DESTRUCTIVE,
    method="DELETE",
    path="/tags/{tagId}",
    milestone="test",
)


def _settings(*, enable_write: bool = False, enable_destructive: bool = False) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr("synthetic-test-token"),
        enable_write=enable_write,
        enable_destructive=enable_destructive,
    )


def _register_synthetic_tools(mcp: FastMCP, settings: Settings) -> None:
    async def _write_handler(ctx: Context) -> dict[str, str]:
        _ = ctx
        return {"status": "wrote"}

    async def _destructive_handler(ctx: Context) -> dict[str, str]:
        _ = ctx
        return {"status": "deleted"}

    register_risk_gated_tool(
        mcp,
        settings,
        spec=_SYNTHETIC_WRITE_SPEC,
        description="Synthetic test-only WRITE tool.",
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        handler=_write_handler,
    )
    register_risk_gated_tool(
        mcp,
        settings,
        spec=_SYNTHETIC_DESTRUCTIVE_SPEC,
        description="Synthetic test-only DESTRUCTIVE tool.",
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        handler=_destructive_handler,
    )


@pytest.mark.parametrize(
    ("enable_write", "enable_destructive", "expect_write", "expect_destructive"),
    [
        (False, False, False, False),
        (True, False, True, False),
        (False, True, False, False),
        (True, True, True, True),
    ],
)
async def test_risk_gated_registration_matrix(
    enable_write: bool,
    enable_destructive: bool,
    expect_write: bool,
    expect_destructive: bool,
) -> None:
    """WRITE and DESTRUCTIVE tools register strictly according to gate combinations."""
    cfg = _settings(enable_write=enable_write, enable_destructive=enable_destructive)
    assert is_risk_class_enabled(ToolRiskClass.READ_ONLY, cfg) is True
    assert is_risk_class_enabled(ToolRiskClass.EXECUTION, cfg) is True
    assert is_risk_class_enabled(ToolRiskClass.WRITE, cfg) is expect_write
    assert is_risk_class_enabled(ToolRiskClass.DESTRUCTIVE, cfg) is expect_destructive

    server = create_server(cfg)
    _register_synthetic_tools(server, cfg)
    async with Client(server) as client:
        names = {t.name for t in await client.list_tools()}

    assert (_SYNTHETIC_WRITE_SPEC.name in names) is expect_write
    assert (_SYNTHETIC_DESTRUCTIVE_SPEC.name in names) is expect_destructive
    # READ_ONLY and EXECUTION tools remain registered regardless of write/destructive gates.
    for shipped in SHIPPED_TOOL_SPECS:
        if shipped.risk_class in (ToolRiskClass.READ_ONLY, ToolRiskClass.EXECUTION):
            assert shipped.name in names
        elif shipped.risk_class is ToolRiskClass.WRITE:
            assert (shipped.name in names) is expect_write


@pytest.mark.parametrize(
    ("spec", "enable_write", "enable_destructive"),
    [
        (_SYNTHETIC_WRITE_SPEC, False, False),
        (_SYNTHETIC_WRITE_SPEC, False, True),
        (_SYNTHETIC_DESTRUCTIVE_SPEC, False, False),
        (_SYNTHETIC_DESTRUCTIVE_SPEC, True, False),
        (_SYNTHETIC_DESTRUCTIVE_SPEC, False, True),
    ],
)
async def test_call_time_defense_in_depth_refusal_before_upstream_request(
    spec: ToolRegistrationSpec,
    enable_write: bool,
    enable_destructive: bool,
) -> None:
    """Disabled WRITE/DESTRUCTIVE handlers refuse at call time before any HTTP request."""
    disabled_cfg = _settings(enable_write=enable_write, enable_destructive=enable_destructive)
    enabled_cfg = _settings(enable_write=True, enable_destructive=True)
    called_upstream = False

    with respx.mock(assert_all_called=False) as router:
        router.route().mock(return_value=httpx.Response(200, json={"ok": True}))

        # 1. Direct PolicyDisabledError check via enforce_risk_gate & unwrapped handler.
        with pytest.raises(PolicyDisabledError):
            enforce_risk_gate(spec.risk_class, disabled_cfg, tool_name=spec.name)

        async def _raw_handler() -> str:
            nonlocal called_upstream
            called_upstream = True
            async with RAMClient(disabled_cfg) as ram_client:
                await ram_client.get_root()
            return "should-not-run"

        guarded_direct = wrap_risk_gated_handler(
            _raw_handler,
            spec=spec,
            settings=disabled_cfg,
            translate_errors=False,
        )
        with pytest.raises(PolicyDisabledError):
            await guarded_direct()

        assert called_upstream is False
        assert router.calls.call_count == 0

        # 2. MCP-layer defense in depth: tool registered while enabled, but runtime lifespan
        #    settings have the gate disabled -> must fail with [policy_disabled], 0 HTTP calls.
        server = create_server(disabled_cfg)

        async def _mcp_handler(ctx: Context) -> dict[str, str]:
            nonlocal called_upstream
            called_upstream = True
            _ = ctx
            async with RAMClient(disabled_cfg) as ram_client:
                await ram_client.get_root()
            return {"status": "should-not-run"}

        register_risk_gated_tool(
            server,
            enabled_cfg,
            spec=spec,
            description="Synthetic call-time refusal test tool.",
            annotations=ToolAnnotations(
                read_only_hint=False,
                destructive_hint=(spec.risk_class is ToolRiskClass.DESTRUCTIVE),
                idempotent_hint=False,
                open_world_hint=True,
            ),
            handler=_mcp_handler,
        )

        async with Client(server) as client:
            result = await client.call_tool(spec.name, {}, raise_on_error=False)

        assert result.is_error is True
        err_text = result.content[0].text  # type: ignore[union-attr]
        assert "policy_disabled" in err_text
        assert spec.name in err_text
        assert called_upstream is False
        assert router.calls.call_count == 0


def test_shipped_tool_specs_match_expected_tools_and_safe_risk_classes() -> None:
    """SHIPPED_TOOL_SPECS matches default + opt-in WRITE sets with zero DESTRUCTIVE tools."""
    shipped_names = {spec.name for spec in SHIPPED_TOOL_SPECS}
    expected_all = EXPECTED_SHIPPED_TOOLS | EXPECTED_WRITE_TOOLS
    assert shipped_names == expected_all
    assert len(SHIPPED_TOOL_SPECS) == len(expected_all)
    default_names = {
        spec.name
        for spec in SHIPPED_TOOL_SPECS
        if spec.risk_class in (ToolRiskClass.READ_ONLY, ToolRiskClass.EXECUTION)
    }
    write_names = {
        spec.name for spec in SHIPPED_TOOL_SPECS if spec.risk_class is ToolRiskClass.WRITE
    }
    assert default_names == EXPECTED_SHIPPED_TOOLS
    assert write_names == EXPECTED_WRITE_TOOLS
    for spec in SHIPPED_TOOL_SPECS:
        assert spec.risk_class is not ToolRiskClass.DESTRUCTIVE


async def test_shipped_tools_declare_risk_class_operation_id_and_exclude_admin_variants() -> None:
    """All registered tools declare valid risk classes & operationIds; excluded ones are absent."""
    default_server = create_server(_settings(enable_write=False, enable_destructive=False))
    default_registered = get_registered_tool_specs(default_server)
    async with Client(default_server) as client:
        default_listed = {t.name for t in await client.list_tools()}
    assert set(default_registered.keys()) == default_listed
    assert default_listed == EXPECTED_SHIPPED_TOOLS

    server = create_server(_settings(enable_write=True, enable_destructive=True))
    registered = get_registered_tool_specs(server)

    async with Client(server) as client:
        listed_names = {t.name for t in await client.list_tools()}

    assert set(registered.keys()) == listed_names
    assert set(registered.keys()) == EXPECTED_SHIPPED_TOOLS | EXPECTED_WRITE_TOOLS

    for spec in registered.values():
        assert isinstance(spec.risk_class, ToolRiskClass)
        assert spec.operation_id
        assert spec.operation_id not in EXCLUDED_OPERATIONS
        assert spec.request_variant not in EXCLUDED_REQUEST_VARIANTS
        assert spec.operation_id != "updateSourceTriggerAutomation"
        assert spec.request_variant != "agentAgentQueryRequest"
        # No DESTRUCTIVE tools are shipped.
        assert spec.risk_class is not ToolRiskClass.DESTRUCTIVE

    assert registered["ram_status"].risk_class is ToolRiskClass.READ_ONLY
    assert registered["ram_status"].operation_id == "root"
    assert registered["ram_list_agents"].risk_class is ToolRiskClass.READ_ONLY
    assert registered["ram_list_agents"].operation_id == "getAgents"
    assert registered["ram_list_collections"].risk_class is ToolRiskClass.READ_ONLY
    assert registered["ram_list_collections"].operation_id == "getCollections"
    assert registered["ram_query_agent"].risk_class is ToolRiskClass.EXECUTION
    assert registered["ram_query_agent"].operation_id == "createQuery"
    assert registered["ram_query_collections"].risk_class is ToolRiskClass.EXECUTION
    assert registered["ram_query_collections"].operation_id == "createQuery"


def test_register_risk_gated_tool_rejects_excluded_admin_operations_and_variants() -> None:
    """Framework itself refuses to register ADMIN_OR_UNSUPPORTED operations or variants."""
    mcp = FastMCP("exclusion-test")
    cfg = _settings(enable_write=True, enable_destructive=True)

    async def _noop() -> str:
        return "nope"

    ann = ToolAnnotations(read_only_hint=False, destructive_hint=False)

    with pytest.raises(ValueError, match="ADMIN_OR_UNSUPPORTED"):
        register_risk_gated_tool(
            mcp,
            cfg,
            spec=ToolRegistrationSpec(
                name="ram_trigger_automation",
                operation_id="updateSourceTriggerAutomation",
                risk_class=ToolRiskClass.WRITE,
                method="PUT",
                path="/sources/{sourceId}/triggerAutomation",
                milestone="excluded",
            ),
            description="Excluded",
            annotations=ann,
            handler=_noop,
        )

    with pytest.raises(ValueError, match="ADMIN_OR_UNSUPPORTED"):
        register_risk_gated_tool(
            mcp,
            cfg,
            spec=ToolRegistrationSpec(
                name="ram_query_a2a",
                operation_id="createQuery",
                risk_class=ToolRiskClass.EXECUTION,
                method="POST",
                path="/query",
                milestone="excluded",
                request_variant="agentAgentQueryRequest",
            ),
            description="Excluded",
            annotations=ann,
            handler=_noop,
        )
