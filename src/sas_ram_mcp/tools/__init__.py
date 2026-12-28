"""MCP tool registration helpers for SAS RAM MCP Server."""

from fastmcp import FastMCP

from sas_ram_mcp.config import Settings
from sas_ram_mcp.tools.discovery import (
    register_discovery_tools,
    register_milestone_2a_discovery_tools,
)
from sas_ram_mcp.tools.observability import register_milestone_2c_observability_tools
from sas_ram_mcp.tools.queries import (
    register_milestone_2b_query_history_tools,
    register_query_tools,
)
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
from sas_ram_mcp.tools.schemas import (
    RamAgentListResult,
    RamAgentSummary,
    RamAsyncQueryResult,
    RamCollectionListResult,
    RamCollectionSummary,
    RamCreatedLocalSourceResult,
    RamCreatedTagResult,
    RamLinkResult,
    RamLlmCallItem,
    RamLlmCallListResult,
    RamLlmListResult,
    RamLlmSummary,
    RamQueryHistoryItem,
    RamQueryListResult,
    RamQuerySessionListResult,
    RamQuerySessionSummary,
    RamRetrievalCallItem,
    RamRetrievalCallListResult,
    RamSourceFileListResult,
    RamSourceFileResult,
    RamSourceListResult,
    RamSourceResult,
    RamStatusResult,
    RamSyncQueryResult,
    RamTagListResult,
    RamTagSourceFileResult,
    RamTagSummary,
    RamToolCallItem,
    RamToolCallListResult,
    RamUntagSourceFileResult,
    RamUploadedSourceFileResult,
    RamUsageMetadata,
)
from sas_ram_mcp.tools.sources import register_milestone_2d_sources_tools
from sas_ram_mcp.tools.status import register_status_tools
from sas_ram_mcp.tools.writes import register_milestone_3_write_tools

MILESTONE_1_TOOLS: tuple[str, ...] = (
    "ram_status",
    "ram_list_agents",
    "ram_list_collections",
    "ram_query_agent",
    "ram_query_collections",
)


def register_milestone_1_tools(mcp: FastMCP, settings: Settings | None = None) -> None:
    """Register only the five Milestone 1 tools on ``mcp``."""
    register_status_tools(mcp, settings)
    register_discovery_tools(mcp, settings)
    register_query_tools(mcp, settings)


def register_all_tools(mcp: FastMCP, settings: Settings | None = None) -> None:
    """Register all shipped Milestone 1, Milestone 2, and gated Milestone 3 tools on ``mcp``."""
    register_milestone_1_tools(mcp, settings)
    register_milestone_2a_discovery_tools(mcp, settings)
    register_milestone_2b_query_history_tools(mcp, settings)
    register_milestone_2c_observability_tools(mcp, settings)
    register_milestone_2d_sources_tools(mcp, settings)
    register_milestone_3_write_tools(mcp, settings)


__all__ = [
    "EXCLUDED_OPERATIONS",
    "EXCLUDED_REQUEST_VARIANTS",
    "MILESTONE_1_TOOLS",
    "SHIPPED_TOOL_SPECS",
    "RamAgentListResult",
    "RamAgentSummary",
    "RamAsyncQueryResult",
    "RamCollectionListResult",
    "RamCollectionSummary",
    "RamCreatedLocalSourceResult",
    "RamCreatedTagResult",
    "RamLinkResult",
    "RamLlmCallItem",
    "RamLlmCallListResult",
    "RamLlmListResult",
    "RamLlmSummary",
    "RamQueryHistoryItem",
    "RamQueryListResult",
    "RamQuerySessionListResult",
    "RamQuerySessionSummary",
    "RamRetrievalCallItem",
    "RamRetrievalCallListResult",
    "RamSourceFileListResult",
    "RamSourceFileResult",
    "RamSourceListResult",
    "RamSourceResult",
    "RamStatusResult",
    "RamSyncQueryResult",
    "RamTagListResult",
    "RamTagSourceFileResult",
    "RamTagSummary",
    "RamToolCallItem",
    "RamToolCallListResult",
    "RamUntagSourceFileResult",
    "RamUploadedSourceFileResult",
    "RamUsageMetadata",
    "ToolRegistrationSpec",
    "ToolRiskClass",
    "enforce_risk_gate",
    "get_registered_tool_specs",
    "is_risk_class_enabled",
    "register_all_tools",
    "register_discovery_tools",
    "register_milestone_1_tools",
    "register_milestone_2a_discovery_tools",
    "register_milestone_2b_query_history_tools",
    "register_milestone_2c_observability_tools",
    "register_milestone_2d_sources_tools",
    "register_milestone_3_write_tools",
    "register_query_tools",
    "register_risk_gated_tool",
    "register_status_tools",
    "wrap_risk_gated_handler",
]
