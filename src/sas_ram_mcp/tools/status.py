"""Status MCP tool registration (`ram_status`)."""

from fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import SasRamMcpError
from sas_ram_mcp.tools._errors import get_ram_client, translate_tool_error
from sas_ram_mcp.tools.registry import RAM_STATUS_SPEC, register_risk_gated_tool
from sas_ram_mcp.tools.schemas import RamStatusResult


def register_status_tools(mcp: FastMCP, settings: Settings | None = None) -> None:
    """Register Milestone 1 status tools on ``mcp``."""

    async def ram_status(ctx: Context) -> RamStatusResult:
        """Verify SAS RAM API reachability and return root endpoint metadata."""
        client = get_ram_client(ctx)
        try:
            root = await client.get_root()
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_status") from exc
        return RamStatusResult.from_root_response(root)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_STATUS_SPEC,
        description=(
            "Use only to verify SAS Retrieval Agent Manager API availability and status "
            "(GET /), returning safe service version and link metadata. Requires no input "
            "parameters."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_status,
    )
