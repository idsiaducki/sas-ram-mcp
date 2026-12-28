"""Discovery MCP tools (`ram_list_agents`, `ram_list_collections`, `ram_list_llms`,
`ram_list_query_sessions`, `ram_list_tags`)."""

from fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import SasRamMcpError
from sas_ram_mcp.tools._errors import get_ram_client, translate_tool_error
from sas_ram_mcp.tools.registry import (
    RAM_LIST_AGENTS_SPEC,
    RAM_LIST_COLLECTIONS_SPEC,
    RAM_LIST_LLMS_SPEC,
    RAM_LIST_QUERY_SESSIONS_SPEC,
    RAM_LIST_TAGS_SPEC,
    register_risk_gated_tool,
)
from sas_ram_mcp.tools.schemas import (
    RamAgentListResult,
    RamCollectionListResult,
    RamLlmListResult,
    RamQuerySessionListResult,
    RamTagListResult,
)


def register_discovery_tools(mcp: FastMCP, settings: Settings | None = None) -> None:
    """Register Milestone 1 discovery tools on ``mcp``."""

    async def ram_list_agents(
        ctx: Context,
        filter: str | None = None,
        limit: int = 50,
        start: int = 0,
    ) -> RamAgentListResult:
        """List agents from SAS RAM."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_agents(filter=filter, limit=limit, start=start)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_agents") from exc
        return RamAgentListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_AGENTS_SPEC,
        description=(
            "Discover available SAS Retrieval Agent Manager agents and obtain an agent ID "
            "before querying an agent (GET /agents). Do not repeatedly list agents when a "
            "valid agent ID is already known in the current interaction. Supports optional "
            "filter and offset pagination via limit (1 to 100, default 50) and start "
            "(>= 0, default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_agents,
    )

    async def ram_list_collections(
        ctx: Context,
        filter: str | None = None,
        limit: int = 50,
        start: int = 0,
    ) -> RamCollectionListResult:
        """List collections from SAS RAM."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_collections(filter=filter, limit=limit, start=start)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_collections") from exc
        return RamCollectionListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_COLLECTIONS_SPEC,
        description=(
            "Discover searchable SAS Retrieval Agent Manager collections and obtain "
            "collection IDs (GET /collections). Do not repeatedly list collections when "
            "IDs are already known in the current interaction. Supports optional filter "
            "and offset pagination via limit (1 to 100, default 50) and start (>= 0, "
            "default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_collections,
    )


def register_milestone_2a_discovery_tools(
    mcp: FastMCP,
    settings: Settings | None = None,
) -> None:
    """Register Milestone 2A low-sensitivity discovery tools on ``mcp``."""

    async def ram_list_llms(
        ctx: Context,
        filter: str | None = None,
        limit: int = 50,
        start: int = 0,
    ) -> RamLlmListResult:
        """List available LLM configurations from SAS RAM."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_llms(filter=filter, limit=limit, start=start)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_llms") from exc
        return RamLlmListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_LLMS_SPEC,
        description=(
            "List available SAS Retrieval Agent Manager LLM configurations (GET /llms). "
            "Returns minimized metadata (id, name, description, type) for a single page "
            "without auto-pagination. Supports optional filter (OpenAPI documents attributes "
            "id and name) and offset pagination via limit (1 to 100, default 50) and start "
            "(>= 0, default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_llms,
    )

    async def ram_list_query_sessions(
        ctx: Context,
        filter: str | None = None,
        limit: int = 50,
        start: int = 0,
        sort_by: str | None = None,
    ) -> RamQuerySessionListResult:
        """List available query sessions from SAS RAM."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_query_sessions(
                filter=filter,
                limit=limit,
                start=start,
                sort_by=sort_by,
            )
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_query_sessions") from exc
        return RamQuerySessionListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_QUERY_SESSIONS_SPEC,
        description=(
            "List SAS Retrieval Agent Manager query sessions (GET /querySessions). "
            "Returns minimized session metadata (id, title, insert_timestamp, "
            "update_timestamp) for a single page without auto-pagination. Supports optional "
            "filter (OpenAPI documents attributes id and title), sort_by (maps to OpenAPI "
            "sortBy; supported attributes include id, title, insertTimestamp, and "
            "updateTimestamp), and offset pagination via limit (1 to 100, default 50) and "
            "start (>= 0, default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_query_sessions,
    )

    async def ram_list_tags(
        ctx: Context,
        filter: str | None = None,
        limit: int = 50,
        start: int = 0,
    ) -> RamTagListResult:
        """List available source file tags from SAS RAM."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_tags(filter=filter, limit=limit, start=start)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_tags") from exc
        return RamTagListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_TAGS_SPEC,
        description=(
            "List SAS Retrieval Agent Manager source file tags (GET /tags). "
            "Returns minimized tag metadata (id, name, description, source_id) for a single "
            "page without auto-pagination. Supports optional filter (OpenAPI documents "
            "attributes id, name, and sourceId) and offset pagination via limit (1 to 100, "
            "default 50) and start (>= 0, default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_tags,
    )
