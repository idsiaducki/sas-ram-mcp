"""Read-only Sources MCP tools (`ram_list_sources`, `ram_get_source`,
`ram_list_source_files`, `ram_get_source_file`)."""

from fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import SasRamMcpError
from sas_ram_mcp.tools._errors import get_ram_client, translate_tool_error
from sas_ram_mcp.tools.registry import (
    RAM_GET_SOURCE_FILE_SPEC,
    RAM_GET_SOURCE_SPEC,
    RAM_LIST_SOURCE_FILES_SPEC,
    RAM_LIST_SOURCES_SPEC,
    register_risk_gated_tool,
)
from sas_ram_mcp.tools.schemas import (
    RamSourceFileListResult,
    RamSourceFileResult,
    RamSourceListResult,
    RamSourceResult,
)


def register_milestone_2d_sources_tools(
    mcp: FastMCP,
    settings: Settings | None = None,
) -> None:
    """Register Milestone 2D read-only source and source-file metadata tools on ``mcp``."""

    async def ram_list_sources(
        ctx: Context,
        limit: int = 10,
        start: int = 0,
        sort_by: str | None = None,
    ) -> RamSourceListResult:
        """List SAS RAM sources with unconditional secret redaction and URI sanitization."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_sources(limit=limit, start=start, sort_by=sort_by)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_sources") from exc
        return RamSourceListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_SOURCES_SPEC,
        description=(
            "List SAS Retrieval Agent Manager sources (GET /sources). Restricted to "
            "authorized users in SAS RAM; unauthorized callers receive a sanitized HTTP 403 "
            "error. Secrets fields and nested credentials are unconditionally redacted, and "
            "embedded userinfo is stripped from remote_uri. Supports optional sort_by (maps "
            "to OpenAPI sortBy: name, insertTimestamp, updateTimestamp) and single-page "
            "pagination via limit (OpenAPI default 10; MCPRAM local policy max 50) and "
            "start (>= 0, default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_sources,
    )

    async def ram_get_source(
        ctx: Context,
        source_id: str,
    ) -> RamSourceResult:
        """Fetch a single SAS RAM source by ID with unconditional secret redaction."""
        client = get_ram_client(ctx)
        try:
            source = await client.get_source(source_id=source_id)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_get_source") from exc
        return RamSourceResult.from_source(source)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_GET_SOURCE_SPEC,
        description=(
            "Get a SAS Retrieval Agent Manager source by ID (GET /sources/{sourceId}). "
            "Restricted to authorized users in SAS RAM (HTTP 403 expected when unauthorized). "
            "Validates source_id locally before any request. Unconditionally redacts secrets "
            "and nested credentials and strips embedded userinfo from remote_uri."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_get_source,
    )

    async def ram_list_source_files(
        ctx: Context,
        source_id: str,
        limit: int = 10,
        start: int = 0,
        sort_by: str | None = None,
    ) -> RamSourceFileListResult:
        """List file metadata records for a SAS RAM source."""
        client = get_ram_client(ctx)
        try:
            response = await client.list_source_files(
                source_id=source_id,
                limit=limit,
                start=start,
                sort_by=sort_by,
            )
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_list_source_files") from exc
        return RamSourceFileListResult.from_collection_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_LIST_SOURCE_FILES_SPEC,
        description=(
            "List file metadata for a specific SAS Retrieval Agent Manager source "
            "(GET /sources/{sourceId}/files). Restricted to authorized users in SAS RAM "
            "(HTTP 403 expected when unauthorized). Validates source_id locally before any "
            "request. Supports optional sort_by (maps to OpenAPI sortBy: sourceFileId, "
            "filepath, insertTimestamp, updateTimestamp) and single-page pagination via "
            "limit (OpenAPI default 10; MCPRAM local policy max 50) and start (>= 0, default 0)."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_list_source_files,
    )

    async def ram_get_source_file(
        ctx: Context,
        source_id: str,
        file_id: str,
    ) -> RamSourceFileResult:
        """Get metadata for a single file belonging to a SAS RAM source."""
        client = get_ram_client(ctx)
        try:
            source_file = await client.get_source_file(source_id=source_id, file_id=file_id)
        except (SasRamMcpError, ValidationError) as exc:
            raise translate_tool_error(exc, tool_name="ram_get_source_file") from exc
        return RamSourceFileResult.from_source_file(source_file)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_GET_SOURCE_FILE_SPEC,
        description=(
            "Get file metadata for a single file in a SAS Retrieval Agent Manager source "
            "(GET /sources/{sourceId}/files/{fileId}; metadata only). Restricted to "
            "authorized users in SAS RAM (HTTP 403 expected when unauthorized). Validates "
            "source_id and file_id locally before any request."
        ),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_get_source_file,
    )
