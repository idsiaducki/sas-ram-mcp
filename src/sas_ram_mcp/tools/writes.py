"""Opt-in Milestone 3 WRITE MCP tools (disabled by default; requires SAS_RAM_MCP_ENABLE_WRITE=true).

Exposes:
- Milestone 3A: ``ram_create_tag``, ``ram_tag_source_file``, ``ram_untag_source_file``
- Milestone 3B: ``ram_upload_source_file``, ``ram_create_local_source``

All tools delegate strictly to ``RAMClient`` (never importing ``httpx``), emit one
sanitized audit log record per call, perform zero automatic retries, and refuse
execution at call time if the write gate is disabled.
"""

from __future__ import annotations

import logging
from typing import Literal

from fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import (
    ConfigurationError,
    PolicyDisabledError,
    RamApiError,
    RamAuthenticationError,
    RamResponseTooLargeError,
    RamTimeoutError,
    RamTransportError,
    SasRamMcpError,
)
from sas_ram_mcp.tools._errors import get_ram_client, translate_tool_error
from sas_ram_mcp.tools.registry import (
    RAM_CREATE_LOCAL_SOURCE_SPEC,
    RAM_CREATE_TAG_SPEC,
    RAM_TAG_SOURCE_FILE_SPEC,
    RAM_UNTAG_SOURCE_FILE_SPEC,
    RAM_UPLOAD_SOURCE_FILE_SPEC,
    register_risk_gated_tool,
)
from sas_ram_mcp.tools.schemas import (
    RamCreatedLocalSourceResult,
    RamCreatedTagResult,
    RamTagSourceFileResult,
    RamUntagSourceFileResult,
    RamUploadedSourceFileResult,
)

audit_logger = logging.getLogger("sas_ram_mcp.audit")


def _classify_error_outcome(exc: SasRamMcpError | ValidationError) -> str:
    if isinstance(exc, ValidationError):
        return "validation_error"
    if isinstance(exc, PolicyDisabledError):
        return "policy_disabled"
    if isinstance(exc, ConfigurationError):
        return "configuration_error"
    if isinstance(exc, RamAuthenticationError):
        return "authentication_error"
    if isinstance(exc, RamResponseTooLargeError):
        return "response_too_large"
    if isinstance(exc, RamApiError):
        return "api_error"
    if isinstance(exc, RamTimeoutError):
        return "timeout_error"
    if isinstance(exc, RamTransportError):
        return "transport_error"
    return "client_error"


def _emit_write_audit(
    *,
    tool_name: str,
    operation_id: str,
    outcome: str,
    status_code: int | None,
    correlation_id: str | None,
) -> None:
    """Emit one sanitized audit log record per WRITE call.

    Never logs request bodies, file content, filenames, names, descriptions,
    tokens, headers, or user identity.
    """
    audit_logger.info(
        "write_audit tool=%s operation=%s outcome=%s status=%s correlation_id=%s",
        tool_name,
        operation_id,
        outcome,
        status_code if status_code is not None else "none",
        correlation_id if correlation_id else "none",
    )


def register_milestone_3_write_tools(
    mcp: FastMCP,
    settings: Settings | None = None,
) -> None:
    """Register opt-in Milestone 3A + 3B WRITE tools on ``mcp`` when ``enable_write=True``."""

    async def ram_create_tag(
        ctx: Context,
        name: str,
        description: str | None = None,
        source_id: str | None = None,
    ) -> RamCreatedTagResult:
        """Create a global or source-scoped tag in SAS RAM (POST /tags)."""
        client = get_ram_client(ctx)
        try:
            response = await client.create_tag(
                name=name,
                description=description,
                source_id=source_id,
            )
        except (SasRamMcpError, ValidationError) as exc:
            _emit_write_audit(
                tool_name="ram_create_tag",
                operation_id="createTag",
                outcome=_classify_error_outcome(exc),
                status_code=exc.status_code if isinstance(exc, RamApiError) else None,
                correlation_id=exc.request_id if isinstance(exc, RamApiError) else None,
            )
            raise translate_tool_error(
                exc,
                tool_name="ram_create_tag",
                write_verify_tool="ram_list_tags",
            ) from exc

        _emit_write_audit(
            tool_name="ram_create_tag",
            operation_id="createTag",
            outcome="success",
            status_code=client.last_status_code,
            correlation_id=client.last_request_id,
        )
        return RamCreatedTagResult.from_tag_response(response)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_CREATE_TAG_SPEC,
        description=(
            "Create a SAS Retrieval Agent Manager source file tag (POST /tags; WRITE, opt-in). "
            "Requires SAS_RAM_MCP_ENABLE_WRITE=true. Creates a global tag when source_id is "
            "omitted, or a source-scoped tag when source_id is provided. Validates name "
            "(1..256 chars, no control characters), optional description (<=2000 chars), and "
            "optional source_id locally before any request. Never retries automatically."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        handler=ram_create_tag,
    )

    async def ram_tag_source_file(
        ctx: Context,
        source_id: str,
        file_id: str,
        tag_id: str,
    ) -> RamTagSourceFileResult:
        """Associate an existing tag with a source file (``updateFileWithTag``)."""
        client = get_ram_client(ctx)
        try:
            response = await client.tag_source_file(
                source_id=source_id,
                file_id=file_id,
                tag_id=tag_id,
            )
        except (SasRamMcpError, ValidationError) as exc:
            _emit_write_audit(
                tool_name="ram_tag_source_file",
                operation_id="updateFileWithTag",
                outcome=_classify_error_outcome(exc),
                status_code=exc.status_code if isinstance(exc, RamApiError) else None,
                correlation_id=exc.request_id if isinstance(exc, RamApiError) else None,
            )
            raise translate_tool_error(
                exc,
                tool_name="ram_tag_source_file",
                write_verify_tool="ram_get_source_file",
            ) from exc

        _emit_write_audit(
            tool_name="ram_tag_source_file",
            operation_id="updateFileWithTag",
            outcome="success",
            status_code=client.last_status_code,
            correlation_id=client.last_request_id,
        )
        return RamTagSourceFileResult.from_response_message(
            source_id=source_id,
            file_id=file_id,
            tag_id=tag_id,
            response=response,
        )

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_TAG_SOURCE_FILE_SPEC,
        description=(
            "Associate an existing tag with a SAS Retrieval Agent Manager source file "
            "(PUT /sources/{sourceId}/files/{fileId}/tags/{tagId}; WRITE, idempotent, opt-in). "
            "Requires SAS_RAM_MCP_ENABLE_WRITE=true. Validates source_id, file_id, and tag_id "
            "locally before any request. Never retries automatically."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_tag_source_file,
    )

    async def ram_untag_source_file(
        ctx: Context,
        source_id: str,
        file_id: str,
        tag_id: str,
    ) -> RamUntagSourceFileResult:
        """Remove a tag association from a source file (``deleteTagFromSourceFile``)."""
        client = get_ram_client(ctx)
        try:
            await client.untag_source_file(
                source_id=source_id,
                file_id=file_id,
                tag_id=tag_id,
            )
        except (SasRamMcpError, ValidationError) as exc:
            _emit_write_audit(
                tool_name="ram_untag_source_file",
                operation_id="deleteTagFromSourceFile",
                outcome=_classify_error_outcome(exc),
                status_code=exc.status_code if isinstance(exc, RamApiError) else None,
                correlation_id=exc.request_id if isinstance(exc, RamApiError) else None,
            )
            raise translate_tool_error(
                exc,
                tool_name="ram_untag_source_file",
                write_verify_tool="ram_get_source_file",
            ) from exc

        _emit_write_audit(
            tool_name="ram_untag_source_file",
            operation_id="deleteTagFromSourceFile",
            outcome="success",
            status_code=client.last_status_code,
            correlation_id=client.last_request_id,
        )
        return RamUntagSourceFileResult(
            status="untagged",
            source_id=source_id,
            file_id=file_id,
            tag_id=tag_id,
        )

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_UNTAG_SOURCE_FILE_SPEC,
        description=(
            "Remove a tag association from a SAS Retrieval Agent Manager source file "
            "(DELETE /sources/{sourceId}/files/{fileId}/tags/{tagId}; WRITE, reversible "
            "disassociation, idempotent, opt-in). Does not delete the tag or the file. "
            "Requires SAS_RAM_MCP_ENABLE_WRITE=true. Validates source_id, file_id, and tag_id "
            "locally before any request. Never retries automatically."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        handler=ram_untag_source_file,
    )

    async def ram_upload_source_file(
        ctx: Context,
        source_id: str,
        filename: str,
        content: str,
        encoding: Literal["utf-8", "base64"] = "utf-8",
        content_type: str | None = None,
    ) -> RamUploadedSourceFileResult:
        """Upload an in-call text file to a local SAS RAM source (``createSourceFile``)."""
        client = get_ram_client(ctx)
        try:
            uploaded = await client.upload_source_file(
                source_id=source_id,
                filename=filename,
                content=content,
                encoding=encoding,
                content_type=content_type,
            )
        except (SasRamMcpError, ValidationError) as exc:
            _emit_write_audit(
                tool_name="ram_upload_source_file",
                operation_id="createSourceFile",
                outcome=_classify_error_outcome(exc),
                status_code=exc.status_code if isinstance(exc, RamApiError) else None,
                correlation_id=exc.request_id if isinstance(exc, RamApiError) else None,
            )
            raise translate_tool_error(
                exc,
                tool_name="ram_upload_source_file",
                write_verify_tool="ram_list_source_files",
            ) from exc

        _emit_write_audit(
            tool_name="ram_upload_source_file",
            operation_id="createSourceFile",
            outcome="success",
            status_code=client.last_status_code,
            correlation_id=client.last_request_id,
        )
        return RamUploadedSourceFileResult.from_uploaded_file(uploaded)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_UPLOAD_SOURCE_FILE_SPEC,
        description=(
            "Upload an in-call file to a local SAS Retrieval Agent Manager source "
            "(POST /sources/{sourceId}/files; WRITE, opt-in). Requires "
            "SAS_RAM_MCP_ENABLE_WRITE=true. Content must be provided directly via content "
            "(encoding='utf-8' or 'base64'); never reads server filesystem paths. Enforces "
            "SAS_RAM_MCP_MAX_UPLOAD_BYTES on decoded bytes (default 1048576, range 1024..1048576), "
            "validates source_id and filename (no path separators, traversal, or control chars), "
            "and restricts uploads to a conservative text allowlist (.txt, .md, .csv, .json, "
            ".yaml, .yml, .xml). Never retries automatically."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        handler=ram_upload_source_file,
    )

    async def ram_create_local_source(
        ctx: Context,
        name: str,
        description: str | None = None,
    ) -> RamCreatedLocalSourceResult:
        """Create a local file source in SAS RAM (POST /sources; local/file only)."""
        client = get_ram_client(ctx)
        try:
            source = await client.create_local_source(
                name=name,
                description=description,
            )
        except (SasRamMcpError, ValidationError) as exc:
            _emit_write_audit(
                tool_name="ram_create_local_source",
                operation_id="createSource",
                outcome=_classify_error_outcome(exc),
                status_code=exc.status_code if isinstance(exc, RamApiError) else None,
                correlation_id=exc.request_id if isinstance(exc, RamApiError) else None,
            )
            raise translate_tool_error(
                exc,
                tool_name="ram_create_local_source",
                write_verify_tool="ram_list_sources",
            ) from exc

        _emit_write_audit(
            tool_name="ram_create_local_source",
            operation_id="createSource",
            outcome="success",
            status_code=client.last_status_code,
            correlation_id=client.last_request_id,
        )
        return RamCreatedLocalSourceResult.from_source(source)

    register_risk_gated_tool(
        mcp,
        settings,
        spec=RAM_CREATE_LOCAL_SOURCE_SPEC,
        description=(
            "Create a new local file source in SAS Retrieval Agent Manager "
            "(POST /sources; WRITE, high risk, opt-in). Requires SAS_RAM_MCP_ENABLE_WRITE=true. "
            "Strictly restricted to sourceType='local' and inputType='file'; never accepts "
            "secrets, remoteUri, credentials, environment variables, or non-local source types. "
            "Does not link the source to any collection. Never retries automatically."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        handler=ram_create_local_source,
    )
