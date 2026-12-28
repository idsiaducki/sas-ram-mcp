"""Risk-aware MCP tool registration framework and shipped tool catalog."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from weakref import WeakKeyDictionary

from fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import PolicyDisabledError
from sas_ram_mcp.tools._errors import translate_tool_error


class ToolRiskClass(StrEnum):
    """Risk classification for every SAS RAM MCP tool."""

    READ_ONLY = "READ_ONLY"
    EXECUTION = "EXECUTION"
    WRITE = "WRITE"
    DESTRUCTIVE = "DESTRUCTIVE"


@dataclass(frozen=True)
class ToolRegistrationSpec:
    """Declarative metadata binding an MCP tool to its risk class and OpenAPI operation."""

    name: str
    operation_id: str
    risk_class: ToolRiskClass
    method: str
    path: str
    milestone: str
    request_variant: str | None = None
    capability_group: str = ""


CAPABILITY_GROUP_ORDER: tuple[str, ...] = (
    "Core Discovery & Query",
    "Query History",
    "Observability",
    "Source Inspection",
    "Opt-in WRITE",
)

EXCLUDED_OPERATIONS: frozenset[str] = frozenset({"updateSourceTriggerAutomation"})
EXCLUDED_REQUEST_VARIANTS: frozenset[str] = frozenset({"agentAgentQueryRequest"})

# Shipped MCP tools (16 default READ_ONLY/EXECUTION + 5 opt-in WRITE; no DESTRUCTIVE tools shipped).
RAM_STATUS_SPEC = ToolRegistrationSpec(
    name="ram_status",
    operation_id="root",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/",
    milestone="1",
    capability_group="Core Discovery & Query",
)
RAM_LIST_AGENTS_SPEC = ToolRegistrationSpec(
    name="ram_list_agents",
    operation_id="getAgents",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/agents",
    milestone="1",
    capability_group="Core Discovery & Query",
)
RAM_LIST_COLLECTIONS_SPEC = ToolRegistrationSpec(
    name="ram_list_collections",
    operation_id="getCollections",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/collections",
    milestone="1",
    capability_group="Core Discovery & Query",
)
RAM_QUERY_AGENT_SPEC = ToolRegistrationSpec(
    name="ram_query_agent",
    operation_id="createQuery",
    risk_class=ToolRiskClass.EXECUTION,
    method="POST",
    path="/query",
    milestone="1",
    request_variant="userAgentQueryRequest",
    capability_group="Core Discovery & Query",
)
RAM_QUERY_COLLECTIONS_SPEC = ToolRegistrationSpec(
    name="ram_query_collections",
    operation_id="createQuery",
    risk_class=ToolRiskClass.EXECUTION,
    method="POST",
    path="/query",
    milestone="1",
    request_variant="userCollectionQueryRequest",
    capability_group="Core Discovery & Query",
)
RAM_LIST_LLMS_SPEC = ToolRegistrationSpec(
    name="ram_list_llms",
    operation_id="getLlms",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/llms",
    milestone="2A",
    capability_group="Core Discovery & Query",
)
RAM_LIST_QUERY_SESSIONS_SPEC = ToolRegistrationSpec(
    name="ram_list_query_sessions",
    operation_id="getQuerySessions",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/querySessions",
    milestone="2A",
    capability_group="Core Discovery & Query",
)
RAM_LIST_TAGS_SPEC = ToolRegistrationSpec(
    name="ram_list_tags",
    operation_id="getTags",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/tags",
    milestone="2A",
    capability_group="Core Discovery & Query",
)
RAM_LIST_QUERIES_SPEC = ToolRegistrationSpec(
    name="ram_list_queries",
    operation_id="getQueries",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/query",
    milestone="2B",
    capability_group="Query History",
)
RAM_LIST_LLM_CALLS_SPEC = ToolRegistrationSpec(
    name="ram_list_llm_calls",
    operation_id="getLlmCalls",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/llmCalls",
    milestone="2C",
    capability_group="Observability",
)
RAM_LIST_RETRIEVAL_CALLS_SPEC = ToolRegistrationSpec(
    name="ram_list_retrieval_calls",
    operation_id="getRetrievalCalls",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/retrievalCalls",
    milestone="2C",
    capability_group="Observability",
)
RAM_LIST_TOOL_CALLS_SPEC = ToolRegistrationSpec(
    name="ram_list_tool_calls",
    operation_id="getToolCalls",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/toolCalls",
    milestone="2C",
    capability_group="Observability",
)
RAM_LIST_SOURCES_SPEC = ToolRegistrationSpec(
    name="ram_list_sources",
    operation_id="getSources",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/sources",
    milestone="2D",
    capability_group="Source Inspection",
)
RAM_GET_SOURCE_SPEC = ToolRegistrationSpec(
    name="ram_get_source",
    operation_id="getSource",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/sources/{sourceId}",
    milestone="2D",
    capability_group="Source Inspection",
)
RAM_LIST_SOURCE_FILES_SPEC = ToolRegistrationSpec(
    name="ram_list_source_files",
    operation_id="getSourceFiles",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/sources/{sourceId}/files",
    milestone="2D",
    capability_group="Source Inspection",
)
RAM_GET_SOURCE_FILE_SPEC = ToolRegistrationSpec(
    name="ram_get_source_file",
    operation_id="getSourceFile",
    risk_class=ToolRiskClass.READ_ONLY,
    method="GET",
    path="/sources/{sourceId}/files/{fileId}",
    milestone="2D",
    capability_group="Source Inspection",
)
RAM_CREATE_TAG_SPEC = ToolRegistrationSpec(
    name="ram_create_tag",
    operation_id="createTag",
    risk_class=ToolRiskClass.WRITE,
    method="POST",
    path="/tags",
    milestone="3A",
    capability_group="Opt-in WRITE",
)
RAM_TAG_SOURCE_FILE_SPEC = ToolRegistrationSpec(
    name="ram_tag_source_file",
    operation_id="updateFileWithTag",
    risk_class=ToolRiskClass.WRITE,
    method="PUT",
    path="/sources/{sourceId}/files/{fileId}/tags/{tagId}",
    milestone="3A",
    capability_group="Opt-in WRITE",
)
RAM_UNTAG_SOURCE_FILE_SPEC = ToolRegistrationSpec(
    name="ram_untag_source_file",
    operation_id="deleteTagFromSourceFile",
    risk_class=ToolRiskClass.WRITE,
    method="DELETE",
    path="/sources/{sourceId}/files/{fileId}/tags/{tagId}",
    milestone="3A",
    capability_group="Opt-in WRITE",
)
RAM_UPLOAD_SOURCE_FILE_SPEC = ToolRegistrationSpec(
    name="ram_upload_source_file",
    operation_id="createSourceFile",
    risk_class=ToolRiskClass.WRITE,
    method="POST",
    path="/sources/{sourceId}/files",
    milestone="3B",
    capability_group="Opt-in WRITE",
)
RAM_CREATE_LOCAL_SOURCE_SPEC = ToolRegistrationSpec(
    name="ram_create_local_source",
    operation_id="createSource",
    risk_class=ToolRiskClass.WRITE,
    method="POST",
    path="/sources",
    milestone="3B",
    capability_group="Opt-in WRITE",
)

SHIPPED_TOOL_SPECS: tuple[ToolRegistrationSpec, ...] = (
    RAM_STATUS_SPEC,
    RAM_LIST_AGENTS_SPEC,
    RAM_LIST_COLLECTIONS_SPEC,
    RAM_QUERY_AGENT_SPEC,
    RAM_QUERY_COLLECTIONS_SPEC,
    RAM_LIST_LLMS_SPEC,
    RAM_LIST_QUERY_SESSIONS_SPEC,
    RAM_LIST_TAGS_SPEC,
    RAM_LIST_QUERIES_SPEC,
    RAM_LIST_LLM_CALLS_SPEC,
    RAM_LIST_RETRIEVAL_CALLS_SPEC,
    RAM_LIST_TOOL_CALLS_SPEC,
    RAM_LIST_SOURCES_SPEC,
    RAM_GET_SOURCE_SPEC,
    RAM_LIST_SOURCE_FILES_SPEC,
    RAM_GET_SOURCE_FILE_SPEC,
    RAM_CREATE_TAG_SPEC,
    RAM_TAG_SOURCE_FILE_SPEC,
    RAM_UNTAG_SOURCE_FILE_SPEC,
    RAM_UPLOAD_SOURCE_FILE_SPEC,
    RAM_CREATE_LOCAL_SOURCE_SPEC,
)

_REGISTERED_SPECS: WeakKeyDictionary[FastMCP, dict[str, ToolRegistrationSpec]] = WeakKeyDictionary()


def is_risk_class_enabled(risk_class: ToolRiskClass, settings: Settings) -> bool:
    """Return whether ``risk_class`` is permitted under ``settings``."""
    if risk_class in (ToolRiskClass.READ_ONLY, ToolRiskClass.EXECUTION):
        return True
    if risk_class is ToolRiskClass.WRITE:
        return bool(settings.enable_write)
    if risk_class is ToolRiskClass.DESTRUCTIVE:
        return bool(settings.enable_write and settings.enable_destructive)
    return False


def enforce_risk_gate(
    risk_class: ToolRiskClass,
    settings: Settings,
    *,
    tool_name: str,
) -> None:
    """Defense-in-depth runtime gate check; raises ``PolicyDisabledError`` if blocked."""
    if is_risk_class_enabled(risk_class, settings):
        return
    if risk_class is ToolRiskClass.WRITE:
        raise PolicyDisabledError(
            f"Tool '{tool_name}' is disabled by server safety policy "
            "(requires SAS_RAM_MCP_ENABLE_WRITE=true)."
        )
    if risk_class is ToolRiskClass.DESTRUCTIVE:
        raise PolicyDisabledError(
            f"Tool '{tool_name}' is disabled by server safety policy "
            "(requires SAS_RAM_MCP_ENABLE_WRITE=true and SAS_RAM_MCP_ENABLE_DESTRUCTIVE=true)."
        )
    raise PolicyDisabledError(f"Tool '{tool_name}' is disabled by server safety policy.")


def _extract_runtime_settings(
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    fallback: Settings,
) -> Settings:
    """Resolve runtime ``Settings`` from any injected FastMCP ``Context`` argument."""
    ctx_obj: Context | None = None
    for value in kwargs.values():
        if isinstance(value, Context):
            ctx_obj = value
            break
    if ctx_obj is None:
        for value in args:
            if isinstance(value, Context):
                ctx_obj = value
                break
    if ctx_obj is not None:
        lifespan_ctx = ctx_obj.lifespan_context
        if isinstance(lifespan_ctx, dict):
            lifespan_settings = lifespan_ctx.get("settings")
            if isinstance(lifespan_settings, Settings):
                return lifespan_settings
    return fallback


def wrap_risk_gated_handler[**P, R](
    handler: Callable[P, Awaitable[R]],
    *,
    spec: ToolRegistrationSpec,
    settings: Settings,
    translate_errors: bool = True,
) -> Callable[P, Awaitable[R]]:
    """Wrap an async tool handler with call-time risk-gate enforcement.

    Preserves the exact callable signature for FastMCP schema generation.
    """

    @functools.wraps(handler)
    async def _guarded(*args: P.args, **kwargs: P.kwargs) -> R:
        active_settings = _extract_runtime_settings(args, kwargs, settings)
        try:
            enforce_risk_gate(spec.risk_class, active_settings, tool_name=spec.name)
        except PolicyDisabledError as exc:
            if translate_errors:
                raise translate_tool_error(exc, tool_name=spec.name) from exc
            raise
        return await handler(*args, **kwargs)

    # Ensure inspect.signature sees the exact unwrapped signature for FastMCP.
    _guarded.__signature__ = inspect.signature(handler)  # type: ignore[attr-defined]
    return _guarded


def register_risk_gated_tool[**P, R](
    mcp: FastMCP,
    settings: Settings | None,
    *,
    spec: ToolRegistrationSpec,
    description: str,
    annotations: ToolAnnotations,
    handler: Callable[P, Awaitable[R]],
) -> Callable[P, Awaitable[R]] | None:
    """Conditionally register a tool on ``mcp`` based on its risk class and settings.

    - ``READ_ONLY`` and ``EXECUTION`` tools are always registered.
    - ``WRITE`` tools are registered only when ``SAS_RAM_MCP_ENABLE_WRITE=true``.
    - ``DESTRUCTIVE`` tools are registered only when both ``SAS_RAM_MCP_ENABLE_WRITE=true``
      and ``SAS_RAM_MCP_ENABLE_DESTRUCTIVE=true``.
    - Registered handlers are wrapped with call-time enforcement as defense in depth.
    """
    if spec.operation_id in EXCLUDED_OPERATIONS:
        raise ValueError(
            f"Operation '{spec.operation_id}' is excluded (ADMIN_OR_UNSUPPORTED) "
            "and cannot be registered as an MCP tool."
        )
    if spec.request_variant in EXCLUDED_REQUEST_VARIANTS:
        raise ValueError(
            f"Request variant '{spec.request_variant}' is excluded (ADMIN_OR_UNSUPPORTED) "
            "and cannot be registered as an MCP tool."
        )

    effective_settings = settings if settings is not None else Settings()
    if not is_risk_class_enabled(spec.risk_class, effective_settings):
        return None

    guarded = wrap_risk_gated_handler(
        handler,
        spec=spec,
        settings=effective_settings,
        translate_errors=True,
    )
    mcp.tool(
        name=spec.name,
        description=description,
        annotations=annotations,
    )(guarded)

    specs_for_server = _REGISTERED_SPECS.setdefault(mcp, {})
    specs_for_server[spec.name] = spec
    return guarded


def get_registered_tool_specs(mcp: FastMCP) -> dict[str, ToolRegistrationSpec]:
    """Return a copy of the ``ToolRegistrationSpec`` mapping registered on ``mcp``."""
    return dict(_REGISTERED_SPECS.get(mcp, {}))
