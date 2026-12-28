"""Independent, hard-coded expected default shipped MCP tool set for non-circular tests.

Do NOT derive this constant from ``sas_ram_mcp`` source modules or registries.
"""

from __future__ import annotations

EXPECTED_SHIPPED_TOOLS: frozenset[str] = frozenset(
    {
        "ram_status",
        "ram_list_agents",
        "ram_list_collections",
        "ram_query_agent",
        "ram_query_collections",
        "ram_list_llms",
        "ram_list_query_sessions",
        "ram_list_tags",
        "ram_list_queries",
        "ram_list_llm_calls",
        "ram_list_retrieval_calls",
        "ram_list_tool_calls",
        "ram_list_sources",
        "ram_get_source",
        "ram_list_source_files",
        "ram_get_source_file",
    }
)

EXPECTED_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "ram_create_tag",
        "ram_tag_source_file",
        "ram_untag_source_file",
        "ram_upload_source_file",
        "ram_create_local_source",
    }
)
