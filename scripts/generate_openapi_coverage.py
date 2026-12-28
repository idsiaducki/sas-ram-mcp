#!/usr/bin/env python3
"""Generate or verify ``docs/openapi-coverage.md`` from the bundled OpenAPI spec.

Offline only: uses Python stdlib, PyYAML, and the local ``sas_ram_mcp`` registry.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = REPO_ROOT / "spec" / "SASRetrievalAgentManager-v1-openapi.yml"
CHECKSUM_PATH = REPO_ROOT / "spec" / "SASRetrievalAgentManager-v1-openapi.yml.sha256"
OUTPUT_PATH = REPO_ROOT / "docs" / "openapi-coverage.md"
OFFICIAL_PORTAL_URL = "https://developer.sas.com/pt-BR/rest-apis/SASRetrievalAgentManager"
VALIDATED_VIYA_BASELINE = "2026.11"
HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options"}
)

if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from sas_ram_mcp.tools.registry import (  # noqa: E402
    EXCLUDED_OPERATIONS,
    SHIPPED_TOOL_SPECS,
    ToolRegistrationSpec,
)


@dataclass(frozen=True)
class OperationPlan:
    """Authoritative risk classification and exposure policy for one OpenAPI operation."""

    risk_class: str
    exposure: str
    excluded: bool = False
    note: str = ""


# Every operationId in spec/SASRetrievalAgentManager-v1-openapi.yml MUST be classified here.
OPERATION_PLAN: dict[str, OperationPlan] = {
    "root": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getAgents": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getCollections": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "createQuery": OperationPlan(
        risk_class="EXECUTION",
        exposure="default",
        note=(
            "Exposes userAgentQueryRequest and userCollectionQueryRequest only; "
            "A2A agentAgentQueryRequest is excluded."
        ),
    ),
    "getLlms": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getQuerySessions": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getTags": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getQueries": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getLlmCalls": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getRetrievalCalls": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getToolCalls": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getSources": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getSource": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getSourceFiles": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "getSourceFile": OperationPlan(risk_class="READ_ONLY", exposure="default"),
    "createSource": OperationPlan(
        risk_class="WRITE", exposure="opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`)"
    ),
    "createSourceFile": OperationPlan(
        risk_class="WRITE", exposure="opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`)"
    ),
    "updateFileWithTag": OperationPlan(
        risk_class="WRITE", exposure="opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`)"
    ),
    "createTag": OperationPlan(
        risk_class="WRITE", exposure="opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`)"
    ),
    "deleteSource": OperationPlan(risk_class="DESTRUCTIVE", exposure="not exposed (v1.0)"),
    "deleteSourceFile": OperationPlan(risk_class="DESTRUCTIVE", exposure="not exposed (v1.0)"),
    "deleteTagFromSourceFile": OperationPlan(
        risk_class="WRITE",
        exposure="opt-in (`SAS_RAM_MCP_ENABLE_WRITE=true`)",
        note="Reversible disassociation (does not delete the tag or file).",
    ),
    "deleteTag": OperationPlan(risk_class="DESTRUCTIVE", exposure="not exposed (v1.0)"),
    "updateSourceTriggerAutomation": OperationPlan(
        risk_class="ADMIN_OR_UNSUPPORTED",
        exposure="excluded",
        excluded=True,
        note="Administrative automation trigger; excluded from MCP exposure.",
    ),
}

# Non-operation exclusions or blocked candidate helpers tracked alongside the operation table.
EXCLUDED_OR_BLOCKED_ENTRIES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "`POST /query` (`agentAgentQueryRequest`)",
        "`createQuery` (A2A variant)",
        "`ADMIN_OR_UNSUPPORTED`",
        "`excluded`",
        "Agent-to-agent query variant is intentionally excluded from MCP exposure.",
    ),
    (
        "`ram_get_query_result` (proposed convenience helper)",
        "`GET /query` (`operationId: getQueries`)",
        "`READ_ONLY`",
        "`BLOCKED_PENDING_LIVE_VALIDATION`",
        (
            "Proposed MCPRAM convenience helper over GET /query (`operationId: getQueries`), "
            "not a SAS RAM operationId. Not implemented because the filter grammar is "
            "undocumented and has not been independently observed."
        ),
    ),
)

RISK_CLASS_ORDER: tuple[str, ...] = (
    "READ_ONLY",
    "EXECUTION",
    "WRITE",
    "DESTRUCTIVE",
    "ADMIN_OR_UNSUPPORTED",
)


def load_spec_operations(
    spec_path: Path = SPEC_PATH,
) -> tuple[dict[str, Any], list[tuple[str, str, str]]]:
    """Parse ``spec_path`` and return ``(spec_dict, [(method, path, operationId), ...])``."""
    if not spec_path.is_file():
        raise FileNotFoundError("SAS RAM OpenAPI contract is not bootstrapped. See spec/README.md.")
    spec = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
    operations: list[tuple[str, str, str]] = []
    for path in sorted(spec.get("paths", {}).keys()):
        path_item = spec["paths"][path]
        for method in sorted(path_item.keys()):
            if method.lower() not in HTTP_METHODS:
                continue
            op = path_item[method]
            op_id = op.get("operationId")
            if not isinstance(op_id, str) or not op_id.strip():
                raise ValueError(f"Missing operationId for {method.upper()} {path}")
            operations.append((method.upper(), path, op_id))
    return spec, operations


def render_coverage_markdown(
    *,
    spec_path: Path = SPEC_PATH,
    shipped_specs: tuple[ToolRegistrationSpec, ...] = SHIPPED_TOOL_SPECS,
) -> str:
    """Render the deterministic Markdown content of ``docs/openapi-coverage.md``."""
    spec, operations = load_spec_operations(spec_path)
    info = spec.get("info", {})

    by_op_id: dict[str, list[ToolRegistrationSpec]] = {}
    for tool_spec in shipped_specs:
        by_op_id.setdefault(tool_spec.operation_id, []).append(tool_spec)

    spec_op_ids = {op_id for _, _, op_id in operations}
    unknown_in_plan = set(OPERATION_PLAN.keys()) - spec_op_ids
    missing_from_plan = spec_op_ids - set(OPERATION_PLAN.keys())
    if unknown_in_plan:
        raise ValueError(f"Unknown operationIds in OPERATION_PLAN: {sorted(unknown_in_plan)}")
    if missing_from_plan:
        raise ValueError(f"Unclassified operationIds in OpenAPI spec: {sorted(missing_from_plan)}")

    for op_id, tools in by_op_id.items():
        if op_id not in spec_op_ids:
            raise ValueError(f"Shipped tool references unknown operationId: {op_id}")
        if op_id in EXCLUDED_OPERATIONS:
            raise ValueError(f"Shipped tool references excluded operationId: {op_id}")
        for tool_spec in tools:
            plan = OPERATION_PLAN[op_id]
            if tool_spec.risk_class.value != plan.risk_class:
                raise ValueError(
                    f"Risk class mismatch for {tool_spec.name}: "
                    f"{tool_spec.risk_class.value} != {plan.risk_class}"
                )

    rows: list[str] = []
    counts = {"implemented": 0, "planned": 0, "excluded": 0}
    risk_counts: dict[str, int] = {rc: 0 for rc in RISK_CLASS_ORDER}
    for method, path, op_id in operations:
        plan = OPERATION_PLAN[op_id]
        risk_counts[plan.risk_class] = risk_counts.get(plan.risk_class, 0) + 1
        tools = by_op_id.get(op_id, [])
        if plan.excluded:
            status = "excluded"
            tool_col = "—"
        elif tools:
            status = "implemented"
            tool_col = ", ".join(f"`{t.name}`" for t in tools)
        else:
            status = "planned"
            tool_col = "—"
        counts[status] += 1
        rows.append(
            f"| `{method}` | `{path}` | `{op_id}` | `{plan.risk_class}` | "
            f"{tool_col} | `{status}` | {plan.exposure} |"
        )

    risk_summary = ", ".join(f"`{rc}`: `{risk_counts[rc]}`" for rc in RISK_CLASS_ORDER)
    default_tools = sum(
        1 for spec_item in shipped_specs if spec_item.risk_class.value in ("READ_ONLY", "EXECUTION")
    )
    write_tools = sum(1 for spec_item in shipped_specs if spec_item.risk_class.value == "WRITE")

    pinned_sha = CHECKSUM_PATH.read_text(encoding="utf-8").strip().split()[0]

    lines: list[str] = [
        "# OpenAPI Coverage Matrix",
        "",
        "<!-- Generated by scripts/generate_openapi_coverage.py. Do not edit manually. -->",
        "",
        f"- **Authoritative external source**: [SAS Developer Portal]({OFFICIAL_PORTAL_URL}) "
        f"(SAS Retrieval Agent Manager API `v{info.get('version', 'unknown')}`, "
        f"OpenAPI `{spec.get('openapi', 'unknown')}`)",
        f"- **Validated SAS Viya contract baseline**: `{VALIDATED_VIYA_BASELINE}` "
        "(generated offline from the SHA-256-verified local copy; see `spec/README.md`)",
        f"- **Pinned contract SHA-256**: `{pinned_sha}` "
        "(`spec/SASRetrievalAgentManager-v1-openapi.yml.sha256`)",
        f"- **OpenAPI operations**: `{len(operations)}` total "
        f"(`implemented`: `{counts['implemented']}`, `planned`: `{counts['planned']}`, "
        f"`excluded`: `{counts['excluded']}`)",
        f"- **Risk classification summary**: {risk_summary}",
        f"- **MCP tool surface**: `{default_tools}` default tools "
        f"(`SAS_RAM_MCP_ENABLE_WRITE=false`) + `{write_tools}` opt-in `WRITE` tools "
        f"(`{default_tools + write_tools}` total when `SAS_RAM_MCP_ENABLE_WRITE=true`; "
        "`0` `DESTRUCTIVE` tools shipped in v1.0)",
        "- **Validation status**: Default tools and all 5 opt-in `WRITE` tools "
        "(`ram_create_tag`, `ram_tag_source_file`, `ram_untag_source_file`, "
        "`ram_upload_source_file`, `ram_create_local_source`) are implemented and "
        "live-validated (`WRITE` tools remain disabled by default behind "
        "`SAS_RAM_MCP_ENABLE_WRITE=false`). `remoteUri` userinfo stripping is "
        "unit-tested (not yet exercised against a live remote-URI source). "
        "See `COMPATIBILITY.md` for full evidence classifications.",
        "",
        "## Operation Coverage",
        "",
        "| Method | Path | operationId | Risk Class | MCP Tool | Status | Default Exposure |",
        "| --- | --- | --- | --- | --- | --- | --- |",
        *rows,
        "",
        "## Excluded Request Variants & Blocked Helpers",
        "",
        "| Target | OpenAPI Reference | Classification | Status | Rationale |",
        "| --- | --- | --- | --- | --- |",
    ]
    for target, ref, classification, status, rationale in EXCLUDED_OR_BLOCKED_ENTRIES:
        lines.append(f"| {target} | {ref} | {classification} | {status} | {rationale} |")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify docs/openapi-coverage.md from the OpenAPI spec."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with exit code 1 if docs/openapi-coverage.md is out of date.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=OUTPUT_PATH,
        help="Output Markdown path (defaults to docs/openapi-coverage.md).",
    )
    args = parser.parse_args(argv)

    rendered = render_coverage_markdown()
    if args.check:
        if not args.output.is_file():
            print(f"Missing coverage matrix: {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"{args.output} is out of date. Re-run scripts/generate_openapi_coverage.py.",
                file=sys.stderr,
            )
            return 1
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
