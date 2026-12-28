"""Comprehensive unit & MCP tests for Milestone 3 (3A + 3B) opt-in WRITE tools.

Covers:
- Registration gating (ENABLE_WRITE=false -> 16 tools; ENABLE_WRITE=true -> 16 + 5 write tools;
  DESTRUCTIVE never registered even if ENABLE_DESTRUCTIVE=true)
- Call-time defense-in-depth refusal when gate is off (0 upstream HTTP calls)
- Exact method, path, operationId, headers (request-scoped Authorization in remote mode),
  and exact JSON/multipart payloads for all 5 tools
- createSource strict local-only schema (rejects secrets, remoteUri, non-local types, unknown
  fields) and unconditional secret redaction on returned source objects
- Upload bounds (SAS_RAM_MCP_MAX_UPLOAD_BYTES exact boundary), base64 validation, filename
  traversal/separators/control chars, conservative text allowlist, and zero filesystem reads
- Path/body ID validation and tag/source name/description validation
- Zero automatic retries on timeout/transport errors and "result unknown" message
- MCP ToolAnnotations per tool
- Audit log line per WRITE call containing no body, content, filename, token, or identity
- Full sanitized error matrix (400, 401, 403, 404, 409, 413, 415, 422, 429, 5xx, timeout,
  transport/TLS, malformed JSON, oversized response)
- Separation of concerns (no httpx import in tools/writes.py)
"""

from __future__ import annotations

import ast
import base64
import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from _expected_tools import EXPECTED_SHIPPED_TOOLS, EXPECTED_WRITE_TOOLS
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import SecretStr, ValidationError

from sas_ram_mcp.config import Settings
from sas_ram_mcp.limits import (
    DEFAULT_MAX_UPLOAD_BYTES,
    MAX_DESCRIPTION_LENGTH,
    MAX_MAX_UPLOAD_BYTES,
    MAX_RESOURCE_NAME_LENGTH,
    MAX_UPLOAD_FILENAME_LENGTH,
    MIN_MAX_RESPONSE_BYTES,
    MIN_MAX_UPLOAD_BYTES,
)
from sas_ram_mcp.ram_client import (
    MAX_PATH_ID_LENGTH,
    SECRET_REDACTED_MARKER,
    CreateLocalSourceRequest,
    RAMClient,
)
from sas_ram_mcp.server import (
    SERVER_INSTRUCTIONS,
    SERVER_INSTRUCTIONS_WRITE_ENABLED,
    create_server,
)
from sas_ram_mcp.tools.registry import ToolRiskClass, get_registered_tool_specs
from sas_ram_mcp.tools.writes import register_milestone_3_write_tools

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
UNIT_TOKEN = "unit-test-only-token"
LOCAL_FALLBACK_TOKEN = "unit-test-only-local-fallback"
USER_A_TOKEN = "unit-test-only-user-a-token"
USER_B_TOKEN = "unit-test-only-user-b-token"
SYNTH_SECRET = "unit-test-only-secret-value"


class _StaticBearerVerifier(TokenVerifier):
    def __init__(self, tokens: dict[str, str]) -> None:
        super().__init__()
        self._tokens = tokens

    async def verify_token(self, token: str) -> AccessToken | None:
        sub = self._tokens.get(token)
        if sub is None:
            return None
        return AccessToken(
            token=token,
            client_id="unit-test-client",
            scopes=["openid"],
            claims={"sub": sub, "client_id": "unit-test-client"},
        )


def _settings(
    *,
    enable_write: bool = True,
    enable_destructive: bool = False,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_response_bytes: int = 1_048_576,
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(UNIT_TOKEN),
        enable_write=enable_write,
        enable_destructive=enable_destructive,
        mcp_max_upload_bytes=max_upload_bytes,
        mcp_max_response_bytes=max_response_bytes,
    )


def test_writes_module_does_not_import_httpx() -> None:
    """Architecture separation: tools/writes.py must delegate to RAMClient, never import httpx."""
    writes_path = Path("src/sas_ram_mcp/tools/writes.py")
    tree = ast.parse(writes_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "httpx" and not alias.name.startswith("httpx.")
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module != "httpx" and not node.module.startswith("httpx.")


def test_max_upload_bytes_config_defaults_and_bounds() -> None:
    """SAS_RAM_MCP_MAX_UPLOAD_BYTES defaults to 1048576 and enforces 1024..1048576 without bools."""
    default_cfg = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_cfg.enable_write is False
    assert default_cfg.mcp_max_upload_bytes == DEFAULT_MAX_UPLOAD_BYTES == 1_048_576

    min_cfg = Settings(_env_file=None, mcp_max_upload_bytes=MIN_MAX_UPLOAD_BYTES)  # type: ignore[call-arg]
    assert min_cfg.mcp_max_upload_bytes == 1_024

    max_cfg = Settings(_env_file=None, mcp_max_upload_bytes=MAX_MAX_UPLOAD_BYTES)  # type: ignore[call-arg]
    assert max_cfg.mcp_max_upload_bytes == 1_048_576

    for bad_val in (0, 1_023, 1_048_577, -1, True, False):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, mcp_max_upload_bytes=bad_val)  # type: ignore[call-arg,arg-type]


async def test_registration_gating_and_annotations() -> None:
    """ENABLE_WRITE=false exposes exact 16 tools; true adds exact 5 WRITE tools; 0 DESTRUCTIVE."""
    # Default: ENABLE_WRITE=false
    server_off = create_server(_settings(enable_write=False, enable_destructive=False))
    assert server_off.instructions == SERVER_INSTRUCTIONS
    async with Client(server_off) as client:
        names_off = {t.name for t in await client.list_tools()}
    assert names_off == EXPECTED_SHIPPED_TOOLS
    assert names_off.isdisjoint(EXPECTED_WRITE_TOOLS)

    # ENABLE_DESTRUCTIVE=true without ENABLE_WRITE=true still exposes only the 16 default tools.
    server_dest_only = create_server(_settings(enable_write=False, enable_destructive=True))
    async with Client(server_dest_only) as client:
        names_dest_only = {t.name for t in await client.list_tools()}
    assert names_dest_only == EXPECTED_SHIPPED_TOOLS

    # ENABLE_WRITE=true (and even ENABLE_DESTRUCTIVE=true) exposes exact 16 + 5 write tools only.
    server_on = create_server(_settings(enable_write=True, enable_destructive=True))
    assert server_on.instructions == SERVER_INSTRUCTIONS_WRITE_ENABLED
    specs = get_registered_tool_specs(server_on)
    async with Client(server_on) as client:
        tools_on = {t.name: t for t in await client.list_tools()}

    assert set(tools_on.keys()) == EXPECTED_SHIPPED_TOOLS | EXPECTED_WRITE_TOOLS
    for spec in specs.values():
        assert spec.risk_class is not ToolRiskClass.DESTRUCTIVE

    expected_meta = {
        "ram_create_tag": ("createTag", "POST", "/tags", "3A", False),
        "ram_tag_source_file": (
            "updateFileWithTag",
            "PUT",
            "/sources/{sourceId}/files/{fileId}/tags/{tagId}",
            "3A",
            True,
        ),
        "ram_untag_source_file": (
            "deleteTagFromSourceFile",
            "DELETE",
            "/sources/{sourceId}/files/{fileId}/tags/{tagId}",
            "3A",
            True,
        ),
        "ram_upload_source_file": (
            "createSourceFile",
            "POST",
            "/sources/{sourceId}/files",
            "3B",
            False,
        ),
        "ram_create_local_source": ("createSource", "POST", "/sources", "3B", False),
    }
    for name, (op_id, method, path, milestone, expected_idempotent) in expected_meta.items():
        spec = specs[name]
        assert spec.risk_class is ToolRiskClass.WRITE
        assert spec.operation_id == op_id
        assert spec.method == method
        assert spec.path == path
        assert spec.milestone == milestone

        ann = tools_on[name].annotations
        assert ann is not None
        assert ann.read_only_hint is False
        assert ann.destructive_hint is False
        assert ann.open_world_hint is True
        assert ann.idempotent_hint is expected_idempotent


@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("ram_create_tag", {"name": "test-tag"}),
        (
            "ram_tag_source_file",
            {"source_id": "src-1", "file_id": "file-1", "tag_id": "tag-1"},
        ),
        (
            "ram_untag_source_file",
            {"source_id": "src-1", "file_id": "file-1", "tag_id": "tag-1"},
        ),
        (
            "ram_upload_source_file",
            {"source_id": "src-1", "filename": "note.txt", "content": "hello"},
        ),
        ("ram_create_local_source", {"name": "local-src"}),
    ],
)
async def test_call_time_defense_in_depth_refuses_when_gate_is_off(
    tool_name: str,
    args: dict[str, Any],
) -> None:
    """Even if registered, WRITE tools refuse at call time when lifespan enable_write=False."""
    disabled_cfg = _settings(enable_write=False)
    enabled_cfg = _settings(enable_write=True)

    with respx.mock(assert_all_called=False) as router:
        router.route().mock(return_value=httpx.Response(201, json={"ok": True}))
        server = create_server(disabled_cfg)
        # Force-register WRITE tools onto a server whose lifespan settings have enable_write=False
        register_milestone_3_write_tools(server, enabled_cfg)
        async with Client(server) as client:
            res = await client.call_tool(tool_name, args, raise_on_error=False)

    assert res.is_error is True
    err_text = res.content[0].text  # type: ignore[union-attr]
    assert "policy_disabled" in err_text
    assert tool_name in err_text
    assert router.calls.call_count == 0


async def test_all_five_write_tools_happy_paths_and_exact_wire_contracts(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify exact HTTP method, path, headers, JSON/multipart body, result, and audit log."""
    caplog.set_level(logging.INFO, logger="sas_ram_mcp.audit")
    secret_body_text = "unit-test-only-file-body-content"

    with respx.mock(assert_all_called=True) as router:
        tag_route = router.post(f"{BASE_URL}/tags").mock(
            return_value=httpx.Response(
                201,
                json={
                    "id": "tag-100",
                    "name": "unit-tag-name",
                    "description": "unit-tag-desc",
                    "sourceId": "src-100",
                    "insertTimestamp": "2026-01-01T00:00:00Z",
                    "updateTimestamp": "2026-01-01T00:00:00Z",
                },
                headers={"x-request-id": "corr-tag-201"},
            )
        )
        put_tag_route = router.put(f"{BASE_URL}/sources/src-100/files/file-100/tags/tag-100").mock(
            return_value=httpx.Response(
                200,
                json={"message": "Tag added."},
                headers={"x-request-id": "corr-put-200"},
            )
        )
        del_tag_route = router.delete(
            f"{BASE_URL}/sources/src-100/files/file-100/tags/tag-100"
        ).mock(
            return_value=httpx.Response(
                204,
                headers={"x-request-id": "corr-del-204"},
            )
        )
        upload_route = router.post(f"{BASE_URL}/sources/src-100/files").mock(
            return_value=httpx.Response(
                201,
                json={"id": "file-200", "sourceId": "src-100"},
                headers={"x-request-id": "corr-upload-201"},
            )
        )
        source_route = router.post(f"{BASE_URL}/sources").mock(
            return_value=httpx.Response(
                201,
                json={
                    "id": "src-200",
                    "name": "unit-local-source",
                    "description": "unit-local-desc",
                    "sourceType": "local",
                    "inputType": "file",
                    "secrets": {"apiKey": SYNTH_SECRET},
                    "remoteUri": f"https://u:{SYNTH_SECRET}@git.example.com/repo.git",
                },
                headers={"x-request-id": "corr-src-201"},
            )
        )

        async with RAMClient(_settings(enable_write=True)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                r_tag = await client.call_tool(
                    "ram_create_tag",
                    {
                        "name": "unit-tag-name",
                        "description": "unit-tag-desc",
                        "source_id": "src-100",
                    },
                )
                r_put = await client.call_tool(
                    "ram_tag_source_file",
                    {"source_id": "src-100", "file_id": "file-100", "tag_id": "tag-100"},
                )
                r_del = await client.call_tool(
                    "ram_untag_source_file",
                    {"source_id": "src-100", "file_id": "file-100", "tag_id": "tag-100"},
                )
                r_up = await client.call_tool(
                    "ram_upload_source_file",
                    {
                        "source_id": "src-100",
                        "filename": "notes.md",
                        "content": secret_body_text,
                        "encoding": "utf-8",
                    },
                )
                r_src = await client.call_tool(
                    "ram_create_local_source",
                    {"name": "unit-local-source", "description": "unit-local-desc"},
                )

    # Verify exact wire requests
    tag_req = tag_route.calls[0].request
    assert tag_req.headers["authorization"] == f"Bearer {UNIT_TOKEN}"
    assert json.loads(tag_req.content) == {
        "name": "unit-tag-name",
        "description": "unit-tag-desc",
        "sourceId": "src-100",
    }
    assert r_tag.structured_content is not None
    assert r_tag.structured_content["id"] == "tag-100"
    assert r_tag.structured_content["source_id"] == "src-100"

    assert put_tag_route.calls[0].request.content == b""
    assert r_put.structured_content is not None
    assert r_put.structured_content["status"] == "tagged"

    assert del_tag_route.calls[0].request.content == b""
    assert r_del.structured_content is not None
    assert r_del.structured_content["status"] == "untagged"

    upload_req = upload_route.calls[0].request
    assert upload_req.headers["content-type"].startswith("multipart/form-data; boundary=")
    raw_multipart = upload_req.content.decode("utf-8", errors="replace")
    assert 'name="file"; filename="notes.md"' in raw_multipart
    assert "Content-Type: text/markdown" in raw_multipart
    assert secret_body_text in raw_multipart
    assert r_up.structured_content is not None
    assert r_up.structured_content == {
        "id": "file-200",
        "source_id": "src-100",
        "filename": "notes.md",
        "size_bytes": len(secret_body_text.encode("utf-8")),
        "content_type": "text/markdown",
    }

    src_req = source_route.calls[0].request
    assert json.loads(src_req.content) == {
        "name": "unit-local-source",
        "description": "unit-local-desc",
        "sourceType": "local",
        "inputType": "file",
    }
    assert r_src.structured_content is not None
    assert r_src.structured_content["id"] == "src-200"
    assert r_src.structured_content["source_type"] == "local"
    assert r_src.structured_content["input_type"] == "file"
    assert r_src.structured_content["secrets"] == SECRET_REDACTED_MARKER
    assert r_src.structured_content["remote_uri"] == "https://git.example.com/repo.git"
    assert SYNTH_SECRET not in str(r_src.structured_content)

    # Audit log verification: 5 records, exact metadata, ZERO sensitive payloads
    audit_messages = [rec.getMessage() for rec in caplog.records if rec.name == "sas_ram_mcp.audit"]
    assert len(audit_messages) == 5
    joined = "\n".join(audit_messages)
    assert (
        "tool=ram_create_tag operation=createTag outcome=success "
        "status=201 correlation_id=corr-tag-201"
    ) in joined
    assert (
        "tool=ram_tag_source_file operation=updateFileWithTag outcome=success "
        "status=200 correlation_id=corr-put-200"
    ) in joined
    assert (
        "tool=ram_untag_source_file operation=deleteTagFromSourceFile outcome=success "
        "status=204 correlation_id=corr-del-204"
    ) in joined
    assert (
        "tool=ram_upload_source_file operation=createSourceFile outcome=success "
        "status=201 correlation_id=corr-upload-201"
    ) in joined
    assert (
        "tool=ram_create_local_source operation=createSource outcome=success "
        "status=201 correlation_id=corr-src-201"
    ) in joined
    for forbidden in (
        UNIT_TOKEN,
        SYNTH_SECRET,
        secret_body_text,
        "notes.md",
        "unit-tag-name",
        "unit-tag-desc",
        "unit-local-source",
        "unit-local-desc",
    ):
        assert forbidden not in joined


async def test_create_local_source_rejects_secrets_remote_uri_non_local_and_unknown_fields() -> (
    None
):
    """CreateLocalSourceRequest and MCP tool schema reject secrets, remoteUri, non-local, extras."""
    server = create_server(_settings(enable_write=True))
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}

    props = set(tools["ram_create_local_source"].input_schema["properties"].keys())
    assert props == {"name", "description"}

    bad_payloads: list[dict[str, Any]] = [
        {"name": "s1", "secrets": {"apiKey": SYNTH_SECRET}},
        {"name": "s1", "remoteUri": "https://git.example.com/repo.git"},
        {"name": "s1", "remote_uri": "https://git.example.com/repo.git"},
        {"name": "s1", "sourceType": "git"},
        {"name": "s1", "source_type": "s3"},
        {"name": "s1", "inputType": "repository"},
        {"name": "s1", "id": "custom-id"},
        {"name": "s1", "metadata": {"schedule": "* * * * *"}},
        {"name": "s1", "unknownField": "nope"},
        {"name": "s1", "envVars": ["A=B"]},
    ]
    for payload in bad_payloads:
        with pytest.raises(ValidationError):
            CreateLocalSourceRequest.model_validate(payload)

    # Also verify MCP call rejects unknown arguments before any network request.
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_settings(enable_write=True)) as ram_client:
            srv = create_server(ram_client=ram_client)
            async with Client(srv) as client:
                for extra_key, extra_val in (
                    ("secrets", {"k": "v"}),
                    ("remoteUri", "https://git.example.com/repo.git"),
                    ("sourceType", "git"),
                ):
                    res = await client.call_tool(
                        "ram_create_local_source",
                        {"name": "s1", extra_key: extra_val},
                        raise_on_error=False,
                    )
                    assert res.is_error is True
        assert router.calls.call_count == 0


async def test_upload_size_boundaries_base64_and_no_filesystem_reads(tmp_path: Path) -> None:
    """Exact byte boundary for UTF-8 and base64; bad base64 rejected; never reads local files."""
    limit = MIN_MAX_UPLOAD_BYTES  # 1024 bytes
    exact_utf8 = "a" * limit
    over_utf8 = "a" * (limit + 1)
    exact_b64 = base64.b64encode(b"b" * limit).decode("ascii")
    over_b64 = base64.b64encode(b"b" * (limit + 1)).decode("ascii")

    # Create a real file on disk to prove passing its path as content never reads the file.
    disk_file = tmp_path / "do_not_read.txt"
    disk_sentinel = "DISK_FILE_MUST_NEVER_BE_READ_SENTINEL"
    disk_file.write_text(disk_sentinel, encoding="utf-8")

    with respx.mock(assert_all_called=True) as router:
        route = router.post(f"{BASE_URL}/sources/src-1/files").mock(
            return_value=httpx.Response(201, json={"id": "f-1", "sourceId": "src-1"})
        )
        async with RAMClient(_settings(enable_write=True, max_upload_bytes=limit)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                # Tool schema has no path/filepath parameter.
                tools = {t.name: t for t in await client.list_tools()}
                props = set(tools["ram_upload_source_file"].input_schema["properties"].keys())
                assert props == {"source_id", "filename", "content", "encoding", "content_type"}

                # Exact UTF-8 boundary succeeds.
                ok_utf8 = await client.call_tool(
                    "ram_upload_source_file",
                    {"source_id": "src-1", "filename": "exact.txt", "content": exact_utf8},
                )
                assert ok_utf8.is_error is False
                assert ok_utf8.structured_content is not None
                assert ok_utf8.structured_content["size_bytes"] == limit

                # Exact base64 boundary succeeds.
                ok_b64 = await client.call_tool(
                    "ram_upload_source_file",
                    {
                        "source_id": "src-1",
                        "filename": "exact.json",
                        "content": exact_b64,
                        "encoding": "base64",
                        "content_type": "application/json; charset=utf-8",
                    },
                )
                assert ok_b64.is_error is False
                assert ok_b64.structured_content is not None
                assert ok_b64.structured_content["size_bytes"] == limit
                assert ok_b64.structured_content["content_type"] == "application/json"

                # Passing a filesystem path string uploads the literal string, never reads disk.
                ok_literal = await client.call_tool(
                    "ram_upload_source_file",
                    {
                        "source_id": "src-1",
                        "filename": "pathref.txt",
                        "content": str(disk_file),
                    },
                )
                assert ok_literal.is_error is False

                # Oversized UTF-8, oversized base64, invalid base64, empty content -> 0 HTTP calls.
                for bad_args in (
                    {"source_id": "src-1", "filename": "over.txt", "content": over_utf8},
                    {
                        "source_id": "src-1",
                        "filename": "over.txt",
                        "content": over_b64,
                        "encoding": "base64",
                    },
                    {
                        "source_id": "src-1",
                        "filename": "bad.txt",
                        "content": "!!!not-valid-base64!!!",
                        "encoding": "base64",
                    },
                    {"source_id": "src-1", "filename": "empty.txt", "content": ""},
                    {
                        "source_id": "src-1",
                        "filename": "empty.txt",
                        "content": "",
                        "encoding": "base64",
                    },
                ):
                    res = await client.call_tool(
                        "ram_upload_source_file",
                        bad_args,
                        raise_on_error=False,
                    )
                    assert res.is_error is True
                    assert "validation_error" in res.content[0].text  # type: ignore[union-attr]

    assert route.call_count == 3
    literal_req_body = route.calls[2].request.content.decode("utf-8", errors="replace")
    assert disk_sentinel not in literal_req_body
    assert str(disk_file) in literal_req_body


@pytest.mark.parametrize(
    "bad_filename",
    [
        "",
        "   ",
        " leadingspace.txt",
        "trailingspace.txt ",
        "dir/file.txt",
        "dir\\file.txt",
        "../secret.txt",
        "..\\secret.txt",
        "a..b.txt",
        ".",
        "..",
        ".env",
        ".hidden.txt",
        "bad\x00name.txt",
        "bad\nname.txt",
        "bad\rname.txt",
        "bad\x7fname.txt",
        "noextension",
        "script.sh",
        "binary.exe",
        "page.html",
        "archive.zip",
        "doc.pdf",
        "a" * (MAX_UPLOAD_FILENAME_LENGTH - 3) + ".txt",
    ],
)
async def test_upload_rejects_invalid_filenames_before_network(bad_filename: str) -> None:
    """Invalid/disallowed filenames fail locally with validation_error and 0 HTTP calls."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_settings(enable_write=True)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(
                    "ram_upload_source_file",
                    {"source_id": "src-1", "filename": bad_filename, "content": "ok"},
                    raise_on_error=False,
                )
    assert res.is_error is True
    assert "validation_error" in res.content[0].text  # type: ignore[union-attr]
    assert router.calls.call_count == 0


@pytest.mark.parametrize(
    "bad_content_type",
    [
        "application/octet-stream",
        "text/html",
        "application/javascript",
        "application/pdf",
        "text/plain\r\nX-Injected: 1",
    ],
)
async def test_upload_rejects_disallowed_content_types_before_network(
    bad_content_type: str,
) -> None:
    """Disallowed or control-char content types fail locally before any HTTP request."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_settings(enable_write=True)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(
                    "ram_upload_source_file",
                    {
                        "source_id": "src-1",
                        "filename": "ok.txt",
                        "content": "hello",
                        "content_type": bad_content_type,
                    },
                    raise_on_error=False,
                )
    assert res.is_error is True
    assert "validation_error" in res.content[0].text  # type: ignore[union-attr]
    assert router.calls.call_count == 0


async def test_id_name_and_description_validation_rejects_before_network() -> None:
    """Invalid IDs, tag/source names, and descriptions fail locally with 0 HTTP calls."""
    bad_ids = ["", " ", "a/b", "a\\b", "..", "has space", "a\nb", "x" * (MAX_PATH_ID_LENGTH + 1)]
    bad_names = [
        "",
        "   ",
        "bad\x00name",
        "bad\nname",
        "bad\x7f",
        "n" * (MAX_RESOURCE_NAME_LENGTH + 1),
    ]
    bad_descs = ["bad\x00desc", "bad\x7fdesc", "d" * (MAX_DESCRIPTION_LENGTH + 1)]

    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_settings(enable_write=True)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                for bad_id in bad_ids:
                    for tool_name, args in (
                        ("ram_create_tag", {"name": "ok", "source_id": bad_id}),
                        (
                            "ram_tag_source_file",
                            {"source_id": bad_id, "file_id": "f1", "tag_id": "t1"},
                        ),
                        (
                            "ram_tag_source_file",
                            {"source_id": "s1", "file_id": bad_id, "tag_id": "t1"},
                        ),
                        (
                            "ram_tag_source_file",
                            {"source_id": "s1", "file_id": "f1", "tag_id": bad_id},
                        ),
                        (
                            "ram_untag_source_file",
                            {"source_id": bad_id, "file_id": "f1", "tag_id": "t1"},
                        ),
                        (
                            "ram_upload_source_file",
                            {"source_id": bad_id, "filename": "ok.txt", "content": "hi"},
                        ),
                    ):
                        res = await client.call_tool(tool_name, args, raise_on_error=False)
                        assert res.is_error is True
                        assert "validation_error" in res.content[0].text  # type: ignore[union-attr]

                for bad_name in bad_names:
                    for tool_name in ("ram_create_tag", "ram_create_local_source"):
                        res = await client.call_tool(
                            tool_name, {"name": bad_name}, raise_on_error=False
                        )
                        assert res.is_error is True
                        assert "validation_error" in res.content[0].text  # type: ignore[union-attr]

                for bad_desc in bad_descs:
                    for tool_name in ("ram_create_tag", "ram_create_local_source"):
                        res = await client.call_tool(
                            tool_name,
                            {"name": "ok", "description": bad_desc},
                            raise_on_error=False,
                        )
                        assert res.is_error is True
                        assert "validation_error" in res.content[0].text  # type: ignore[union-attr]

    assert router.calls.call_count == 0


@pytest.mark.parametrize(
    ("tool_name", "args", "method", "url_suffix", "expected_verify_tool"),
    [
        ("ram_create_tag", {"name": "t1"}, "POST", "/tags", "ram_list_tags"),
        (
            "ram_tag_source_file",
            {"source_id": "s1", "file_id": "f1", "tag_id": "t1"},
            "PUT",
            "/sources/s1/files/f1/tags/t1",
            "ram_get_source_file",
        ),
        (
            "ram_untag_source_file",
            {"source_id": "s1", "file_id": "f1", "tag_id": "t1"},
            "DELETE",
            "/sources/s1/files/f1/tags/t1",
            "ram_get_source_file",
        ),
        (
            "ram_upload_source_file",
            {"source_id": "s1", "filename": "a.txt", "content": "hi"},
            "POST",
            "/sources/s1/files",
            "ram_list_source_files",
        ),
        (
            "ram_create_local_source",
            {"name": "local-1"},
            "POST",
            "/sources",
            "ram_list_sources",
        ),
    ],
)
@pytest.mark.parametrize(
    ("exc_factory", "expected_category"),
    [
        (lambda: httpx.ReadTimeout("timed out"), "timeout_error"),
        (lambda: httpx.ConnectError("tls handshake failed"), "transport_error"),
    ],
)
async def test_write_no_retry_and_result_unknown_on_timeout_or_transport(
    tool_name: str,
    args: dict[str, Any],
    method: str,
    url_suffix: str,
    expected_verify_tool: str,
    exc_factory: Any,
    expected_category: str,
) -> None:
    """WRITE calls never retry on timeout/transport error and return 'result unknown' guidance."""
    with respx.mock(assert_all_called=True) as router:
        route = router.request(method, f"{BASE_URL}{url_suffix}").mock(side_effect=exc_factory())
        async with RAMClient(_settings(enable_write=True)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(tool_name, args, raise_on_error=False)

    assert route.call_count == 1
    assert res.is_error is True
    err_text = res.content[0].text  # type: ignore[union-attr]
    assert expected_category in err_text
    assert "result unknown: verify with the corresponding list tool" in err_text
    assert expected_verify_tool in err_text
    assert "before retrying" in err_text


@pytest.mark.parametrize(
    ("status_code", "expected_category"),
    [
        (400, "api_error"),
        (401, "authentication_error"),
        (403, "api_error"),
        (404, "api_error"),
        (409, "api_error"),
        (413, "api_error"),
        (415, "api_error"),
        (422, "api_error"),
        (429, "api_error"),
        (500, "api_error"),
        (502, "api_error"),
        (503, "api_error"),
    ],
)
async def test_write_error_matrix_sanitized_no_raw_bodies(
    status_code: int,
    expected_category: str,
) -> None:
    """All HTTP error status codes normalize cleanly without leaking HTML bodies or tokens."""
    with respx.mock(assert_all_called=True) as router:
        router.post(f"{BASE_URL}/tags").mock(
            return_value=httpx.Response(
                status_code,
                text=f"<html><body>raw error {UNIT_TOKEN} secret={SYNTH_SECRET}</body></html>",
                headers={"content-type": "text/html", "x-request-id": f"corr-{status_code}"},
            )
        )
        async with RAMClient(_settings(enable_write=True)) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(
                    "ram_create_tag",
                    {"name": "err-test"},
                    raise_on_error=False,
                )

    assert res.is_error is True
    err_text = res.content[0].text  # type: ignore[union-attr]
    assert expected_category in err_text
    assert f"status={status_code}" in err_text
    assert f"corr-{status_code}" in err_text
    assert "<html>" not in err_text
    assert UNIT_TOKEN not in err_text
    assert SYNTH_SECRET not in err_text


async def test_write_malformed_json_and_oversized_response_errors() -> None:
    """Malformed JSON on 2xx and oversized upstream responses are normalized safely."""
    with respx.mock(assert_all_called=True) as router:
        router.post(f"{BASE_URL}/tags").mock(
            side_effect=[
                httpx.Response(201, content=b"{not-json", headers={"x-request-id": "corr-badjson"}),
                httpx.Response(
                    201,
                    headers={
                        "content-length": str(MIN_MAX_RESPONSE_BYTES + 1),
                        "x-request-id": "corr-big",
                    },
                    content=b"x" * (MIN_MAX_RESPONSE_BYTES + 1),
                ),
            ]
        )
        async with RAMClient(
            _settings(enable_write=True, max_response_bytes=MIN_MAX_RESPONSE_BYTES)
        ) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                r_json = await client.call_tool(
                    "ram_create_tag", {"name": "t1"}, raise_on_error=False
                )
                r_big = await client.call_tool(
                    "ram_create_tag", {"name": "t2"}, raise_on_error=False
                )

    assert r_json.is_error is True
    assert "api_error" in r_json.content[0].text  # type: ignore[union-attr]
    assert "corr-badjson" in r_json.content[0].text  # type: ignore[union-attr]

    assert r_big.is_error is True
    assert "response_too_large" in r_big.content[0].text  # type: ignore[union-attr]
    assert "corr-big" in r_big.content[0].text  # type: ignore[union-attr]


async def test_remote_http_write_tools_enforce_request_scoped_auth_and_no_fallback() -> None:
    """In remote HTTP mode, WRITE tools use the caller's token, never local fallback or cookies."""
    seen_requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(
            201,
            json={"id": "tag-r1", "name": "remote-tag"},
            headers={"Set-Cookie": "ram_session=do_not_persist; Path=/"},
        )

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(LOCAL_FALLBACK_TOKEN),
        enable_write=True,
        mcp_landing_page_enabled=False,
    )
    verifier = _StaticBearerVerifier({USER_A_TOKEN: "user-a", USER_B_TOKEN: "user-b"})
    server = create_server(
        settings,
        remote=True,
        auth=verifier,
        http_transport=httpx.MockTransport(_handler),
    )
    app = server.http_app(path="/mcp", transport="streamable-http")

    def _make_client(token: str) -> Client[StreamableHttpTransport]:
        def _factory(**kwargs: object) -> httpx.AsyncClient:
            headers = dict(kwargs.pop("headers", None) or {})  # type: ignore[call-overload]
            headers["Authorization"] = f"Bearer {token}"
            return httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                headers=headers,
            )

        return Client(
            StreamableHttpTransport(
                "https://mcp.example.com/mcp",
                httpx_client_factory=_factory,
            )
        )

    async with (
        app.router.lifespan_context(app),
        _make_client(USER_A_TOKEN) as client_a,
        _make_client(USER_B_TOKEN) as client_b,
    ):
        res_a = await client_a.call_tool("ram_create_tag", {"name": "remote-tag"})
        res_b = await client_b.call_tool("ram_create_tag", {"name": "remote-tag"})

    assert res_a.is_error is False
    assert res_b.is_error is False
    assert len(seen_requests) == 2
    assert seen_requests[0].headers["authorization"] == f"Bearer {USER_A_TOKEN}"
    assert seen_requests[1].headers["authorization"] == f"Bearer {USER_B_TOKEN}"
    for req in seen_requests:
        assert LOCAL_FALLBACK_TOKEN not in req.headers.get("authorization", "")
        assert "cookie" not in req.headers
