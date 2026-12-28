"""End-to-end tests for Milestone 2D read-only Sources tools.

Covers ``ram_list_sources`` (``getSources``), ``ram_get_source`` (``getSource``),
``ram_list_source_files`` (``getSourceFiles``), and ``ram_get_source_file``
(``getSourceFile``), including unconditional secret redaction, ``remoteUri``
userinfo stripping, local path-ID validation, per-operation pagination (default 10,
MCPRAM policy max 50), sanitized HTTP 403 handling, and remote security invariants.
"""

from __future__ import annotations

import logging

import httpx
import pytest
import respx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.limits import MIN_MAX_RESPONSE_BYTES
from sas_ram_mcp.ram_client import (
    MAX_PATH_ID_LENGTH,
    SECRET_REDACTED_MARKER,
    RAMClient,
    strip_uri_userinfo,
)
from sas_ram_mcp.server import create_server
from sas_ram_mcp.tools.registry import ToolRiskClass, get_registered_tool_specs

BASE_URL = "https://ram.example.com/SASRetrievalAgentManager/api/v1"
LOCAL_FALLBACK_TOKEN = "LOCAL_FALLBACK_TOKEN_MUST_NOT_BE_USED_2D"
USER_A_TOKEN = "upstream-user-a-token-2d"
USER_B_TOKEN = "upstream-user-b-token-2d"


def _synthetic_marker(label: str) -> str:
    return "-".join(("unit-test-only", label, "x" * 12))


SYNTH_SECRET_TOP = _synthetic_marker("top")
SYNTH_SECRET_ENV = _synthetic_marker("env")
SYNTH_SECRET_NESTED = _synthetic_marker("nested")
SYNTH_SECRET_FLAGGED = _synthetic_marker("flagged")
SYNTH_SECRET_ASSIGN = _synthetic_marker("assign")
SYNTH_URI_USER = "unit-test-user"
SYNTH_URI_PASS = _synthetic_marker("uri-pass")

ALL_SYNTHETIC_SECRETS = (
    SYNTH_SECRET_TOP,
    SYNTH_SECRET_ENV,
    SYNTH_SECRET_NESTED,
    SYNTH_SECRET_FLAGGED,
    SYNTH_SECRET_ASSIGN,
    SYNTH_URI_USER,
    SYNTH_URI_PASS,
)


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
            client_id="test-client",
            scopes=["openid"],
            claims={"sub": sub, "client_id": "test-client"},
        )


def _local_settings(*, max_response_bytes: int = 1_048_576) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr("local-token-2d"),
        mcp_max_response_bytes=max_response_bytes,
    )


def _sample_source_with_secrets(source_id: str = "src-001") -> dict[str, object]:
    return {
        "id": source_id,
        "name": "Git Docs",
        "description": "Synced repository",
        "sourceType": "git",
        "inputType": "file",
        "localUri": "/ramuser/data/gitDocs",
        "remoteUri": f"https://{SYNTH_URI_USER}:{SYNTH_URI_PASS}@git.example.com:8443/org/repo.git",
        "secrets": {
            "apiKey": SYNTH_SECRET_TOP,
            "envVars": [
                {"name": "GIT_PAT", "value": SYNTH_SECRET_ENV},
                f"REPO_TOKEN={SYNTH_SECRET_ASSIGN}",
            ],
        },
        "metadata": {
            "schedule": "0 0 * * 5",
            "credentials": {
                "clientSecret": SYNTH_SECRET_NESTED,
            },
            "envVars": [
                {"name": "SERVICE_KEY", "value": SYNTH_SECRET_ENV},
            ],
            "customFields": [
                {"name": "custom_flag", "isSecret": True, "value": SYNTH_SECRET_FLAGGED},
                {"name": "region", "value": "us-east"},
            ],
        },
        "sourceTemplateId": "tpl-1",
        "sourceTemplateVersion": 2,
        "insertTimestamp": "2026-01-01T00:00:00Z",
        "updateTimestamp": "2026-01-02T00:00:00Z",
    }


def _sample_source_file(
    source_id: str = "src-001",
    file_id: str = "file-001",
) -> dict[str, object]:
    return {
        "sourceFileId": file_id,
        "sourceId": source_id,
        "filepath": "docs/handbook.pdf",
        "filters": {
            "category": "policy",
            "api_token": SYNTH_SECRET_TOP,
        },
        "metadata": {
            "size": 204800,
            "type": "pdf",
            "credential": SYNTH_SECRET_NESTED,
        },
        "insertTimestamp": "2026-01-01T00:00:00Z",
        "updateTimestamp": "2026-01-02T00:00:00Z",
    }


async def test_milestone_2d_registration_annotations_and_no_unredact_parameter() -> None:
    """All 2D tools register as READ_ONLY with exact operationIds and no opt-out of redaction."""
    server = create_server(_local_settings())
    specs = get_registered_tool_specs(server)
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}

    expected = {
        "ram_list_sources": ("getSources", "GET", "/sources"),
        "ram_get_source": ("getSource", "GET", "/sources/{sourceId}"),
        "ram_list_source_files": ("getSourceFiles", "GET", "/sources/{sourceId}/files"),
        "ram_get_source_file": ("getSourceFile", "GET", "/sources/{sourceId}/files/{fileId}"),
    }
    for name, (op_id, method, path) in expected.items():
        assert name in tools
        spec = specs[name]
        assert spec.risk_class is ToolRiskClass.READ_ONLY
        assert spec.operation_id == op_id
        assert spec.method == method
        assert spec.path == path
        assert spec.milestone == "2D"

        ann = tools[name].annotations
        assert ann is not None
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False
        assert ann.idempotent_hint is True

        props = tools[name].input_schema["properties"]
        for key in props:
            assert "secret" not in key.lower()
            assert "redact" not in key.lower()
            assert "include_content" not in key.lower()

    assert tools["ram_list_sources"].input_schema["properties"]["limit"]["default"] == 10
    assert tools["ram_list_source_files"].input_schema["properties"]["limit"]["default"] == 10
    assert "filter" not in tools["ram_list_sources"].input_schema["properties"]
    assert "filter" not in tools["ram_list_source_files"].input_schema["properties"]


def test_strip_uri_userinfo_variants() -> None:
    """strip_uri_userinfo removes credentials from standard and SCP-style URIs safely."""
    assert (
        strip_uri_userinfo("https://user:pass@git.example.com:8443/org/repo.git?a=1")
        == "https://git.example.com:8443/org/repo.git?a=1"
    )
    assert strip_uri_userinfo("https://token@git.example.com/org/repo.git") == (
        "https://git.example.com/org/repo.git"
    )
    assert (
        strip_uri_userinfo("user:pass@git.example.com:org/repo.git")
        == "git.example.com:org/repo.git"
    )
    assert (
        strip_uri_userinfo("https://github.com/example/repo.git")
        == "https://github.com/example/repo.git"
    )
    assert strip_uri_userinfo(None) is None


async def test_sources_unconditional_secret_redaction_in_outputs_logs_and_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Synthetic secrets never appear in MCP output, debug logs, or sanitized errors."""
    caplog.set_level(logging.DEBUG, logger="sas_ram_mcp")

    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}/sources").mock(
            return_value=httpx.Response(
                200,
                json={
                    "count": 1,
                    "items": [_sample_source_with_secrets("src-1")],
                    "limit": 10,
                    "name": "sources",
                    "start": 0,
                },
            )
        )
        router.get(f"{BASE_URL}/sources/src-1").mock(
            side_effect=[
                httpx.Response(200, json=_sample_source_with_secrets("src-1")),
                httpx.Response(
                    500,
                    json={
                        "errorCode": 500,
                        "message": f"Upstream error secret={SYNTH_SECRET_TOP}",
                        "details": [f"password={SYNTH_SECRET_NESTED}"],
                    },
                ),
            ]
        )
        router.get(f"{BASE_URL}/sources/src-1/files/file-1").mock(
            return_value=httpx.Response(200, json=_sample_source_file("src-1", "file-1"))
        )

        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res_list = await client.call_tool("ram_list_sources", {})
                res_get = await client.call_tool("ram_get_source", {"source_id": "src-1"})
                res_err = await client.call_tool(
                    "ram_get_source", {"source_id": "src-1"}, raise_on_error=False
                )
                res_file = await client.call_tool(
                    "ram_get_source_file", {"source_id": "src-1", "file_id": "file-1"}
                )

    for res in (res_list, res_get, res_err, res_file):
        serialized = str(res.structured_content) + res.content[0].text  # type: ignore[union-attr]
        for secret in ALL_SYNTHETIC_SECRETS:
            assert secret not in serialized

    all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    for secret in ALL_SYNTHETIC_SECRETS:
        assert secret not in all_logs

    # Verify exact redacted structure and preserved safe metadata.
    assert res_get.structured_content is not None
    src = res_get.structured_content
    assert src["secrets"] == SECRET_REDACTED_MARKER
    assert src["remote_uri"] == "https://git.example.com:8443/org/repo.git"
    assert src["metadata"]["schedule"] == "0 0 * * 5"
    assert src["metadata"]["credentials"] == SECRET_REDACTED_MARKER
    assert src["metadata"]["envVars"] == [{"name": "SERVICE_KEY", "value": SECRET_REDACTED_MARKER}]
    assert src["metadata"]["customFields"] == [
        {"name": "custom_flag", "isSecret": True, "value": SECRET_REDACTED_MARKER},
        {"name": "region", "value": "us-east"},
    ]

    assert res_file.structured_content is not None
    sf = res_file.structured_content
    assert sf["filepath"] == "docs/handbook.pdf"
    assert sf["metadata"]["size"] == 204800
    assert sf["metadata"]["credential"] == SECRET_REDACTED_MARKER
    assert sf["filters"]["category"] == "policy"
    assert sf["filters"]["api_token"] == SECRET_REDACTED_MARKER


async def test_sources_pagination_defaults_and_mcpram_policy_max_50() -> None:
    """ram_list_sources and ram_list_source_files respect OpenAPI default 10 and MCPRAM max 50."""
    with respx.mock(assert_all_called=True) as router:
        sources_route = router.get(f"{BASE_URL}/sources").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "count": 25,
                        "items": [_sample_source_with_secrets("src-1")],
                        "limit": 10,
                        "name": "sources",
                        "start": 0,
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "count": 1,
                        "items": [_sample_source_with_secrets("src-2")],
                        "limit": 50,
                        "name": "sources",
                        "start": 10,
                    },
                ),
            ]
        )
        files_route = router.get(f"{BASE_URL}/sources/src-1/files").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "count": 20,
                        "items": [_sample_source_file("src-1", "f-1")],
                        "limit": 10,
                        "name": "sourceFiles",
                        "start": 0,
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "count": 1,
                        "items": [_sample_source_file("src-1", "f-2")],
                        "limit": 50,
                        "name": "sourceFiles",
                        "start": 5,
                    },
                ),
            ]
        )

        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                s_def = await client.call_tool("ram_list_sources", {})
                s_max = await client.call_tool(
                    "ram_list_sources",
                    {"limit": 50, "start": 10, "sort_by": "name:ascending"},
                )
                s_over = await client.call_tool(
                    "ram_list_sources", {"limit": 51}, raise_on_error=False
                )
                s_zero = await client.call_tool(
                    "ram_list_sources", {"limit": 0}, raise_on_error=False
                )

                f_def = await client.call_tool("ram_list_source_files", {"source_id": "src-1"})
                f_max = await client.call_tool(
                    "ram_list_source_files",
                    {"source_id": "src-1", "limit": 50, "start": 5, "sort_by": "filepath"},
                )
                f_over = await client.call_tool(
                    "ram_list_source_files",
                    {"source_id": "src-1", "limit": 51},
                    raise_on_error=False,
                )
                f_neg = await client.call_tool(
                    "ram_list_source_files",
                    {"source_id": "src-1", "start": -1},
                    raise_on_error=False,
                )

    assert sources_route.call_count == 2
    assert dict(sources_route.calls[0].request.url.params) == {"limit": "10", "start": "0"}
    assert dict(sources_route.calls[1].request.url.params) == {
        "limit": "50",
        "start": "10",
        "sortBy": "name:ascending",
    }
    assert s_def.structured_content is not None and s_def.structured_content["has_more"] is True
    assert s_max.structured_content is not None and s_max.structured_content["has_more"] is False

    assert files_route.call_count == 2
    assert dict(files_route.calls[0].request.url.params) == {"limit": "10", "start": "0"}
    assert dict(files_route.calls[1].request.url.params) == {
        "limit": "50",
        "start": "5",
        "sortBy": "filepath",
    }
    assert f_def.structured_content is not None and f_def.structured_content["has_more"] is True
    assert f_max.structured_content is not None and f_max.structured_content["has_more"] is False

    for bad in (s_over, s_zero, f_over, f_neg):
        assert bad.is_error is True
        assert "validation_error" in bad.content[0].text  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        "has space",
        "line\nbreak",
        "a/b",
        "a\\b",
        ".",
        "..",
        "../etc",
        "foo..bar",
        "a%2fb",
        "a?x=1",
        "a#frag",
        "x" * (MAX_PATH_ID_LENGTH + 1),
    ],
)
async def test_sources_path_id_local_validation_rejects_before_network(bad_id: str) -> None:
    """Invalid source_id / file_id values fail locally with validation_error and 0 HTTP calls."""
    with respx.mock(assert_all_called=False) as router:
        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                r1 = await client.call_tool(
                    "ram_get_source", {"source_id": bad_id}, raise_on_error=False
                )
                r2 = await client.call_tool(
                    "ram_list_source_files", {"source_id": bad_id}, raise_on_error=False
                )
                r3 = await client.call_tool(
                    "ram_get_source_file",
                    {"source_id": bad_id, "file_id": "ok-file"},
                    raise_on_error=False,
                )
                r4 = await client.call_tool(
                    "ram_get_source_file",
                    {"source_id": "ok-source", "file_id": bad_id},
                    raise_on_error=False,
                )

        assert router.calls.call_count == 0

    for res in (r1, r2, r3, r4):
        assert res.is_error is True
        assert "validation_error" in res.content[0].text  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("tool_name", "args", "url_suffix", "expected_op"),
    [
        ("ram_list_sources", {}, "/sources", "getSources"),
        ("ram_get_source", {"source_id": "src-1"}, "/sources/src-1", "getSource"),
        ("ram_list_source_files", {"source_id": "src-1"}, "/sources/src-1/files", "getSourceFiles"),
        (
            "ram_get_source_file",
            {"source_id": "src-1", "file_id": "file-1"},
            "/sources/src-1/files/file-1",
            "getSourceFile",
        ),
    ],
)
async def test_sources_sanitized_403_for_unauthorized_users(
    tool_name: str,
    args: dict[str, object],
    url_suffix: str,
    expected_op: str,
) -> None:
    """Unauthorized callers receive a sanitized HTTP 403 ToolError on all Sources tools."""
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{BASE_URL}{url_suffix}").mock(
            return_value=httpx.Response(
                403,
                json={
                    "errorCode": 403,
                    "message": "Forbidden for user.test@example.invalid Bearer local-token-2d",
                    "details": [f"secret={SYNTH_SECRET_TOP}"],
                },
                headers={"x-request-id": "req-src-403"},
            )
        )
        async with RAMClient(_local_settings()) as ram_client:
            server = create_server(ram_client=ram_client)
            async with Client(server) as client:
                res = await client.call_tool(tool_name, args, raise_on_error=False)

    assert res.is_error is True
    text = res.content[0].text  # type: ignore[union-attr]
    assert "api_error" in text
    assert "status=403" in text
    assert f"operation={expected_op}" in text
    assert "req-src-403" in text
    assert "user.test@example.invalid" not in text
    assert "local-token-2d" not in text
    assert SYNTH_SECRET_TOP not in text


@pytest.mark.parametrize(
    ("tool_name", "args", "expected_path", "expected_op", "ok_payload"),
    [
        (
            "ram_list_sources",
            {},
            "/SASRetrievalAgentManager/api/v1/sources",
            "getSources",
            {"count": 0, "items": [], "limit": 10, "start": 0},
        ),
        (
            "ram_get_source",
            {"source_id": "src-1"},
            "/SASRetrievalAgentManager/api/v1/sources/src-1",
            "getSource",
            _sample_source_with_secrets("src-1"),
        ),
        (
            "ram_list_source_files",
            {"source_id": "src-1"},
            "/SASRetrievalAgentManager/api/v1/sources/src-1/files",
            "getSourceFiles",
            {"count": 0, "items": [], "limit": 10, "start": 0},
        ),
        (
            "ram_get_source_file",
            {"source_id": "src-1", "file_id": "file-1"},
            "/SASRetrievalAgentManager/api/v1/sources/src-1/files/file-1",
            "getSourceFile",
            _sample_source_file("src-1", "file-1"),
        ),
    ],
)
async def test_milestone_2d_remote_security_invariants_and_bounds(
    tool_name: str,
    args: dict[str, object],
    expected_path: str,
    expected_op: str,
    ok_payload: dict[str, object],
) -> None:
    """All 2D tools enforce request-scoped auth, no fallback/cookies/redirects, and byte cap."""
    seen_requests: list[httpx.Request] = []
    call_idx = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        call_idx += 1
        seen_requests.append(request)
        if call_idx == 1:
            return httpx.Response(
                200,
                json=ok_payload,
                headers={"Set-Cookie": "ram_session=do_not_persist; Path=/"},
            )
        if call_idx == 2:
            return httpx.Response(200, json=ok_payload)
        if call_idx == 3:
            return httpx.Response(302, headers={"Location": "https://evil.example.invalid/"})
        if call_idx == 4:
            return httpx.Response(
                403,
                text=f"<html>denied {USER_A_TOKEN}</html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(
            200,
            headers={"content-length": str(MIN_MAX_RESPONSE_BYTES + 1)},
            content=b"x" * (MIN_MAX_RESPONSE_BYTES + 1),
        )

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        base_url=BASE_URL,
        access_token=SecretStr(LOCAL_FALLBACK_TOKEN),
        mcp_max_response_bytes=MIN_MAX_RESPONSE_BYTES,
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
        res_a = await client_a.call_tool(tool_name, args)
        assert res_a.is_error is False
        res_b = await client_b.call_tool(tool_name, args)
        assert res_b.is_error is False
        res_redir = await client_a.call_tool(tool_name, args, raise_on_error=False)
        res_403 = await client_a.call_tool(tool_name, args, raise_on_error=False)
        res_big = await client_a.call_tool(tool_name, args, raise_on_error=False)

    assert len(seen_requests) == 5
    for req in seen_requests:
        assert req.method == "GET"
        assert req.url.path == expected_path
        assert LOCAL_FALLBACK_TOKEN not in req.headers.get("authorization", "")
        assert "cookie" not in req.headers

    assert seen_requests[0].headers["authorization"] == f"Bearer {USER_A_TOKEN}"
    assert seen_requests[1].headers["authorization"] == f"Bearer {USER_B_TOKEN}"
    assert res_redir.is_error is True
    assert res_403.is_error is True
    err_403 = res_403.content[0].text  # type: ignore[union-attr]
    assert "status=403" in err_403
    assert f"operation={expected_op}" in err_403
    assert USER_A_TOKEN not in err_403
    assert "<html>" not in err_403
    assert res_big.is_error is True
    err_big = res_big.content[0].text  # type: ignore[union-attr]
    assert "response_too_large" in err_big
    assert f"operation={expected_op}" in err_big
