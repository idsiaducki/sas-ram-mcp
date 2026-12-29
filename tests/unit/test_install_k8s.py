"""Focused unit tests for the minimal Kubernetes installation helper."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VALID_HEX_64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90" * 2
VALID_IMAGE = f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64}"
VIYA_HOST = "viya.example.invalid"
OIDC_ISSUER = f"https://{VIYA_HOST}/SASLogon/oauth/token"
ADMIN_TOKEN = "SYNTHETIC_ADMIN_TOKEN_DO_NOT_LOG_12345"

SAMPLE_KUSTOMIZE_OUTPUT = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: sas-ram-mcp-config
  namespace: <NAMESPACE>
data:
  SAS_RAM_BASE_URL: "https://<SAS_VIYA_HOST>/SASRetrievalAgentManager/api/v1"
  SAS_RAM_MCP_BASE_URL: "https://<SAS_VIYA_HOST>/sas-ram-mcp"
  SAS_RAM_MCP_AUTH_MODE: "oauth-proxy"
  SAS_RAM_MCP_ENABLE_WRITE: "false"
  SAS_RAM_MCP_ENABLE_DESTRUCTIVE: "false"
  SAS_RAM_MCP_LANDING_PAGE_ENABLED: "true"
  SAS_RAM_MCP_TOKEN_ISSUER: "<EXACT_OIDC_ISSUER_FROM_SASLOGON_DISCOVERY>"
  SAS_RAM_MCP_JWKS_URI: "https://<SAS_VIYA_HOST>/SASLogon/token_keys"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sas-ram-mcp
  namespace: <NAMESPACE>
spec:
  template:
    spec:
      securityContext:
        fsGroup: 10001
        fsGroupChangePolicy: OnRootMismatch
      containers:
        - name: sas-ram-mcp
          image: "<IMAGE_REFERENCE>"
"""


def _load_installer() -> ModuleType:
    module_path = REPO_ROOT / "scripts" / "install_k8s.py"
    spec = importlib.util.spec_from_file_location("mcpram_install_k8s", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ik = _load_installer()


class FakeKubectl:
    """Offline mock for kubectl commands recording every invocation."""

    def __init__(
        self,
        *,
        fqdn: str = VIYA_HOST,
        includes: str = "sas-mcp-server sas-other",
        secret_exists: bool = False,
        dry_run_fail: bool = False,
    ) -> None:
        self.fqdn = fqdn
        self.includes = includes
        self.secret_exists = secret_exists
        self.dry_run_fail = dry_run_fail
        self.calls: list[list[str]] = []
        self.stdin_by_call: list[str | None] = []

    def __call__(self, args: list[str], *, stdin_data: str | None = None) -> Any:
        self.calls.append(list(args))
        self.stdin_by_call.append(stdin_data)
        joined = " ".join(args)
        if "jsonpath={.spec.virtualhost.fqdn}" in joined:
            return ik.CommandResult(0, self.fqdn + "\n", "")
        if "jsonpath={.spec.includes[*].name}" in joined:
            return ik.CommandResult(0, self.includes + "\n", "")
        if "get secret sas-ram-mcp-secrets" in joined:
            out = "sas-ram-mcp-secrets   Opaque   1   1d\n" if self.secret_exists else ""
            return ik.CommandResult(0, out, "")
        if "kustomize" in args:
            return ik.CommandResult(0, SAMPLE_KUSTOMIZE_OUTPUT, "")
        if "--dry-run=server" in args:
            if self.dry_run_fail:
                return ik.CommandResult(1, "", "admission webhook denied request")
            return ik.CommandResult(0, "configured (server dry run)\n", "")
        if "get httpproxy sas-httpproxy-root -o yaml" in joined:
            return ik.CommandResult(0, "apiVersion: projectcontour.io/v1\nkind: HTTPProxy\n", "")
        return ik.CommandResult(0, "ok\n", "")


class FakeHttp:
    """Offline mock for SASLogon OIDC discovery and OAuth client REST API."""

    def __init__(
        self,
        *,
        oidc_status: int = 200,
        oauth_get_status: int = 200,
        oauth_get_body: Any = None,
        oauth_get_sequence: list[tuple[int, Any]] | None = None,
        oauth_post_status: int = 201,
        oauth_post_body: Any = None,
    ) -> None:
        self.oidc_status = oidc_status
        self.oauth_get_status = oauth_get_status
        self.oauth_get_body = oauth_get_body
        self.oauth_get_sequence = (
            list(oauth_get_sequence) if oauth_get_sequence is not None else None
        )
        self.oauth_post_status = oauth_post_status
        self.oauth_post_body = oauth_post_body
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    @staticmethod
    def _serialize(body: Any) -> str:
        if isinstance(body, str):
            return body
        return json.dumps(body)

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> Any:
        self.calls.append((method, url, headers, body))
        if url.endswith("/.well-known/openid-configuration"):
            return ik.HttpResult(self.oidc_status, json.dumps({"issuer": OIDC_ISSUER}))
        if "/SASLogon/oauth/clients/" in url and method == "GET":
            if self.oauth_get_sequence is not None and self.oauth_get_sequence:
                status, resp_body = self.oauth_get_sequence.pop(0)
                return ik.HttpResult(status, self._serialize(resp_body))
            resp_body = (
                _valid_oauth_client() if self.oauth_get_body is None else self.oauth_get_body
            )
            return ik.HttpResult(self.oauth_get_status, self._serialize(resp_body))
        if url.endswith("/SASLogon/oauth/clients") and method == "POST":
            resp_body = (
                _valid_oauth_client() if self.oauth_post_body is None else self.oauth_post_body
            )
            return ik.HttpResult(self.oauth_post_status, self._serialize(resp_body))
        return ik.HttpResult(404, "{}")


def _valid_oauth_client(**overrides: Any) -> dict[str, Any]:
    """Return a valid SASLogon public OAuth client JSON object (live-observed shape)."""
    client: dict[str, Any] = {
        "client_id": "sas-ram-mcp",
        "allowpublic": True,
        "autoapprove": ["true"],
        "scope": ["openid"],
        "authorized_grant_types": ["refresh_token", "authorization_code"],
        "redirect_uri": [f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback"],
    }
    client.update(overrides)
    return client


def _cfg(tmp_path: Path, **overrides: Any) -> Any:
    kwargs: dict[str, Any] = {
        "namespace": "viya",
        "viya_host": VIYA_HOST,
        "image_ref": VALID_IMAGE,
        "rendered_output": tmp_path / "rendered.yaml",
    }
    kwargs.update(overrides)
    return ik.InstallConfig(**kwargs)


def test_read_only_default_dry_run_makes_no_mutations(tmp_path: Path) -> None:
    kubectl = FakeKubectl(secret_exists=False)
    http = FakeHttp()
    buf = io.StringIO()

    plan = ik.run_install(_cfg(tmp_path), run_cmd=kubectl, http_req=http, out=buf)

    assert plan["applied"] is False
    assert plan["enable_write"] is False
    assert plan["enable_destructive"] is False
    assert plan["landing_page_enabled"] is True
    assert plan["secret_exists"] is False
    assert plan["oauth_client_verification"] == "SKIPPED"
    rendered = (tmp_path / "rendered.yaml").read_text(encoding="utf-8")
    assert 'SAS_RAM_MCP_ENABLE_WRITE: "false"' in rendered
    assert 'SAS_RAM_MCP_ENABLE_DESTRUCTIVE: "false"' in rendered
    assert 'SAS_RAM_MCP_LANDING_PAGE_ENABLED: "true"' in rendered
    assert "fsGroup: 10001" in rendered

    # Dry-run must NEVER create secret, apply without --dry-run=server, rollout, or patch
    assert not any("create" in c for c in kubectl.calls)
    assert not any("patch" in c for c in kubectl.calls)
    assert not any("rollout" in c for c in kubectl.calls)
    assert any("--dry-run=server" in c for c in kubectl.calls)
    assert not any(m == "POST" for m, _, _, _ in http.calls)
    output = buf.getvalue()
    assert "SASLOGON_CLIENT_VERIFICATION=SKIPPED" in output
    assert (
        "Kubernetes READY 1/1 does not validate upstream SASLogon OAuth client registration."
        in output
    )
    assert "External MCP authentication may fail" in output
    assert "DRY-RUN COMPLETE" in output


def test_write_opt_in_and_landing_page_opt_out_keep_destructive_disabled(tmp_path: Path) -> None:
    kubectl = FakeKubectl(secret_exists=True)
    http = FakeHttp()

    plan = ik.run_install(
        _cfg(tmp_path, enable_write=True, landing_page_enabled=False),
        run_cmd=kubectl,
        http_req=http,
        out=io.StringIO(),
    )

    assert plan["enable_write"] is True
    assert plan["enable_destructive"] is False
    assert plan["landing_page_enabled"] is False
    rendered = (tmp_path / "rendered.yaml").read_text(encoding="utf-8")
    assert 'SAS_RAM_MCP_ENABLE_WRITE: "true"' in rendered
    assert 'SAS_RAM_MCP_ENABLE_DESTRUCTIVE: "false"' in rendered
    assert 'SAS_RAM_MCP_LANDING_PAGE_ENABLED: "false"' in rendered


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"namespace": "BAD_NS"}, "Invalid Kubernetes namespace"),
        ({"viya_host": "https://viya.example.invalid"}, "Invalid VIYA_HOST"),
        ({"image_ref": f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64}a"}, "got 65"),
        ({"image_ref": "ghcr.io/idsiaducki/sas-ram-mcp:latest"}, "@sha256:"),
    ],
)
def test_invalid_config_and_invalid_image_digest_fail_fast(
    tmp_path: Path,
    overrides: dict[str, Any],
    match: str,
) -> None:
    kubectl = FakeKubectl()
    http = FakeHttp()
    with pytest.raises(ik.InstallError, match=match):
        ik.run_install(_cfg(tmp_path, **overrides), run_cmd=kubectl, http_req=http)
    assert kubectl.calls == []
    assert http.calls == []


def test_oauth_client_existing_preserved_and_missing_requires_explicit_registration(
    tmp_path: Path,
) -> None:
    kubectl = FakeKubectl(secret_exists=True)

    # Existing valid OAuth client (HTTP 200): verified and preserved, zero POST calls
    http_exists = FakeHttp(oauth_get_status=200, oauth_get_body=_valid_oauth_client())
    buf = io.StringIO()
    plan = ik.run_install(
        _cfg(tmp_path, apply=True, register_oauth_client=True),
        run_cmd=kubectl,
        http_req=http_exists,
        admin_token=ADMIN_TOKEN,
        out=buf,
    )
    assert plan["oauth_client_verification"] == "VERIFIED"
    assert "VERIFIED" in plan["oauth_client_status"]
    assert "SASLOGON_CLIENT_VERIFICATION=VERIFIED" in buf.getvalue()
    assert not any(m == "POST" for m, _, _, _ in http_exists.calls)
    assert ADMIN_TOKEN not in buf.getvalue()

    # Missing OAuth client (HTTP 404) without --register-oauth-client fails fast
    http_missing = FakeHttp(oauth_get_status=404)
    with pytest.raises(ik.InstallError, match="SASLOGON_CLIENT_VERIFICATION=MISSING") as exc_info:
        ik.run_install(
            _cfg(tmp_path),
            run_cmd=kubectl,
            http_req=http_missing,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    assert "--register-oauth-client" in str(exc_info.value)
    assert ADMIN_TOKEN not in str(exc_info.value)

    # Missing OAuth client (HTTP 404) with --register-oauth-client in dry-run does NOT POST
    http_dry = FakeHttp(oauth_get_status=404)
    buf_dry = io.StringIO()
    dry_plan = ik.run_install(
        _cfg(tmp_path, apply=False, register_oauth_client=True),
        run_cmd=kubectl,
        http_req=http_dry,
        admin_token=ADMIN_TOKEN,
        out=buf_dry,
    )
    assert dry_plan["oauth_client_verification"] == "MISSING"
    assert "MISSING" in dry_plan["oauth_client_status"]
    assert "SASLOGON_CLIENT_VERIFICATION=MISSING" in buf_dry.getvalue()
    assert not any(m == "POST" for m, _, _, _ in http_dry.calls)
    assert ADMIN_TOKEN not in buf_dry.getvalue()

    # Missing OAuth client with --apply --register-oauth-client POSTs contract and GETs to verify
    http_reg = FakeHttp(
        oauth_get_sequence=[
            (404, {}),
            (200, _valid_oauth_client()),
        ],
        oauth_post_status=201,
        oauth_post_body=_valid_oauth_client(),
    )
    buf_reg = io.StringIO()
    reg_plan = ik.run_install(
        _cfg(tmp_path, apply=True, register_oauth_client=True),
        run_cmd=kubectl,
        http_req=http_reg,
        admin_token=ADMIN_TOKEN,
        out=buf_reg,
    )
    assert reg_plan["oauth_client_verification"] == "REGISTERED"
    assert "REGISTERED" in reg_plan["oauth_client_status"]
    assert "SASLOGON_CLIENT_VERIFICATION=REGISTERED" in buf_reg.getvalue()
    oauth_calls = [(m, u) for m, u, _, _ in http_reg.calls if "/SASLogon/oauth/clients" in u]
    assert [m for m, _ in oauth_calls] == ["GET", "POST", "GET"]
    posts = [(u, b) for m, u, _, b in http_reg.calls if m == "POST"]
    assert len(posts) == 1
    body = json.loads(posts[0][1].decode("utf-8"))
    assert body == {
        "client_id": "sas-ram-mcp",
        "allowpublic": True,
        "autoapprove": True,
        "scope": ["openid"],
        "authorized_grant_types": ["authorization_code", "refresh_token"],
        "redirect_uri": [f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback"],
    }
    assert ADMIN_TOKEN not in buf_reg.getvalue()


def test_apply_creates_missing_secret_and_patches_root_proxy_without_duplicating(
    tmp_path: Path,
) -> None:
    # Case 1: Secret missing + sas-ram-mcp not yet in sas-httpproxy-root
    kubectl = FakeKubectl(includes="sas-mcp-server", secret_exists=False)
    http = FakeHttp()
    buf = io.StringIO()

    plan = ik.run_install(
        _cfg(tmp_path, apply=True),
        run_cmd=kubectl,
        http_req=http,
        out=buf,
    )
    assert plan["applied"] is True
    # Secret must be created via stdin ('kubectl create -f -'), NEVER via --from-literal in argv
    create_indices = [i for i, c in enumerate(kubectl.calls) if "create" in c]
    assert len(create_indices) == 1
    create_cmd = kubectl.calls[create_indices[0]]
    assert create_cmd == ["kubectl", "-n", "viya", "create", "-f", "-"]
    for call in kubectl.calls:
        joined = " ".join(call)
        assert "--from-literal" not in joined
        assert "SAS_RAM_MCP_JWT_SIGNING_KEY" not in joined
    secret_stdin = kubectl.stdin_by_call[create_indices[0]]
    assert secret_stdin is not None
    secret_doc = json.loads(secret_stdin)
    assert secret_doc["kind"] == "Secret"
    assert secret_doc["metadata"]["name"] == "sas-ram-mcp-secrets"
    key_val = secret_doc["stringData"]["SAS_RAM_MCP_JWT_SIGNING_KEY"]
    assert len(key_val) >= 48
    assert key_val not in buf.getvalue()
    patch_calls = [c for c in kubectl.calls if "patch" in c]
    assert len(patch_calls) == 1
    assert "--type=json" in patch_calls[0]
    assert '{"op": "add", "path": "/spec/includes/-", "value": {"name": "sas-ram-mcp"}}' in (
        " ".join(patch_calls[0])
    )
    # Clean up generated backup file in /tmp
    backup_path = Path(plan["root_proxy_backup"])
    assert backup_path.is_file()
    backup_path.unlink(missing_ok=True)

    # Case 2: Secret exists + sas-ram-mcp already included -> no recreate, no duplicate patch
    kubectl_existing = FakeKubectl(includes="sas-mcp-server sas-ram-mcp", secret_exists=True)
    plan2 = ik.run_install(
        _cfg(tmp_path, apply=True),
        run_cmd=kubectl_existing,
        http_req=http,
        out=io.StringIO(),
    )
    assert plan2["root_proxy_already_included"] is True
    assert not any("create" in c for c in kubectl_existing.calls)
    assert not any("patch" in c for c in kubectl_existing.calls)


def test_failure_handling_aborts_without_deleting_or_mutating(tmp_path: Path) -> None:
    # FQDN mismatch aborts immediately
    kubectl_wrong_fqdn = FakeKubectl(fqdn="other-cluster.example.invalid")
    with pytest.raises(ik.InstallError, match="FQDN mismatch"):
        ik.run_install(_cfg(tmp_path, apply=True), run_cmd=kubectl_wrong_fqdn, http_req=FakeHttp())
    assert not any("apply" in c or "delete" in c for c in kubectl_wrong_fqdn.calls)

    # Server-side dry-run failure aborts before ANY mutation (no OAuth POST, Secret, apply, delete)
    kubectl_dry_fail = FakeKubectl(dry_run_fail=True, secret_exists=False)
    http_dry_fail = FakeHttp(oauth_get_status=404, oauth_post_status=201)
    with pytest.raises(ik.InstallError, match="admission webhook denied"):
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl_dry_fail,
            http_req=http_dry_fail,
            admin_token=ADMIN_TOKEN,
        )
    assert not any("create" in c or "delete" in c or "patch" in c for c in kubectl_dry_fail.calls)
    assert not any(m == "POST" for m, _, _, _ in http_dry_fail.calls)


def test_missing_admin_token_reports_skipped_and_requires_token_for_registration(
    tmp_path: Path,
) -> None:
    kubectl = FakeKubectl(secret_exists=True, includes="sas-mcp-server sas-ram-mcp")
    http = FakeHttp()
    buf = io.StringIO()

    # Apply without SAS_ADMIN_TOKEN succeeds for Kubernetes but never implies OAuth readiness
    plan = ik.run_install(
        _cfg(tmp_path, apply=True),
        run_cmd=kubectl,
        http_req=http,
        admin_token=None,
        out=buf,
    )
    assert plan["applied"] is True
    assert plan["oauth_client_verification"] == "SKIPPED"
    output = buf.getvalue()
    assert "SASLOGON_CLIENT_VERIFICATION=SKIPPED" in output
    assert "Kubernetes readiness does not verify upstream SASLogon OAuth client" in output
    assert "External MCP authentication may fail" in output
    assert not any("/SASLogon/oauth/clients" in u for _, u, _, _ in http.calls)

    # Whitespace-only SAS_ADMIN_TOKEN is treated as absent
    buf_ws = io.StringIO()
    plan_ws = ik.run_install(
        _cfg(tmp_path, apply=False),
        run_cmd=kubectl,
        http_req=FakeHttp(),
        admin_token="   ",
        out=buf_ws,
    )
    assert plan_ws["oauth_client_verification"] == "SKIPPED"
    assert "SASLOGON_CLIENT_VERIFICATION=SKIPPED" in buf_ws.getvalue()

    # --register-oauth-client without SAS_ADMIN_TOKEN fails closed
    with pytest.raises(ik.InstallError, match="SAS_ADMIN_TOKEN"):
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl,
            http_req=FakeHttp(),
            admin_token=None,
            out=io.StringIO(),
        )


@pytest.mark.parametrize(
    "client_overrides",
    [
        # Live-observed SASLogon Java/stringified redirect_uri format
        {
            "allowpublic": True,
            "autoapprove": ["true"],
            "scope": ["openid"],
            "authorized_grant_types": ["refresh_token", "authorization_code"],
            "redirect_uri": f"[https://{VIYA_HOST}/sas-ram-mcp/auth/callback]",
        },
        # Single-quoted bracketed list strings
        {
            "allowpublic": "true",
            "autoapprove": "['true']",
            "scope": "['openid']",
            "authorized_grant_types": "['refresh_token', 'authorization_code']",
            "redirect_uri": f"['https://{VIYA_HOST}/sas-ram-mcp/auth/callback']",
        },
        # JSON-encoded list strings
        {
            "allowpublic": True,
            "autoapprove": True,
            "scope": '["openid"]',
            "authorized_grant_types": '["authorization_code", "refresh_token"]',
            "redirect_uri": json.dumps([f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback"]),
        },
        # Plain string / comma or space delimited values
        {
            "allowpublic": "True",
            "autoapprove": "true",
            "scope": "openid",
            "authorized_grant_types": "authorization_code, refresh_token",
            "redirect_uri": f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback",
        },
        # Space-delimited grant types and extra benign scope alongside openid
        {
            "allowpublic": True,
            "autoapprove": [True],
            "scope": "openid uaa.user",
            "authorized_grant_types": "refresh_token authorization_code",
            "redirect_uri": [f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback"],
        },
    ],
)
def test_saslogon_supported_serialization_formats_verify_cleanly(
    tmp_path: Path,
    client_overrides: dict[str, Any],
) -> None:
    kubectl = FakeKubectl(secret_exists=True)
    http = FakeHttp(oauth_get_status=200, oauth_get_body=_valid_oauth_client(**client_overrides))
    buf = io.StringIO()

    plan = ik.run_install(
        _cfg(tmp_path, apply=False),
        run_cmd=kubectl,
        http_req=http,
        admin_token=ADMIN_TOKEN,
        out=buf,
    )
    assert plan["oauth_client_verification"] == "VERIFIED"
    assert "SASLOGON_CLIENT_VERIFICATION=VERIFIED" in buf.getvalue()
    assert not any(m == "POST" for m, _, _, _ in http.calls)
    assert ADMIN_TOKEN not in buf.getvalue()


@pytest.mark.parametrize(
    ("overrides", "expected_field"),
    [
        ({"client_id": "other-client"}, "client_id"),
        ({"allowpublic": False}, "allowpublic"),
        ({"allowpublic": "false"}, "allowpublic"),
        ({"allowpublic": 1}, "allowpublic"),
        ({"allowpublic": ["true"]}, "allowpublic"),
        ({"autoapprove": False}, "autoapprove"),
        ({"autoapprove": ["false"]}, "autoapprove"),
        ({"autoapprove": ["true", "false"]}, "autoapprove"),
        ({"autoapprove": "openid"}, "autoapprove"),
        ({"scope": ["profile"]}, "scope"),
        ({"scope": []}, "scope"),
        ({"scope": "[openid"}, "scope"),
        ({"authorized_grant_types": ["refresh_token"]}, "authorization_code"),
        ({"authorized_grant_types": ["authorization_code"]}, "refresh_token"),
        ({"authorized_grant_types": "['authorization_code']"}, "refresh_token"),
        ({"authorized_grant_types": ""}, "authorized_grant_types"),
        (
            {"redirect_uri": ["https://wrong-host.example.invalid/sas-ram-mcp/auth/callback"]},
            "redirect_uri",
        ),
        (
            {"redirect_uri": [f"http://{VIYA_HOST}/sas-ram-mcp/auth/callback"]},
            "redirect_uri",
        ),
        (
            {
                "redirect_uri": [
                    f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback",
                    "http://localhost:8080/callback",
                ]
            },
            "redirect_uri",
        ),
        (
            {"redirect_uri": f"[https://{VIYA_HOST}/sas-ram-mcp/auth/callback"},
            "redirect_uri",
        ),
        (
            {"redirect_uri": f"['https://{VIYA_HOST}/sas-ram-mcp/auth/callback]"},
            "redirect_uri",
        ),
        ({"redirect_uri": []}, "redirect_uri"),
    ],
)
def test_existing_invalid_oauth_client_fails_closed_without_overwrite_or_apply(
    tmp_path: Path,
    overrides: dict[str, Any],
    expected_field: str,
) -> None:
    kubectl = FakeKubectl(secret_exists=False)
    http = FakeHttp(oauth_get_status=200, oauth_get_body=_valid_oauth_client(**overrides))

    with pytest.raises(ik.InstallError) as exc_info:
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl,
            http_req=http,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )

    msg = str(exc_info.value)
    assert "SASLOGON_CLIENT_VERIFICATION=INVALID" in msg
    assert expected_field in msg
    assert ADMIN_TOKEN not in msg
    # Existing client must NEVER be overwritten, and Kubernetes must NEVER be mutated
    assert not any(m == "POST" for m, _, _, _ in http.calls)
    assert not any("create" in c for c in kubectl.calls)
    assert not any("apply" in c for c in kubectl.calls)
    assert not any("patch" in c for c in kubectl.calls)


@pytest.mark.parametrize("status_code", [401, 403, 500, 503])
def test_unexpected_http_status_on_oauth_get_fails_closed_without_leaking_token(
    tmp_path: Path,
    status_code: int,
) -> None:
    kubectl = FakeKubectl(secret_exists=True)
    http = FakeHttp(oauth_get_status=status_code, oauth_get_body=f"error {ADMIN_TOKEN}")

    with pytest.raises(ik.InstallError) as exc_info:
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl,
            http_req=http,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    msg = str(exc_info.value)
    assert "SASLOGON_CLIENT_VERIFICATION=INVALID" in msg
    assert f"HTTP {status_code}" in msg
    assert ADMIN_TOKEN not in msg
    assert not any(m == "POST" for m, _, _, _ in http.calls)
    assert not any("apply" in c for c in kubectl.calls)


def test_registration_response_and_post_registration_get_failures_abort_before_apply(
    tmp_path: Path,
) -> None:
    # 1. POST returns HTTP 500
    kubectl1 = FakeKubectl(secret_exists=False)
    http1 = FakeHttp(oauth_get_status=404, oauth_post_status=500, oauth_post_body=ADMIN_TOKEN)
    with pytest.raises(ik.InstallError, match="HTTP 500") as exc1:
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl1,
            http_req=http1,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    assert ADMIN_TOKEN not in str(exc1.value)
    assert not any("create" in c for c in kubectl1.calls)
    assert not any(
        c[-2:] == ["-f", str(tmp_path / "rendered.yaml")] and "--dry-run=server" not in c
        for c in kubectl1.calls
    )

    # 2. POST returns HTTP 201 with malformed JSON
    kubectl2 = FakeKubectl(secret_exists=False)
    http2 = FakeHttp(oauth_get_status=404, oauth_post_status=201, oauth_post_body="not-json")
    with pytest.raises(ik.InstallError, match="not valid JSON"):
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl2,
            http_req=http2,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    assert not any("create" in c for c in kubectl2.calls)

    # 3. POST returns HTTP 201 with wrong client_id
    kubectl3 = FakeKubectl(secret_exists=False)
    http3 = FakeHttp(
        oauth_get_status=404,
        oauth_post_status=201,
        oauth_post_body={"client_id": "wrong-id"},
    )
    with pytest.raises(ik.InstallError, match="missing expected client_id"):
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl3,
            http_req=http3,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    assert not any("create" in c for c in kubectl3.calls)

    # 4. POST returns 201, but subsequent GET returns 404
    kubectl4 = FakeKubectl(secret_exists=False)
    http4 = FakeHttp(
        oauth_get_sequence=[(404, {}), (404, {})],
        oauth_post_status=201,
        oauth_post_body=_valid_oauth_client(),
    )
    with pytest.raises(ik.InstallError, match="Post-registration verification GET"):
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl4,
            http_req=http4,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    assert not any("create" in c for c in kubectl4.calls)

    # 5. POST returns 201, but subsequent GET returns invalid contract (allowpublic=False)
    kubectl5 = FakeKubectl(secret_exists=False)
    http5 = FakeHttp(
        oauth_get_sequence=[(404, {}), (200, _valid_oauth_client(allowpublic=False))],
        oauth_post_status=201,
        oauth_post_body=_valid_oauth_client(),
    )
    with pytest.raises(ik.InstallError, match="allowpublic"):
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl5,
            http_req=http5,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )
    assert not any("create" in c for c in kubectl5.calls)


def test_invalid_redirect_uri_error_does_not_echo_received_value(tmp_path: Path) -> None:
    unexpected_uri = "https://untrusted-attacker.example.invalid/steal?secret=leak_marker"
    kubectl = FakeKubectl(secret_exists=True)
    http = FakeHttp(
        oauth_get_status=200,
        oauth_get_body=_valid_oauth_client(redirect_uri=[unexpected_uri]),
    )

    with pytest.raises(ik.InstallError) as exc_info:
        ik.run_install(
            _cfg(tmp_path, apply=False),
            run_cmd=kubectl,
            http_req=http,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )

    msg = str(exc_info.value)
    assert "SASLOGON_CLIENT_VERIFICATION=INVALID" in msg
    assert "redirect_uri" in msg
    assert f"https://{VIYA_HOST}/sas-ram-mcp/auth/callback" in msg
    assert unexpected_uri not in msg
    assert "untrusted-attacker" not in msg
    assert "leak_marker" not in msg
    assert ADMIN_TOKEN not in msg


@pytest.mark.parametrize(
    "malformed_token",
    [
        f" {ADMIN_TOKEN}",
        f"{ADMIN_TOKEN} ",
        f" {ADMIN_TOKEN}\n",
        f"\t{ADMIN_TOKEN}\r\n",
        f"{ADMIN_TOKEN} extra",
    ],
)
def test_malformed_admin_token_with_whitespace_fails_closed_without_echoing_token(
    tmp_path: Path,
    malformed_token: str,
) -> None:
    kubectl = FakeKubectl(secret_exists=True)
    http = FakeHttp(oauth_get_status=200, oauth_get_body=_valid_oauth_client())

    with pytest.raises(ik.InstallError, match="Malformed SAS_ADMIN_TOKEN") as exc_info:
        ik.run_install(
            _cfg(tmp_path, apply=True, register_oauth_client=True),
            run_cmd=kubectl,
            http_req=http,
            admin_token=malformed_token,
            out=io.StringIO(),
        )

    msg = str(exc_info.value)
    assert ADMIN_TOKEN not in msg
    assert malformed_token not in msg
    assert not any("/SASLogon/oauth/clients" in u for _, u, _, _ in http.calls)
    assert not any("apply" in c for c in kubectl.calls)


def test_cli_main_rejects_padded_admin_token_without_silently_stripping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    padded_token = f" {ADMIN_TOKEN}\n"
    monkeypatch.setenv("SAS_ADMIN_TOKEN", padded_token)
    monkeypatch.setattr(ik, "_default_run_cmd", FakeKubectl(secret_exists=True))
    monkeypatch.setattr(ik, "_default_http_request", FakeHttp(oauth_get_status=200))

    rc = ik.main(
        [
            "--namespace",
            "viya",
            "--viya-host",
            VIYA_HOST,
            "--image-ref",
            VALID_IMAGE,
            "--output",
            str(tmp_path / "rendered.yaml"),
        ]
    )

    captured = capsys.readouterr()
    assert rc == 1
    assert "Malformed SAS_ADMIN_TOKEN" in captured.err
    assert ADMIN_TOKEN not in captured.err
    assert ADMIN_TOKEN not in captured.out
