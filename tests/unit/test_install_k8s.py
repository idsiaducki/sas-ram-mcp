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
        oauth_post_status: int = 201,
    ) -> None:
        self.oidc_status = oidc_status
        self.oauth_get_status = oauth_get_status
        self.oauth_post_status = oauth_post_status
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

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
            return ik.HttpResult(self.oauth_get_status, "{}")
        if url.endswith("/SASLogon/oauth/clients") and method == "POST":
            return ik.HttpResult(self.oauth_post_status, "{}")
        return ik.HttpResult(404, "{}")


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
    assert "DRY-RUN COMPLETE" in buf.getvalue()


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

    # Existing OAuth client (HTTP 200): preserved, zero POST calls
    http_exists = FakeHttp(oauth_get_status=200)
    buf = io.StringIO()
    plan = ik.run_install(
        _cfg(tmp_path, apply=True, register_oauth_client=True),
        run_cmd=kubectl,
        http_req=http_exists,
        admin_token=ADMIN_TOKEN,
        out=buf,
    )
    assert "EXISTS" in plan["oauth_client_status"]
    assert not any(m == "POST" for m, _, _, _ in http_exists.calls)
    assert ADMIN_TOKEN not in buf.getvalue()

    # Missing OAuth client (HTTP 404) without --register-oauth-client fails fast
    http_missing = FakeHttp(oauth_get_status=404)
    with pytest.raises(ik.InstallError, match="does not exist"):
        ik.run_install(
            _cfg(tmp_path),
            run_cmd=kubectl,
            http_req=http_missing,
            admin_token=ADMIN_TOKEN,
            out=io.StringIO(),
        )

    # Missing OAuth client (HTTP 404) with --register-oauth-client in dry-run does NOT POST
    http_dry = FakeHttp(oauth_get_status=404)
    dry_plan = ik.run_install(
        _cfg(tmp_path, apply=False, register_oauth_client=True),
        run_cmd=kubectl,
        http_req=http_dry,
        admin_token=ADMIN_TOKEN,
        out=io.StringIO(),
    )
    assert "MISSING" in dry_plan["oauth_client_status"]
    assert not any(m == "POST" for m, _, _, _ in http_dry.calls)

    # Missing OAuth client with --apply --register-oauth-client POSTs exact public client contract
    http_reg = FakeHttp(oauth_get_status=404, oauth_post_status=201)
    buf_reg = io.StringIO()
    reg_plan = ik.run_install(
        _cfg(tmp_path, apply=True, register_oauth_client=True),
        run_cmd=kubectl,
        http_req=http_reg,
        admin_token=ADMIN_TOKEN,
        out=buf_reg,
    )
    assert "REGISTERED" in reg_plan["oauth_client_status"]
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
