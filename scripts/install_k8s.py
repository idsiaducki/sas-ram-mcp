#!/usr/bin/env python3
"""Minimal, safe Kubernetes installation helper for MCPRAM on SAS Viya.

Runs directly from any workstation or bastion host using only the Python standard
library and ``kubectl``. Reuses ``scripts/validate_image_digest.py`` and
``deploy/kubernetes/overlays/oauth-proxy`` (referencing ``deploy/kubernetes/base``).

Safety contract:
- Read-only by default (preflight, render, digest check, and ``--dry-run=server``).
- Requires explicit ``--apply`` to create/update Kubernetes resources.
- Preserves TLS verification, OAuth Proxy, ``fsGroup: 10001``, ``READ_ONLY``
  default, ``WRITE`` opt-in, ``DESTRUCTIVE`` disabled, and existing
  ``sas-httpproxy-root`` / ``sas-mcp-server`` / ``/mcp`` routes.
- Never logs, prints, or persists bearer tokens or signing keys.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Reuse existing digest validator from scripts/validate_image_digest.py
SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from validate_image_digest import (  # noqa: E402
    ImageDigestValidationError,
    validate_image_reference,
    validate_manifest_images,
)

DEFAULT_OVERLAY_DIR = REPO_ROOT / "deploy" / "kubernetes" / "overlays" / "oauth-proxy"
DEFAULT_RENDERED_PATH = Path("/tmp/mcpram-rendered.yaml")
ROOT_HTTPPROXY_NAME = "sas-httpproxy-root"
MCPRAM_RESOURCE_NAME = "sas-ram-mcp"
MCPRAM_SECRET_NAME = "sas-ram-mcp-secrets"
OAUTH_CLIENT_ID = "sas-ram-mcp"

HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
K8S_NAMESPACE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PLACEHOLDER_RE = re.compile(r"<[A-Z][A-Z0-9_]*>")


class InstallError(RuntimeError):
    """Raised when preflight, validation, rendering, or installation fails."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class HttpResult:
    status: int
    body: str


CommandRunner = Callable[..., CommandResult]
HttpRequester = Callable[[str, str, dict[str, str], bytes | None], HttpResult]


@dataclass(frozen=True)
class InstallConfig:
    namespace: str
    viya_host: str
    image_ref: str
    enable_write: bool = False
    landing_page_enabled: bool = True
    apply: bool = False
    register_oauth_client: bool = False
    overlay_dir: Path = DEFAULT_OVERLAY_DIR
    rendered_output: Path = DEFAULT_RENDERED_PATH


def _default_run_cmd(args: list[str], *, stdin_data: str | None = None) -> CommandResult:
    try:
        proc = subprocess.run(
            args,
            input=stdin_data,
            text=True,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise InstallError(f"Required command not found: {args[0]}") from exc
    return CommandResult(proc.returncode, proc.stdout, proc.stderr)


def _default_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
) -> HttpResult:
    if not url.startswith("https://"):
        raise InstallError(f"Refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
            return HttpResult(status=int(resp.status), body=resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", "replace") if exc.fp is not None else ""
        return HttpResult(status=int(exc.code), body=err_body)
    except urllib.error.URLError as exc:
        raise InstallError(f"HTTPS request failed for {url}: {exc.reason}") from exc


def parse_bool_env(name: str, raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip().lower()
    if cleaned in {"true", "1", "yes"}:
        return True
    if cleaned in {"false", "0", "no"}:
        return False
    raise InstallError(f"Environment variable {name} must be 'true' or 'false' (got {raw!r}).")


def validate_config(cfg: InstallConfig) -> None:
    if not K8S_NAMESPACE_RE.fullmatch(cfg.namespace):
        raise InstallError(
            f"Invalid Kubernetes namespace {cfg.namespace!r} (expected lowercase DNS-1123 label)."
        )
    if not HOSTNAME_RE.fullmatch(cfg.viya_host):
        raise InstallError(
            f"Invalid VIYA_HOST {cfg.viya_host!r} (expected bare HTTPS FQDN without scheme/path)."
        )
    try:
        validate_image_reference(cfg.image_ref)
    except ImageDigestValidationError as exc:
        raise InstallError(str(exc)) from exc
    if not cfg.overlay_dir.is_dir() or not (cfg.overlay_dir / "kustomization.yaml").is_file():
        raise InstallError(f"Kustomize overlay not found: {cfg.overlay_dir}")


def _kubectl(
    run_cmd: CommandRunner,
    namespace: str | None,
    *args: str,
    check: bool = True,
    stdin_data: str | None = None,
) -> CommandResult:
    cmd = ["kubectl"]
    if namespace:
        cmd.extend(["-n", namespace])
    cmd.extend(args)
    res = run_cmd(cmd, stdin_data=stdin_data) if stdin_data is not None else run_cmd(cmd)
    if check and res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        raise InstallError(f"kubectl {' '.join(args)} failed: {detail}")
    return res


def fetch_oidc_issuer(viya_host: str, http_req: HttpRequester) -> str:
    url = f"https://{viya_host}/SASLogon/.well-known/openid-configuration"
    res = http_req("GET", url, {"Accept": "application/json"}, None)
    if res.status != 200:
        raise InstallError(f"SASLogon OIDC discovery failed (HTTP {res.status}) at {url}.")
    try:
        payload = json.loads(res.body)
    except json.JSONDecodeError as exc:
        raise InstallError(f"Invalid JSON returned from OIDC discovery at {url}.") from exc
    issuer = payload.get("issuer") if isinstance(payload, dict) else None
    if not isinstance(issuer, str) or not issuer.startswith("https://"):
        raise InstallError(f"OIDC discovery at {url} did not return a valid HTTPS 'issuer'.")
    return issuer


def check_root_httpproxy(
    namespace: str,
    viya_host: str,
    run_cmd: CommandRunner,
) -> tuple[bool, list[str]]:
    """Verify root HTTPProxy FQDN matches VIYA_HOST and return (already_included, include_names)."""
    fqdn_res = _kubectl(
        run_cmd,
        namespace,
        "get",
        "httpproxy",
        ROOT_HTTPPROXY_NAME,
        "-o",
        "jsonpath={.spec.virtualhost.fqdn}",
    )
    actual_fqdn = fqdn_res.stdout.strip()
    if actual_fqdn != viya_host:
        raise InstallError(
            f"Root HTTPProxy '{ROOT_HTTPPROXY_NAME}' FQDN mismatch: cluster has "
            f"{actual_fqdn!r}, expected VIYA_HOST={viya_host!r}. Aborting to protect cluster."
        )

    inc_res = _kubectl(
        run_cmd,
        namespace,
        "get",
        "httpproxy",
        ROOT_HTTPPROXY_NAME,
        "-o",
        "jsonpath={.spec.includes[*].name}",
    )
    includes = [name for name in inc_res.stdout.split() if name]
    return (MCPRAM_RESOURCE_NAME in includes), includes


def check_oauth_client(
    cfg: InstallConfig,
    admin_token: str | None,
    http_req: HttpRequester,
) -> tuple[str, bool]:
    """Read-only check of SASLogon public OAuth client via official REST API.

    Returns ``(status_message, needs_registration)``. Never mutates SASLogon.
    """
    if not admin_token:
        if cfg.register_oauth_client:
            raise InstallError(
                "SAS_ADMIN_TOKEN environment variable is required with --register-oauth-client."
            )
        return (
            "SKIPPED (no SAS_ADMIN_TOKEN; verify/register public client 'sas-ram-mcp' as admin)",
            False,
        )

    client_url = f"https://{cfg.viya_host}/SASLogon/oauth/clients/{OAUTH_CLIENT_ID}"
    headers = {
        "Authorization": f"Bearer {admin_token}",
        "Accept": "application/json",
    }
    res = http_req("GET", client_url, headers, None)
    if res.status == 200:
        return ("EXISTS (preserved; existing OAuth client is never overwritten)", False)
    if res.status != 404:
        raise InstallError(
            f"Failed to check SASLogon OAuth client '{OAUTH_CLIENT_ID}' (HTTP {res.status})."
        )

    if not cfg.register_oauth_client:
        raise InstallError(
            f"Public SASLogon OAuth client '{OAUTH_CLIENT_ID}' does not exist (HTTP 404). "
            "Register it as a SAS Viya admin or re-run with --apply --register-oauth-client."
        )
    return ("MISSING (will register public client 'sas-ram-mcp' on --apply)", True)


def register_oauth_client(
    cfg: InstallConfig,
    admin_token: str,
    http_req: HttpRequester,
) -> str:
    """Register public SASLogon OAuth client via official REST API after dry-run passes."""
    payload = json.dumps(
        {
            "client_id": OAUTH_CLIENT_ID,
            "allowpublic": True,
            "autoapprove": True,
            "scope": ["openid"],
            "authorized_grant_types": ["authorization_code", "refresh_token"],
            "redirect_uri": [f"https://{cfg.viya_host}/sas-ram-mcp/auth/callback"],
        }
    ).encode("utf-8")
    post_headers = {
        "Authorization": f"Bearer {admin_token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    post_res = http_req(
        "POST",
        f"https://{cfg.viya_host}/SASLogon/oauth/clients",
        post_headers,
        payload,
    )
    if post_res.status not in {200, 201}:
        raise InstallError(
            f"Failed to register SASLogon OAuth client '{OAUTH_CLIENT_ID}' "
            f"(HTTP {post_res.status})."
        )
    return "REGISTERED (public client 'sas-ram-mcp' created via SASLogon REST API)"


def render_manifests(cfg: InstallConfig, oidc_issuer: str, run_cmd: CommandRunner) -> str:
    """Render Kustomize overlay, substitute placeholders, and enforce security invariants."""
    kustom_res = _kubectl(run_cmd, None, "kustomize", str(cfg.overlay_dir))
    rendered = kustom_res.stdout
    write_val = "true" if cfg.enable_write else "false"
    landing_val = "true" if cfg.landing_page_enabled else "false"

    rendered = rendered.replace("<NAMESPACE>", cfg.namespace)
    rendered = rendered.replace("<SAS_VIYA_HOST>", cfg.viya_host)
    rendered = rendered.replace("<EXACT_OIDC_ISSUER_FROM_SASLOGON_DISCOVERY>", oidc_issuer)
    rendered = rendered.replace("<IMAGE_REFERENCE>", cfg.image_ref)
    rendered = re.sub(
        r'(SAS_RAM_MCP_ENABLE_WRITE:\s*)"(?:true|false)"',
        rf'\1"{write_val}"',
        rendered,
    )
    rendered = re.sub(
        r'(SAS_RAM_MCP_LANDING_PAGE_ENABLED:\s*)"(?:true|false)"',
        rf'\1"{landing_val}"',
        rendered,
    )
    # Enforce DESTRUCTIVE always disabled in v1.0
    rendered = re.sub(
        r'(SAS_RAM_MCP_ENABLE_DESTRUCTIVE:\s*)"(?:true|false)"',
        r'\1"false"',
        rendered,
    )

    remaining = sorted(set(PLACEHOLDER_RE.findall(rendered)))
    if remaining:
        raise InstallError(f"Unresolved template placeholder(s) in rendered YAML: {remaining}")
    if 'SAS_RAM_MCP_ENABLE_DESTRUCTIVE: "false"' not in rendered:
        raise InstallError(
            "Security invariant violated: SAS_RAM_MCP_ENABLE_DESTRUCTIVE must be false."
        )
    if "fsGroup: 10001" not in rendered:
        raise InstallError(
            "Security/storage invariant violated: fsGroup: 10001 missing in overlay."
        )

    try:
        validate_manifest_images(rendered)
    except ImageDigestValidationError as exc:
        raise InstallError(f"Rendered manifest image validation failed: {exc}") from exc

    return rendered


def run_install(
    cfg: InstallConfig,
    *,
    run_cmd: CommandRunner = _default_run_cmd,
    http_req: HttpRequester = _default_http_request,
    admin_token: str | None = None,
    out: Any = sys.stdout,
) -> dict[str, Any]:
    """Execute preflight, dry-run, and (only when ``cfg.apply=True``) Kubernetes apply."""
    validate_config(cfg)

    already_included, existing_includes = check_root_httpproxy(
        cfg.namespace, cfg.viya_host, run_cmd
    )
    oidc_issuer = fetch_oidc_issuer(cfg.viya_host, http_req)

    secret_res = _kubectl(
        run_cmd, cfg.namespace, "get", "secret", MCPRAM_SECRET_NAME, "--ignore-not-found"
    )
    secret_exists = bool(secret_res.stdout.strip())

    oauth_status, needs_oauth_reg = check_oauth_client(cfg, admin_token, http_req)
    rendered = render_manifests(cfg, oidc_issuer, run_cmd)
    cfg.rendered_output.write_text(rendered, encoding="utf-8")
    cfg.rendered_output.chmod(0o600)

    # Always execute Kubernetes server-side dry-run before any mutation
    _kubectl(
        run_cmd,
        cfg.namespace,
        "apply",
        "--dry-run=server",
        "-f",
        str(cfg.rendered_output),
    )

    mode_label = "READ_ONLY + WRITE (21 tools)" if cfg.enable_write else "READ_ONLY (16 tools)"
    plan: dict[str, Any] = {
        "namespace": cfg.namespace,
        "viya_host": cfg.viya_host,
        "mode": mode_label,
        "enable_write": cfg.enable_write,
        "enable_destructive": False,
        "landing_page_enabled": cfg.landing_page_enabled,
        "image_ref": cfg.image_ref,
        "oidc_issuer": oidc_issuer,
        "secret_exists": secret_exists,
        "oauth_client_status": oauth_status,
        "root_proxy_already_included": already_included,
        "root_proxy_existing_includes": existing_includes,
        "rendered_output": str(cfg.rendered_output),
        "applied": False,
    }

    print("=== MCPRAM Kubernetes Installation Plan ===", file=out)
    print(f"  Namespace          : {cfg.namespace}", file=out)
    print(f"  SAS Viya Host      : {cfg.viya_host}", file=out)
    print(f"  Operating Mode     : {mode_label} (DESTRUCTIVE=false)", file=out)
    landing_status = "enabled (/ram-mcp)" if cfg.landing_page_enabled else "disabled"
    secret_status = "EXISTS (preserved)" if secret_exists else "MISSING (create on --apply)"
    proxy_status = "ALREADY INCLUDED" if already_included else "ADD sas-ram-mcp include on --apply"
    print(f"  Landing Page       : {landing_status}", file=out)
    print(f"  Image (verified)   : {cfg.image_ref}", file=out)
    print(f"  JWT Signing Secret : {secret_status}", file=out)
    print(f"  SASLogon Client    : {oauth_status}", file=out)
    print(f"  Root HTTPProxy     : {proxy_status}", file=out)
    print("  Server Dry-Run     : PASSED", file=out)

    if not cfg.apply:
        print(
            "\nDRY-RUN COMPLETE: No Kubernetes resources were modified. "
            "Re-run with --apply to install.",
            file=out,
        )
        return plan

    if needs_oauth_reg and admin_token:
        oauth_status = register_oauth_client(cfg, admin_token, http_req)
        plan["oauth_client_status"] = oauth_status

    if not secret_exists:
        signing_key = secrets.token_urlsafe(48)
        secret_manifest = json.dumps(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": MCPRAM_SECRET_NAME,
                    "namespace": cfg.namespace,
                    "labels": {
                        "app.kubernetes.io/name": MCPRAM_RESOURCE_NAME,
                        "app.kubernetes.io/component": "mcp-server",
                    },
                },
                "type": "Opaque",
                "stringData": {"SAS_RAM_MCP_JWT_SIGNING_KEY": signing_key},
            }
        )
        # Pass Secret manifest over stdin so the signing key NEVER appears in subprocess argv
        _kubectl(run_cmd, cfg.namespace, "create", "-f", "-", stdin_data=secret_manifest)
        del signing_key
        del secret_manifest

    _kubectl(run_cmd, cfg.namespace, "apply", "-f", str(cfg.rendered_output))
    _kubectl(
        run_cmd,
        cfg.namespace,
        "rollout",
        "status",
        f"deployment/{MCPRAM_RESOURCE_NAME}",
        "--timeout=180s",
    )

    if not already_included:
        backup_res = _kubectl(
            run_cmd, cfg.namespace, "get", "httpproxy", ROOT_HTTPPROXY_NAME, "-o", "yaml"
        )
        ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        backup_path = Path(f"/tmp/{ROOT_HTTPPROXY_NAME}-backup-{ts}.yaml")
        backup_path.write_text(backup_res.stdout, encoding="utf-8")
        backup_path.chmod(0o600)
        patch_json = json.dumps(
            [{"op": "add", "path": "/spec/includes/-", "value": {"name": MCPRAM_RESOURCE_NAME}}]
        )
        _kubectl(
            run_cmd,
            cfg.namespace,
            "patch",
            "httpproxy",
            ROOT_HTTPPROXY_NAME,
            "--type=json",
            "-p",
            patch_json,
        )
        plan["root_proxy_backup"] = str(backup_path)

    plan["applied"] = True
    print(
        f"\nINSTALL COMPLETE: Deployment '{MCPRAM_RESOURCE_NAME}' is Ready "
        f"in namespace '{cfg.namespace}'.",
        file=out,
    )
    return plan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="install_k8s.py",
        description=(
            "Safe Kubernetes installation helper for MCPRAM on SAS Viya. "
            "Runs read-only preflight, digest validation, and server-side dry-run by default; "
            "pass --apply to modify Kubernetes resources."
        ),
    )
    parser.add_argument("--namespace", default=os.environ.get("NS", "viya"))
    parser.add_argument("--viya-host", default=os.environ.get("VIYA_HOST", ""))
    parser.add_argument("--image-ref", default=os.environ.get("IMAGE_REF", ""))
    parser.add_argument(
        "--enable-write",
        action="store_true",
        default=None,
        help="Opt in to READ_ONLY + WRITE mode (21 tools). Default: READ_ONLY (16 tools).",
    )
    parser.add_argument(
        "--disable-landing-page",
        action="store_true",
        default=False,
        help="Opt out of the default GET /ram-mcp browser landing page.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Explicitly authorize creating/updating Kubernetes resources.",
    )
    parser.add_argument(
        "--register-oauth-client",
        action="store_true",
        default=False,
        help=(
            "Admin opt-in: register public SASLogon client 'sas-ram-mcp' via REST API "
            "using SAS_ADMIN_TOKEN env var if missing (never overwrites an existing client)."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_RENDERED_PATH,
        help="Path to write rendered Kubernetes YAML (default: /tmp/mcpram-rendered.yaml).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        enable_write = (
            True
            if args.enable_write
            else parse_bool_env("ENABLE_WRITE", os.environ.get("ENABLE_WRITE"), default=False)
        )
        landing_enabled = (
            False
            if args.disable_landing_page
            else parse_bool_env(
                "LANDING_PAGE_ENABLED",
                os.environ.get("LANDING_PAGE_ENABLED"),
                default=True,
            )
        )
        cfg = InstallConfig(
            namespace=args.namespace,
            viya_host=args.viya_host,
            image_ref=args.image_ref,
            enable_write=enable_write,
            landing_page_enabled=landing_enabled,
            apply=bool(args.apply),
            register_oauth_client=bool(args.register_oauth_client),
            rendered_output=args.output,
        )
        admin_token = os.environ.get("SAS_ADMIN_TOKEN") or None
        run_install(cfg, admin_token=admin_token)
    except InstallError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
