"""CLI entrypoints for the SAS RAM MCP Server, auth status, login, and logout."""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import sys
from collections.abc import Sequence
from typing import TextIO

from sas_ram_mcp import __version__
from sas_ram_mcp.config import Settings
from sas_ram_mcp.credentials import (
    build_default_credential_chain,
    extract_display_host,
)
from sas_ram_mcp.errors import LoginError, SasRamMcpError
from sas_ram_mcp.login import (
    DEFAULT_OAUTH_CLIENT_ID,
    delete_mcpram_cache,
    run_interactive_login,
)
from sas_ram_mcp.server import create_server, install_uvicorn_access_log_filter

PACKAGE_LOGGER_NAME = "sas_ram_mcp"
REMOTE_LOG_FORMAT = "%(levelname)s %(name)s: %(message)s"


class _PackageStderrHandler(logging.StreamHandler[TextIO]):
    """Package-owned stderr handler used for idempotent remote logging setup."""


def configure_remote_logging() -> logging.Logger:
    """Configure package-scoped ``INFO`` logging on ``stderr`` for remote HTTP mode.

    Configures ``logging.getLogger("sas_ram_mcp")`` without modifying the root
    logger or third-party logger levels/handlers, and attaches the idempotent
    query-string redaction filter to ``uvicorn.access`` (TM-13). Repeated calls
    are idempotent and never attach duplicate handlers or filters. Not called in
    local ``stdio`` mode, which does not run uvicorn.
    """
    pkg_logger = logging.getLogger(PACKAGE_LOGGER_NAME)
    pkg_logger.setLevel(logging.INFO)
    pkg_logger.propagate = False
    if not any(isinstance(h, _PackageStderrHandler) for h in pkg_logger.handlers):
        handler = _PackageStderrHandler(sys.stderr)
        handler.setLevel(logging.INFO)
        handler.setFormatter(logging.Formatter(REMOTE_LOG_FORMAT))
        pkg_logger.addHandler(handler)
    install_uvicorn_access_log_filter()
    return pkg_logger


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``sas-ram-mcp``."""
    parser = argparse.ArgumentParser(
        prog="sas-ram-mcp",
        description=(
            "Run the SAS Retrieval Agent Manager (SAS RAM) MCP server, or manage "
            "local credentials via 'sas-ram-mcp auth status|logout'."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help=(
            "MCP transport: 'stdio' (local, uses the local credential chain) or "
            "'streamable-http' (remote, per-user OAuth identity)."
        ),
    )
    parser.add_argument("--host", default=None, help="HTTP bind host (default 127.0.0.1).")
    parser.add_argument("--port", type=int, default=None, help="HTTP bind port (default 8000).")
    parser.add_argument("--path", default=None, help="HTTP MCP path (default /mcp).")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def build_auth_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for ``sas-ram-mcp auth ...`` subcommands."""
    parser = argparse.ArgumentParser(
        prog="sas-ram-mcp auth",
        description="Inspect or clear local SAS RAM MCP credentials without exposing tokens.",
    )
    subparsers = parser.add_subparsers(dest="auth_command", required=True)
    status_parser = subparsers.add_parser(
        "status",
        help="Report credential-provider precedence, expiry, and endpoint compatibility.",
    )
    status_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON output instead of human-readable text.",
    )
    subparsers.add_parser(
        "logout",
        help="Remove only ~/.sas-ram-mcp/credentials.json (never removes ~/.sas credentials).",
    )
    return parser


def build_login_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for ``sas-ram-mcp-login``."""
    parser = argparse.ArgumentParser(
        prog="sas-ram-mcp-login",
        description=(
            "Authenticate interactively with SASLogon and store credentials in "
            "~/.sas-ram-mcp/credentials.json."
        ),
    )
    parser.add_argument(
        "--endpoint",
        default=None,
        help=(
            "Target SAS Viya HTTPS endpoint (e.g. https://example.sas.com). "
            "Defaults to the origin of SAS_RAM_BASE_URL."
        ),
    )
    parser.add_argument(
        "--client-id",
        default=DEFAULT_OAUTH_CLIENT_ID,
        help=f"Public SASLogon OAuth client ID (default: {DEFAULT_OAUTH_CLIENT_ID}).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Print the authorization URL without attempting to open a browser.",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Check credential status without starting interactive login.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON output when used with --status.",
    )
    return parser


def _next_login_guidance() -> tuple[bool, str]:
    sas_viya_installed = shutil.which("sas-viya") is not None
    if sas_viya_installed:
        return True, (
            "Run 'sas-ram-mcp-login' (recommended) or 'sas-viya auth loginCode' to cache "
            "local credentials, or set SAS_RAM_ACCESS_TOKEN in your runtime environment."
        )
    return False, (
        "Run 'sas-ram-mcp-login --endpoint https://<viya-host>' to authenticate via "
        "SASLogon, or set SAS_RAM_ACCESS_TOKEN in your runtime environment."
    )


def format_auth_status_payload(settings: Settings) -> tuple[dict[str, object], int]:
    """Evaluate local credentials safely and return ``(payload, exit_code)``.

    Exit code ``0`` means a usable credential was resolved; ``1`` means no usable
    credential is currently available. Never includes token or secret values.
    """
    chain = build_default_credential_chain(settings)
    result = chain.resolve_all(base_url=settings.base_url)
    sas_viya_present, next_step = _next_login_guidance()
    configured_host = extract_display_host(settings.base_url)

    selected_diag = next(
        (d for d in result.diagnostics if d.provider_name == result.selected_provider),
        None,
    )
    if selected_diag is not None:
        endpoint_compat = (
            "compatible"
            if selected_diag.endpoint_compatible is True
            else ("mismatch" if selected_diag.endpoint_compatible is False else "not_checked")
        )
    elif settings.base_url:
        endpoint_compat = "not_checked"
    else:
        endpoint_compat = "base_url_unset"

    providers_summary = [
        {
            "provider": diag.provider_name,
            "state": diag.state,
            "detail": diag.detail,
            "source_path": diag.source_path,
            "endpoint_host": diag.endpoint_host,
            "endpoint_compatible": diag.endpoint_compatible,
            "expires_at": diag.expires_at.isoformat() if diag.expires_at else None,
            "profile": diag.profile,
        }
        for diag in result.diagnostics
    ]

    payload: dict[str, object] = {
        "selected_provider": result.selected_provider or "none",
        "usable_credential": result.credential is not None,
        "configured_target_host": configured_host,
        "endpoint_compatibility": endpoint_compat,
        "sas_viya_cli_available": sas_viya_present,
        "next_action": next_step,
        "providers": providers_summary,
    }
    return payload, (0 if result.credential is not None else 1)


def run_auth_status(settings: Settings | None = None, *, as_json: bool = False) -> int:
    """Print safe credential status to stdout and return exit code (0 or 1)."""
    resolved = settings or Settings()
    payload, exit_code = format_auth_status_payload(resolved)
    if as_json:
        print(json.dumps(payload, indent=2))
        return exit_code

    print("SAS RAM MCP Credential Status")
    print(f"  Selected provider     : {payload['selected_provider']}")
    print(f"  Usable credential     : {'yes' if payload['usable_credential'] else 'no'}")
    target_host = payload["configured_target_host"] or "(SAS_RAM_BASE_URL unset)"
    print(f"  Configured target host: {target_host}")
    print(f"  Endpoint compatibility: {payload['endpoint_compatibility']}")
    print(
        "  sas-viya CLI          : "
        f"{'detected' if payload['sas_viya_cli_available'] else 'not found'}"
    )
    print("  Providers:")
    providers = payload["providers"]
    if isinstance(providers, list):
        for entry in providers:
            if isinstance(entry, dict):
                line = f"    - {entry['provider']}: {entry['state']} ({entry['detail']})"
                if entry.get("endpoint_host"):
                    line += f" [endpoint={entry['endpoint_host']}]"
                if entry.get("expires_at"):
                    line += f" [expires_at={entry['expires_at']}]"
                print(line)
    print(f"  Next action           : {payload['next_action']}")
    return exit_code


def run_auth_logout(settings: Settings | None = None) -> int:
    """Remove only the MCPRAM credential cache file and return an exit code."""
    resolved = settings or Settings()
    try:
        _, message = delete_mcpram_cache(resolved.mcpram_credentials_file)
    except LoginError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(message)
    return 0


def main(argv: Sequence[str] | None = None) -> None:
    """Run the SAS RAM MCP Server over local stdio or handle ``auth`` subcommands."""
    arg_list = list(argv) if argv is not None else sys.argv[1:]
    if arg_list and arg_list[0] == "auth":
        auth_args = build_auth_parser().parse_args(arg_list[1:])
        if auth_args.auth_command == "status":
            raise SystemExit(run_auth_status(as_json=bool(auth_args.as_json)))
        if auth_args.auth_command == "logout":
            raise SystemExit(run_auth_logout())
        return

    args = build_parser().parse_args(arg_list)
    settings = Settings()
    if args.transport == "streamable-http":
        configure_remote_logging()
        overrides: dict[str, object] = {}
        if args.host is not None:
            overrides["mcp_host"] = args.host
        if args.port is not None:
            overrides["mcp_port"] = args.port
        if args.path is not None:
            overrides["mcp_http_path"] = args.path
        if overrides:
            settings = settings.model_copy(update=overrides)
        try:
            http_server = create_server(settings, remote=True)
        except SasRamMcpError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            raise SystemExit(2) from None
        http_server.run(
            transport="streamable-http",
            show_banner=False,
            host=settings.mcp_host,
            port=settings.mcp_port,
            path=settings.mcp_http_path,
        )
        return
    server = create_server(settings)
    server.run(transport="stdio", show_banner=False)


def login_main(argv: Sequence[str] | None = None) -> None:
    """Interactive ``sas-ram-mcp-login`` entrypoint using SASLogon OAuth."""
    args = build_login_parser().parse_args(list(argv) if argv is not None else None)
    settings = Settings()
    if args.status:
        raise SystemExit(run_auth_status(settings, as_json=bool(args.as_json)))

    try:
        run_interactive_login(
            settings=settings,
            endpoint=args.endpoint,
            client_id=args.client_id,
            open_browser=not bool(args.no_browser),
        )
    except LoginError as exc:
        print(f"Login failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    raise SystemExit(0)


if __name__ == "__main__":
    main()
