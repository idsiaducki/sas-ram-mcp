"""Offline tests for Stage 10B persistent OAuthProxy state (FastMCP 4.2.6)."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path
from typing import Any

import fastmcp
import pytest
from cryptography.fernet import Fernet
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.oauth_proxy.models import ClientCode
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from key_value.aio.stores.filetree import FileTreeStore
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl, SecretStr

from sas_ram_mcp.config import Settings
from sas_ram_mcp.errors import ConfigurationError
from sas_ram_mcp.remote_auth import (
    DEFAULT_OAUTH_STATE_ROOT,
    FASTMCP_HOME_ENV_VAR,
    build_remote_auth,
    verify_oauth_proxy_state_home,
)
from sas_ram_mcp.server import create_server

REPO_ROOT = Path(__file__).resolve().parents[2]
VIYA_ORIGIN = "https://viya.example.invalid"
RAM_BASE_URL = f"{VIYA_ORIGIN}/SASRetrievalAgentManager/api/v1"
MCP_BASE_URL = f"{VIYA_ORIGIN}/sas-ram-mcp"
ISSUER = f"{VIYA_ORIGIN}/SASLogon"
JWKS_URI = f"{VIYA_ORIGIN}/SASLogon/token_keys"
CLIENT_ID = "sas-ram-mcp"


def _synthetic_test_key(tag: str, fill_char: str) -> str:
    return f"unit-test-only-signing-{tag}-" + (fill_char * 32)


SIGNING_KEY_A = _synthetic_test_key("a", "a")
SIGNING_KEY_B = _synthetic_test_key("b", "b")


@pytest.fixture(scope="module")
def keypair() -> RSAKeyPair:
    return RSAKeyPair.generate()


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "base_url": RAM_BASE_URL,
        "mcp_base_url": MCP_BASE_URL,
        "mcp_http_path": "/sas-ram-mcp",
        "mcp_auth_mode": "oauth-proxy",
        "mcp_oauth_client_id": CLIENT_ID,
        "mcp_token_issuer": ISSUER,
        "mcp_jwks_uri": JWKS_URI,
        "mcp_jwt_signing_key": SecretStr(SIGNING_KEY_A),
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[call-arg]


def _inner_verifier(keypair: RSAKeyPair) -> JWTVerifier:
    return JWTVerifier(public_key=keypair.public_key, issuer=ISSUER, algorithm="RS256")


def _mint_upstream_jwt(keypair: RSAKeyPair, *, subject: str = "alice") -> str:
    return keypair.create_token(
        subject=subject,
        issuer=ISSUER,
        expires_in_seconds=3600,
        additional_claims={"client_id": CLIENT_ID, "scope": "openid"},
    )


def _bind_persistent_home(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setenv(FASTMCP_HOME_ENV_VAR, str(root))
    monkeypatch.setattr(fastmcp.settings, "home", root)


def test_oauth_proxy_startup_with_valid_persistent_root_and_probe_cleanup(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid persistent root passes startup and leaves no temporary probe file behind."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)

    proxy = build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))
    assert isinstance(proxy, OAuthProxy)

    leftover_probes = list(state_root.glob(".mcpram-write-probe-*"))
    assert leftover_probes == []


def test_oauth_proxy_startup_missing_root_fails_closed(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing persistent root fails closed with sanitized ConfigurationError."""
    missing_root = tmp_path / "does-not-exist"
    _bind_persistent_home(monkeypatch, missing_root)

    with pytest.raises(ConfigurationError, match="does not exist") as exc_info:
        build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))

    assert SIGNING_KEY_A not in str(exc_info.value)
    assert not missing_root.exists()


def test_oauth_proxy_startup_file_instead_of_directory_fails_closed(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regular file at persistent root path fails closed."""
    not_a_dir = tmp_path / "not-a-dir"
    not_a_dir.write_text("sentinel-file-contents", encoding="utf-8")
    _bind_persistent_home(monkeypatch, not_a_dir)

    with pytest.raises(ConfigurationError, match="not a directory") as exc_info:
        build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))

    assert "sentinel-file-contents" not in str(exc_info.value)


def test_oauth_proxy_startup_unwritable_root_fails_closed(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read-only persistent root fails closed."""
    if os.geteuid() == 0:
        pytest.skip("Root UID bypasses POSIX directory mode checks")

    ro_root = tmp_path / "ro-oauth-state"
    ro_root.mkdir()
    ro_root.chmod(0o500)
    try:
        _bind_persistent_home(monkeypatch, ro_root)
        with pytest.raises(ConfigurationError, match="not writable|write/fsync probe"):
            build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))
    finally:
        ro_root.chmod(0o700)


def test_oauth_proxy_startup_symlink_escape_fails_closed(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Symlink escaping the configured persistent root fails closed."""
    outside = tmp_path / "outside"
    outside.mkdir()

    # Case 1: configured expected root itself is a symlink
    root_symlink = tmp_path / "root-link"
    root_symlink.symlink_to(outside)
    _bind_persistent_home(monkeypatch, root_symlink)
    with pytest.raises(ConfigurationError, match="symbolic link"):
        build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))

    # Case 2: effective FastMCP home inside root is a symlink pointing outside root
    real_root = tmp_path / "real-root"
    real_root.mkdir()
    escaping_sub = real_root / "escape"
    escaping_sub.symlink_to(outside)
    monkeypatch.setenv(FASTMCP_HOME_ENV_VAR, str(real_root))
    monkeypatch.setattr(fastmcp.settings, "home", escaping_sub)
    with pytest.raises(ConfigurationError, match="outside the configured persistent root"):
        build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))


def test_empty_fastmcp_home_env_fails_closed(
    keypair: RSAKeyPair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Blank FASTMCP_HOME fails closed in oauth-proxy mode."""
    monkeypatch.setenv(FASTMCP_HOME_ENV_VAR, "   ")
    with pytest.raises(ConfigurationError, match="FASTMCP_HOME is empty"):
        build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))


def test_stdio_does_not_invoke_persistence_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Local stdio mode never runs the oauth-proxy persistent-root check."""
    missing_root = tmp_path / "missing-for-stdio"
    _bind_persistent_home(monkeypatch, missing_root)

    server = create_server(Settings(_env_file=None), remote=False)  # type: ignore[call-arg]
    assert server is not None
    assert not missing_root.exists()


def test_resource_server_mode_does_not_invoke_persistence_check(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remote resource-server mode never runs the oauth-proxy persistent-root check."""
    missing_root = tmp_path / "missing-for-resource-server"
    _bind_persistent_home(monkeypatch, missing_root)

    settings = _settings(mcp_auth_mode="resource-server", mcp_jwt_signing_key=None)
    provider = build_remote_auth(settings, inner_verifier=_inner_verifier(keypair))
    assert not isinstance(provider, OAuthProxy)
    assert not missing_root.exists()


def test_oauth_proxy_keeps_client_storage_none_and_native_fernet_filetree(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MCPRAM leaves client_storage=None and preserves FernetEncryptionWrapper(FileTreeStore)."""
    import sas_ram_mcp.remote_auth as remote_auth_mod

    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)

    captured_kwargs: dict[str, Any] = {}
    real_oauth_proxy = OAuthProxy

    def _spy_oauth_proxy(*args: Any, **kwargs: Any) -> OAuthProxy:
        captured_kwargs.update(kwargs)
        return real_oauth_proxy(*args, **kwargs)

    monkeypatch.setattr(remote_auth_mod, "OAuthProxy", _spy_oauth_proxy)
    proxy = build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))

    assert isinstance(proxy, OAuthProxy)
    assert captured_kwargs.get("client_storage") is None
    assert "client_storage" not in captured_kwargs
    assert isinstance(proxy._default_file_store, FileTreeStore)
    assert isinstance(proxy._client_storage, FernetEncryptionWrapper)
    assert proxy._client_storage.key_value is proxy._default_file_store
    assert proxy._default_file_store._data_directory.is_relative_to(state_root / "oauth-proxy")


async def test_restart_persistence_encryption_at_rest_and_key_rotation(
    keypair: RSAKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """State survives restart with same key, is Fernet-encrypted, and fails closed on rotation."""
    state_root = tmp_path / "oauth-state"
    state_root.mkdir()
    _bind_persistent_home(monkeypatch, state_root)

    upstream_access_token = _mint_upstream_jwt(keypair, subject="alice")
    upstream_refresh_token = "unit-test-only-refresh-" + ("r" * 24)
    dcr_client_id = "dcr-antigravity-client-001"
    auth_code_str = "synthetic-client-auth-code-001"

    # Instance #1: register DCR client and exchange auth code into persisted encrypted store
    proxy_1 = build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))
    assert isinstance(proxy_1, OAuthProxy)
    proxy_1.get_routes("/sas-ram-mcp")

    dcr_client = OAuthClientInformationFull(
        client_id=dcr_client_id,
        redirect_uris=[AnyUrl("http://localhost:51234/callback")],
        grant_types=["authorization_code", "refresh_token"],
        token_endpoint_auth_method="none",
        scope="openid",
    )
    await proxy_1.register_client(dcr_client)

    now = time.time()
    await proxy_1._code_store.put(
        key=auth_code_str,
        value=ClientCode(
            code=auth_code_str,
            client_id=dcr_client_id,
            redirect_uri="http://localhost:51234/callback",
            code_challenge="challenge",
            code_challenge_method="S256",
            scopes=["openid"],
            idp_tokens={
                "access_token": upstream_access_token,
                "refresh_token": upstream_refresh_token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "openid",
            },
            expires_at=now + 300,
            created_at=now,
        ),
        ttl=300,
    )
    loaded_code = await proxy_1.load_authorization_code(dcr_client, auth_code_str)
    assert isinstance(loaded_code, AuthorizationCode)
    issued = await proxy_1.exchange_authorization_code(dcr_client, loaded_code)
    assert issued.access_token
    assert issued.refresh_token

    # Encryption at rest: neither upstream access token nor refresh token appears plaintext on disk
    stored_files = [p for p in state_root.rglob("*.json") if p.is_file()]
    assert len(stored_files) >= 4
    for stored_file in stored_files:
        raw_text = stored_file.read_text(encoding="utf-8")
        assert upstream_access_token not in raw_text
        assert upstream_refresh_token not in raw_text
        assert SIGNING_KEY_A not in raw_text
        # FileTreeStore writes files via tempfile.mkstemp -> 0600 permissions
        assert stat.S_IMODE(stored_file.stat().st_mode) == 0o600

    # Instance #2 (simulated pod restart, same persistent root + same signing key)
    del proxy_1
    proxy_2 = build_remote_auth(_settings(), inner_verifier=_inner_verifier(keypair))
    assert isinstance(proxy_2, OAuthProxy)
    proxy_2.get_routes("/sas-ram-mcp")

    # Persisted DCR client is loaded directly without re-registration
    persisted_client = await proxy_2.get_client(dcr_client_id)
    assert persisted_client is not None
    assert persisted_client.client_id == dcr_client_id

    # Persisted FastMCP access token swaps cleanly to upstream SASLogon JWT
    validated_access = await proxy_2.load_access_token(issued.access_token)
    assert validated_access is not None
    assert validated_access.token == upstream_access_token
    assert validated_access.claims.get("sub") == "alice"

    # Persisted FastMCP refresh token metadata survives restart
    persisted_refresh = await proxy_2.load_refresh_token(persisted_client, issued.refresh_token)
    assert persisted_refresh is not None
    assert persisted_refresh.client_id == dcr_client_id

    # Instance #3 (key rotation: same persistent root, DIFFERENT signing key -> fail closed)
    proxy_rotated = build_remote_auth(
        _settings(mcp_jwt_signing_key=SecretStr(SIGNING_KEY_B)),
        inner_verifier=_inner_verifier(keypair),
    )
    assert isinstance(proxy_rotated, OAuthProxy)
    proxy_rotated.get_routes("/sas-ram-mcp")

    assert await proxy_rotated.get_client(dcr_client_id) is None
    assert await proxy_rotated.load_access_token(issued.access_token) is None
    assert await proxy_rotated.load_refresh_token(dcr_client, issued.refresh_token) is None

    # Pointing directly at instance #2's key-fingerprint directory with a wrong key returns None
    assert proxy_2._default_file_store is not None
    wrong_key_wrapper = FernetEncryptionWrapper(
        key_value=proxy_2._default_file_store,
        fernet=Fernet(Fernet.generate_key()),
        raise_on_decryption_error=False,
    )
    assert (
        await wrong_key_wrapper.get(key=dcr_client_id, collection="mcp-oauth-proxy-clients") is None
    )


def test_default_oauth_state_root_constant_and_no_cloud_storage_provider_in_runtime_code() -> None:
    """Runtime Python code stays strictly cloud-neutral and never instantiates FileTreeStore."""
    assert str(DEFAULT_OAUTH_STATE_ROOT) == "/var/lib/sas-ram-mcp"

    forbidden_tokens = (
        "FileTreeStore",
        "managed-csi",
        "disk.csi.azure.com",
        "azurefile",
        "ebs.csi.aws.com",
        "pd.csi.storage.gke.io",
        "openshift-storage",
        "ceph-rbd",
    )
    src_dir = REPO_ROOT / "src" / "sas_ram_mcp"
    for py_file in sorted(src_dir.rglob("*.py")):
        content = py_file.read_text(encoding="utf-8")
        for token in forbidden_tokens:
            assert token not in content, f"Forbidden token {token!r} in {py_file.name}"


def test_verify_oauth_proxy_state_home_direct_helper(tmp_path: Path) -> None:
    """Direct call to verify_oauth_proxy_state_home returns resolved path and cleans up probe."""
    root = tmp_path / "persistent-root"
    root.mkdir()
    resolved = verify_oauth_proxy_state_home(effective_home=root, expected_root=root)
    assert resolved == root.resolve()
    assert list(root.iterdir()) == []


def test_verify_oauth_proxy_state_home_relies_on_writability_not_numeric_uid_gid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stage 12: startup persistence check relies on writability, never numeric UID/GID."""
    root = tmp_path / "persistent-root"
    root.mkdir()

    def _forbid_identity_lookup() -> int:
        raise AssertionError("verify_oauth_proxy_state_home must not inspect numeric UID/GID")

    for attr in ("getuid", "geteuid", "getgid", "getegid"):
        if hasattr(os, attr):
            monkeypatch.setattr(os, attr, _forbid_identity_lookup)

    resolved = verify_oauth_proxy_state_home(effective_home=root, expected_root=root)
    assert resolved == root.resolve()
    assert list(root.iterdir()) == []

    monkeypatch.setattr(os, "access", lambda *_args, **_kwargs: False)
    with pytest.raises(ConfigurationError, match="not writable"):
        verify_oauth_proxy_state_home(effective_home=root, expected_root=root)
