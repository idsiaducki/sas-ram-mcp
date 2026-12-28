"""Global test isolation fixtures to prevent touching real home or runtime env."""

import os
from pathlib import Path

import pytest

_EXPLICIT_ISOLATED_ENV_KEYS: tuple[str, ...] = (
    "SAS_RAM_BASE_URL",
    "SAS_RAM_VERIFY_SSL",
    "SAS_RAM_CA_BUNDLE",
    "SAS_RAM_REQUEST_TIMEOUT",
    "SAS_RAM_ACCESS_TOKEN",
    "SAS_RAM_CREDENTIALS_FILE",
    "SAS_RAM_MCP_ENABLE_WRITE",
    "SAS_RAM_MCP_ENABLE_DESTRUCTIVE",
    "SAS_CLI_CREDENTIALS_FILE",
    "SAS_CLI_PROFILE",
)


@pytest.fixture(autouse=True)
def _isolate_home_and_runtime_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Isolate HOME and clear SAS_RAM_*/SAS_CLI_* env vars before every test."""
    isolated_home = tmp_path / "isolated_home"
    isolated_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(isolated_home))

    keys_to_clear = set(_EXPLICIT_ISOLATED_ENV_KEYS)
    for key in list(os.environ):
        if key.startswith(("SAS_RAM_", "SAS_CLI_")):
            keys_to_clear.add(key)

    for key in keys_to_clear:
        monkeypatch.delenv(key, raising=False)
