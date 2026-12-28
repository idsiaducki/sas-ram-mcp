"""Unit tests for pre-deployment container image SHA-256 digest validation."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VALID_HEX_64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90" * 2
assert len(VALID_HEX_64) == 64


def _load_validator() -> ModuleType:
    module_path = REPO_ROOT / "scripts" / "validate_image_digest.py"
    spec = importlib.util.spec_from_file_location("mcpram_validate_image_digest", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


vid = _load_validator()


@pytest.mark.parametrize(
    "valid_ref",
    [
        f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64}",
        f"registry.example.com:5000/org/sas-ram-mcp@sha256:{VALID_HEX_64}",
        f"registry.example.com/sas-ram-mcp:sha-1234abc@sha256:{VALID_HEX_64}",
        f"ghcr.io/example/sas-ram-mcp@sha256:{'0' * 64}",
    ],
)
def test_validate_image_reference_accepts_valid_64_hex_sha256_digests(valid_ref: str) -> None:
    assert vid.validate_image_reference(valid_ref) == valid_ref


@pytest.mark.parametrize(
    ("invalid_ref", "expected_fragment"),
    [
        # Regression: 65 hex characters
        (
            f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64}a",
            "got 65",
        ),
        # Too short: 63 hex characters
        (
            f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64[:-1]}",
            "got 63",
        ),
        # Uppercase hex characters rejected
        (
            f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64.upper()}",
            "lowercase hexadecimal",
        ),
        # Non-hex character inside 64-char string
        (
            f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:g{VALID_HEX_64[1:]}",
            "lowercase hexadecimal",
        ),
        # Mutable tag without digest
        ("ghcr.io/idsiaducki/sas-ram-mcp:latest", "@sha256:"),
        ("ghcr.io/idsiaducki/sas-ram-mcp:1.0.0", "@sha256:"),
        # Unsupported algorithm
        (f"ghcr.io/idsiaducki/sas-ram-mcp@sha512:{VALID_HEX_64}", "@sha256:"),
        # Unresolved template placeholder
        ("<IMAGE_REFERENCE>", "placeholder"),
        ("ghcr.io/idsiaducki/sas-ram-mcp@sha256:<DIGEST>", "placeholder"),
        # Empty / whitespace
        ("", "empty"),
        (f"ghcr.io/idsiaducki/sas-ram-mcp @sha256:{VALID_HEX_64}", "whitespace"),
        # Missing repository portion
        (f"@sha256:{VALID_HEX_64}", "repository portion"),
    ],
)
def test_validate_image_reference_rejects_malformed_digests(
    invalid_ref: str,
    expected_fragment: str,
) -> None:
    with pytest.raises(vid.ImageDigestValidationError, match=expected_fragment):
        vid.validate_image_reference(invalid_ref)


def test_validate_manifest_images_and_cli_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    valid_image = f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64}"
    valid_manifest = tmp_path / "valid.yaml"
    valid_manifest.write_text(
        f"""\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sas-ram-mcp
spec:
  template:
    spec:
      containers:
        - name: sas-ram-mcp
          image: "{valid_image}"
""",
        encoding="utf-8",
    )

    assert vid.main(["--manifest", str(valid_manifest)]) == 0
    assert f"OK: {valid_image}" in capsys.readouterr().out

    assert vid.main(["--image-ref", valid_image]) == 0
    assert f"OK: {valid_image}" in capsys.readouterr().out

    # 65-character digest inside rendered manifest must fail before kubectl apply
    bad_image = f"ghcr.io/idsiaducki/sas-ram-mcp@sha256:{VALID_HEX_64}f"
    bad_manifest = tmp_path / "bad.yaml"
    bad_manifest.write_text(
        valid_manifest.read_text(encoding="utf-8").replace(valid_image, bad_image),
        encoding="utf-8",
    )
    assert vid.main(["--manifest", str(bad_manifest)]) == 1
    assert "got 65" in capsys.readouterr().err

    assert vid.main(["--image-ref", bad_image]) == 1
    assert "got 65" in capsys.readouterr().err

    # Unresolved generic template deployment.yaml must also fail pre-deployment check
    template_dep = REPO_ROOT / "deploy" / "kubernetes" / "base" / "deployment.yaml"
    assert vid.main(["--manifest", str(template_dep)]) == 1
    assert "placeholder" in capsys.readouterr().err
