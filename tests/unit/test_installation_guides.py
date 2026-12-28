"""Unit tests validating MCPRAM installation guides and cross-language synchronization."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[2]
GUIDES_ROOT = REPO_ROOT / "docs" / "guides"


def _load_validation_module() -> ModuleType:
    module_path = REPO_ROOT / "scripts" / "lib" / "guides_validation.py"
    spec = importlib.util.spec_from_file_location("mcpram_guides_validation", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gv = _load_validation_module()


def test_file_set_parity_across_locales() -> None:
    assert gv.check_file_set_parity(GUIDES_ROOT) == []


def test_metadata_and_translation_key_parity() -> None:
    assert gv.check_metadata_and_translation_keys(GUIDES_ROOT) == []


def test_heading_structure_and_warning_parity() -> None:
    assert gv.check_heading_and_warning_parity(GUIDES_ROOT) == []


def test_fenced_code_block_byte_parity() -> None:
    assert gv.check_fenced_code_block_parity(GUIDES_ROOT) == []


def test_inline_technical_token_parity() -> None:
    assert gv.check_inline_technical_token_parity(GUIDES_ROOT) == []


def test_product_facts_and_client_compatibility_across_locales() -> None:
    assert gv.check_product_facts_and_compatibility(GUIDES_ROOT) == []


def test_security_invariants_and_public_hygiene_across_all_locales() -> None:
    assert gv.check_security_and_public_hygiene(GUIDES_ROOT) == []


def test_relative_markdown_links_resolve_locally_across_locales() -> None:
    assert gv.check_relative_links(GUIDES_ROOT, check_escaping=True) == []


def test_json_yaml_and_bash_snippets_valid_across_locales() -> None:
    assert gv.check_code_snippets(GUIDES_ROOT) == []
    result = gv.validate_guides(GUIDES_ROOT)
    assert result.ok
    assert result.file_count == 25


APPROVED_V1_IMAGE_REF = (
    "ghcr.io/idsiaducki/sas-ram-mcp@sha256:"
    "068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"
)
APPROVED_V1_DIGEST = "068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"


def test_approved_v1_image_reference_passes_public_hygiene() -> None:
    sample = f'export IMAGE_REF="{APPROVED_V1_IMAGE_REF}"\n'
    assert gv.check_text_security_and_public_hygiene(sample, "en/05-kubernetes.md") == []


def test_different_digest_on_approved_repo_fails_public_hygiene() -> None:
    other_digest = "1" * 64
    sample = f'export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:{other_digest}"\n'
    errors = gv.check_text_security_and_public_hygiene(sample, "en/05-kubernetes.md")
    assert any("real sha256 digest" in err for err in errors)


def test_different_repository_with_approved_digest_fails_public_hygiene() -> None:
    sample = f'export IMAGE_REF="ghcr.io/idsiaducki/other-repo@sha256:{APPROVED_V1_DIGEST}"\n'
    errors = gv.check_text_security_and_public_hygiene(sample, "en/05-kubernetes.md")
    assert any("real sha256 digest" in err for err in errors)


def test_different_registry_with_approved_digest_fails_public_hygiene() -> None:
    sample = f'export IMAGE_REF="docker.io/idsiaducki/sas-ram-mcp@sha256:{APPROVED_V1_DIGEST}"\n'
    errors = gv.check_text_security_and_public_hygiene(sample, "en/05-kubernetes.md")
    assert any("real sha256 digest" in err for err in errors)

    spoofed = (
        f'export IMAGE_REF="evil-ghcr.io/idsiaducki/sas-ram-mcp@sha256:{APPROVED_V1_DIGEST}"\n'
    )
    spoofed_errors = gv.check_text_security_and_public_hygiene(spoofed, "en/05-kubernetes.md")
    assert any("real sha256 digest" in err for err in spoofed_errors)


def test_mutable_image_tag_fails_public_hygiene() -> None:
    for tag in ("v1.0.0", "latest", "main"):
        sample = f'export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp:{tag}"\n'
        errors = gv.check_text_security_and_public_hygiene(sample, "en/05-kubernetes.md")
        assert any("mutable GHCR image tag" in err for err in errors)


def test_unrelated_sha256_value_fails_public_hygiene() -> None:
    for sample in (
        f"Digest: @sha256:{APPROVED_V1_DIGEST}\n",
        f"Checksum: sha256:{APPROVED_V1_DIGEST}\n",
        f"Raw hash: {'a' * 64}\n",
        f'export IMAGE_REF="{APPROVED_V1_IMAGE_REF}a"\n',
    ):
        errors = gv.check_text_security_and_public_hygiene(sample, "en/05-kubernetes.md")
        assert any("real sha256 digest" in err for err in errors)
