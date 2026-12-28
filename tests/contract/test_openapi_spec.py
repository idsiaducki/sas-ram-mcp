"""Contract tests verifying the pinned SAS RAM OpenAPI specification when bootstrapped."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_README = REPO_ROOT / "spec" / "README.md"
SPEC_PATH = REPO_ROOT / "spec" / "SASRetrievalAgentManager-v1-openapi.yml"
CHECKSUM_PATH = REPO_ROOT / "spec" / "SASRetrievalAgentManager-v1-openapi.yml.sha256"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def test_openapi_spec_checksum_and_bootstrap_docs_exist() -> None:
    """The pinned SHA-256 checksum and official bootstrap instructions are always present."""
    assert SPEC_README.is_file()
    assert CHECKSUM_PATH.is_file()
    expected_digest = CHECKSUM_PATH.read_text(encoding="utf-8").strip().split()[0]
    assert SHA256_RE.fullmatch(expected_digest)


def test_openapi_spec_exists_and_matches_checksum() -> None:
    """When bootstrapped locally, the OpenAPI spec matches its recorded SHA-256 checksum."""
    if not SPEC_PATH.is_file():
        pytest.skip(
            "Local OpenAPI spec not bootstrapped; follow spec/README.md to download and verify."
        )
    assert CHECKSUM_PATH.is_file()

    expected_digest = CHECKSUM_PATH.read_text(encoding="utf-8").strip().split()[0]
    actual_digest = hashlib.sha256(SPEC_PATH.read_bytes()).hexdigest()
    assert actual_digest == expected_digest


def test_openapi_spec_contains_milestone_1_operations() -> None:
    """When bootstrapped locally, the OpenAPI spec defines all Milestone 1 operations."""
    if not SPEC_PATH.is_file():
        pytest.skip(
            "Local OpenAPI spec not bootstrapped; follow spec/README.md to download and verify."
        )
    spec = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    paths = spec["paths"]

    assert paths["/"]["get"]["operationId"] == "root"
    assert paths["/agents"]["get"]["operationId"] == "getAgents"
    assert paths["/collections"]["get"]["operationId"] == "getCollections"
    assert paths["/query"]["post"]["operationId"] == "createQuery"
    assert paths["/query"]["get"]["operationId"] == "getQueries"
