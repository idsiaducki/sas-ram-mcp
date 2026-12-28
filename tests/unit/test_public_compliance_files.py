"""Regression tests for public licensing and contribution baseline files."""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_license_file_present_and_apache_2() -> None:
    license_path = REPO_ROOT / "LICENSE"
    assert license_path.is_file(), "LICENSE must exist at the repository root"
    content = license_path.read_text(encoding="utf-8")
    assert "Apache License" in content
    assert "Version 2.0" in content


def test_contributor_agreement_present_with_dco_and_ai_disclosure() -> None:
    agreement_path = REPO_ROOT / "ContributorAgreement.txt"
    assert agreement_path.is_file(), "ContributorAgreement.txt must exist at the repository root"
    content = agreement_path.read_text(encoding="utf-8")
    assert "Version 1.2" in content
    assert "Developer's Certificate of Origin" in content
    assert "Signed-off-by" in content
    assert "Generated-by" in content
    assert "Assisted-by" in content


def test_contributing_guide_present_with_required_policy_and_commands() -> None:
    contributing_path = REPO_ROOT / "CONTRIBUTING.md"
    assert contributing_path.is_file(), "CONTRIBUTING.md must exist at the repository root"
    content = contributing_path.read_text(encoding="utf-8")
    assert "(ContributorAgreement.txt)" in content
    assert "git commit -s" in content

    required_commands = [
        ".venv/bin/ruff check .",
        ".venv/bin/ruff format --check .",
        ".venv/bin/mypy src",
        ".venv/bin/pytest -q",
        ".venv/bin/python scripts/generate_openapi_coverage.py --check",
        "git diff --check",
    ]
    for command in required_commands:
        assert command in content, f"Missing validation command in CONTRIBUTING.md: {command}"


def test_pyproject_declares_apache_2_pep639_license_metadata() -> None:
    pyproject_path = REPO_ROOT / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    assert project["license"] == "Apache-2.0"
    assert "LICENSE" in project["license-files"]
