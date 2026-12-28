"""Deterministic unit tests for the core fail-closed OpenVEX validator (VEX-1)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VEX_PATH = REPO_ROOT / "security" / "openvex" / "v1.0.0.json"
CLEARANCE_PATH = REPO_ROOT / "security" / "v1-container-clearance.json"
POLICY_PATH = REPO_ROOT / "security" / "container-vulnerability-policy.json"
VALIDATOR = REPO_ROOT / "scripts" / "ci" / "validate_vex_clearance.py"

EXPECTED_IMAGE_ID = "sha256:dc1489e6ebb67dc75c308abd341940fac3561b37f63cdfe6139cfc2b9e86f465"
EXPECTED_SOURCE_COMMIT = "6127a5c40eb2e9425df0a37d5a953d9ae323989c"
EXPECTED_IMAGE_TAR_SHA256 = "a0e894f4bb79e3eba47ff323326d77da792f9c96a1405cac6998055f8d823196"


def _load_canonical_vex() -> dict[str, Any]:
    return json.loads(VEX_PATH.read_text(encoding="utf-8"))


def _build_matching_artifacts(
    vex: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Construct minimal Trivy, SBOM, and provenance fixtures matching canonical VEX."""
    vulns: list[dict[str, Any]] = []
    seen_purls: set[str] = set()
    sbom_components: list[dict[str, Any]] = []

    for stmt in vex["statements"]:
        cve = stmt["vulnerability"]["name"]
        for prod in stmt["products"]:
            for sub in prod["subcomponents"]:
                purl = sub["@id"]
                pkg_part = purl.split("pkg:deb/debian/", 1)[1].split("?", 1)[0]
                pkg_name, pkg_ver = pkg_part.split("@", 1)
                vulns.append(
                    {
                        "VulnerabilityID": cve,
                        "PkgName": pkg_name,
                        "InstalledVersion": pkg_ver.replace("%2B", "+"),
                        "FixedVersion": "",
                        "Status": "affected",
                        "Severity": "HIGH",
                    }
                )
                if purl not in seen_purls:
                    seen_purls.add(purl)
                    sbom_components.append(
                        {
                            "type": "library",
                            "name": pkg_name,
                            "version": pkg_ver.replace("%2B", "+"),
                            "purl": purl,
                        }
                    )

    trivy = {
        "SchemaVersion": 2,
        "ArtifactName": "_build/image.tar",
        "Metadata": {"ImageID": EXPECTED_IMAGE_ID},
        "Results": [
            {
                "Target": "_build/image.tar (debian 13.8)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": vulns,
            }
        ],
    }
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "name": "_build/image.tar",
                "properties": [
                    {"name": "aquasecurity:trivy:ImageID", "value": EXPECTED_IMAGE_ID},
                ],
            }
        },
        "components": sbom_components,
    }
    provenance = {
        "schema": "slsa-compatible-provenance-metadata/v1",
        "subject": {
            "name": "sas-ram-mcp:sha-6127a5c4",
            "digest": {"sha256": EXPECTED_IMAGE_TAR_SHA256},
        },
        "buildDefinition": {
            "buildType": "https://slsa.dev/container-based-build/v1",
            "externalParameters": {
                "source_commit_sha": EXPECTED_SOURCE_COMMIT,
                "dockerfile": "Dockerfile",
                "lockfile": "requirements.lock",
            },
        },
    }
    return trivy, sbom, provenance


def _write_bundle(
    tmp_path: Path,
    vex: dict[str, Any] | str,
    trivy: dict[str, Any],
    sbom: dict[str, Any],
    provenance: dict[str, Any],
) -> tuple[Path, Path, Path, Path]:
    vex_file = tmp_path / "vex.json"
    trivy_file = tmp_path / "trivy.json"
    sbom_file = tmp_path / "sbom.json"
    prov_file = tmp_path / "provenance.json"

    if isinstance(vex, str):
        vex_file.write_text(vex, encoding="utf-8")
    else:
        vex_file.write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")
    trivy_file.write_text(json.dumps(trivy, indent=2) + "\n", encoding="utf-8")
    sbom_file.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    prov_file.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    return vex_file, trivy_file, sbom_file, prov_file


def _run_validator(
    vex_file: Path,
    trivy_file: Path,
    sbom_file: Path,
    prov_file: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(VALIDATOR),
            "--vex",
            str(vex_file),
            "--trivy",
            str(trivy_file),
            "--sbom",
            str(sbom_file),
            "--provenance",
            str(prov_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _find_stmt(vex: dict[str, Any], cve_id: str) -> dict[str, Any]:
    for stmt in vex["statements"]:
        if stmt["vulnerability"]["name"] == cve_id:
            return stmt
    raise AssertionError(f"Statement {cve_id} not found")


# 1, 27, 29, 30: Canonical VEX passes, valid RFC3339 timestamps pass,
# PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED is emitted, and raw Trivy JSON stays untouched.
def test_canonical_vex_passes_and_preserves_raw_trivy(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex_f, trivy_f, sbom_f, prov_f = _write_bundle(tmp_path, vex, trivy, sbom, prov)
    trivy_before = trivy_f.read_bytes()

    proc = _run_validator(vex_f, trivy_f, sbom_f, prov_f)

    assert proc.returncode == 0, proc.stderr
    assert "VEX_VALIDATION=PASS" in proc.stdout
    assert "CRITICAL=0" in proc.stdout
    assert "HIGH_UNIQUE=13" in proc.stdout
    assert "NOT_AFFECTED=12" in proc.stdout
    assert "AFFECTED=1" in proc.stdout
    assert "CVE_2026_54369_STATUS=affected" in proc.stdout
    assert "PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED" in proc.stdout
    assert trivy_f.read_bytes() == trivy_before


# 2: Invalid @context fails.
def test_invalid_context_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex["@context"] = "https://openvex.dev/ns/v0.1.0"
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "@context" in proc.stderr


# 3: Malformed JSON fails.
def test_malformed_json_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    proc = _run_validator(*_write_bundle(tmp_path, "{not-valid-json", trivy, sbom, prov))
    assert proc.returncode == 1
    assert "VEX_VALIDATION=FAIL" in proc.stdout


# 4: Missing statements fails.
@pytest.mark.parametrize("bad_statements", [[], None])
def test_missing_or_empty_statements_fails(tmp_path: Path, bad_statements: Any) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    if bad_statements is None:
        vex.pop("statements")
    else:
        vex["statements"] = bad_statements
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "statements" in proc.stderr


# 5: Duplicate CVE fails.
def test_duplicate_cve_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex["statements"].append(copy.deepcopy(vex["statements"][0]))
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "duplicate" in proc.stderr.lower()


# 6: Missing expected HIGH fails.
def test_missing_expected_high_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex["statements"] = [
        s for s in vex["statements"] if s["vulnerability"]["name"] != "CVE-2026-9538"
    ]
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "CVE-2026-9538" in proc.stderr


# 7: Extra VEX CVE fails.
def test_extra_vex_cve_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    extra = copy.deepcopy(_find_stmt(vex, "CVE-2026-9538"))
    extra["vulnerability"]["name"] = "CVE-2026-999999"
    vex["statements"].append(extra)
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "CVE-2026-999999" in proc.stderr


# 8: New Trivy HIGH fails.
def test_new_trivy_high_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    trivy["Results"][0]["Vulnerabilities"].append(
        {
            "VulnerabilityID": "CVE-2026-888888",
            "PkgName": "openssl",
            "InstalledVersion": "3.5.9-1~deb13u1",
            "FixedVersion": "",
            "Status": "affected",
            "Severity": "HIGH",
        }
    )
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "CVE-2026-888888" in proc.stderr


# 9: Any Trivy CRITICAL fails.
def test_any_trivy_critical_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    trivy["Results"][0]["Vulnerabilities"].append(
        {
            "VulnerabilityID": "CVE-2026-777777",
            "PkgName": "openssl",
            "InstalledVersion": "3.5.9-1~deb13u1",
            "FixedVersion": "",
            "Status": "affected",
            "Severity": "CRITICAL",
        }
    )
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "CRITICAL" in proc.stderr


# 10 & 11: Trivy FixedVersion appearing or Status=fixed fails.
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("FixedVersion", "3.5.9-2+deb13u1"),
        ("Status", "fixed"),
    ],
)
def test_trivy_fix_signal_fails(tmp_path: Path, field: str, value: str) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    trivy["Results"][0]["Vulnerabilities"][0][field] = value
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "Fixed-version guard" in proc.stderr


# 12: Invalid status fails.
def test_invalid_status_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    _find_stmt(vex, "CVE-2026-9538")["status"] = "under_investigation"
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "unsupported status" in proc.stderr


# 13, 14, 15: not_affected justification & impact_statement guards.
@pytest.mark.parametrize(
    ("mutation", "expected_msg"),
    [
        ("drop_justification", "justification"),
        ("drop_impact_statement", "impact_statement"),
        ("bad_justification", "unsupported justification"),
    ],
)
def test_not_affected_field_guards(tmp_path: Path, mutation: str, expected_msg: str) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    stmt = _find_stmt(vex, "CVE-2026-107494")
    if mutation == "drop_justification":
        stmt.pop("justification")
    elif mutation == "drop_impact_statement":
        stmt.pop("impact_statement")
    elif mutation == "bad_justification":
        stmt["justification"] = "inline_mitigations_already_exist"
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert expected_msg in proc.stderr


# 16, 17, 18: affected statement guards.
@pytest.mark.parametrize(
    ("mutation", "expected_msg"),
    [
        ("add_justification", "forbidden"),
        ("drop_action_statement", "action_statement"),
        ("drop_action_timestamp", "action_statement_timestamp"),
    ],
)
def test_affected_field_guards(tmp_path: Path, mutation: str, expected_msg: str) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    stmt = _find_stmt(vex, "CVE-2026-54369")
    if mutation == "add_justification":
        stmt["justification"] = "vulnerable_code_not_in_execute_path"
    elif mutation == "drop_action_statement":
        stmt.pop("action_statement")
    elif mutation == "drop_action_timestamp":
        stmt.pop("action_statement_timestamp")
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert expected_msg in proc.stderr


# 19 & 20: CVE-2026-54369 special guard (missing or set to not_affected fails).
def test_cve_2026_54369_missing_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex["statements"] = [
        s for s in vex["statements"] if s["vulnerability"]["name"] != "CVE-2026-54369"
    ]
    trivy["Results"][0]["Vulnerabilities"] = [
        v
        for v in trivy["Results"][0]["Vulnerabilities"]
        if v["VulnerabilityID"] != "CVE-2026-54369"
    ]
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "CVE-2026-54369" in proc.stderr


def test_cve_2026_54369_not_affected_fails(tmp_path: Path) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    stmt = _find_stmt(vex, "CVE-2026-54369")
    stmt["status"] = "not_affected"
    stmt["justification"] = "vulnerable_code_not_in_execute_path"
    stmt["impact_statement"] = "Attempted improper downgrade."
    stmt.pop("action_statement")
    stmt.pop("action_statement_timestamp")
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "CVE-2026-54369" in proc.stderr


# 21 & 22: Unknown SBOM PURL or wrong PURL version fails.
@pytest.mark.parametrize(
    "bad_purl",
    [
        "pkg:deb/debian/nonexistent-pkg@1.0.0?arch=amd64&distro=debian-13.8",
        "pkg:deb/debian/perl-base@5.40.1-99%2Bdeb13u1?arch=amd64&distro=debian-13.8",
    ],
)
def test_sbom_purl_mismatch_fails(tmp_path: Path, bad_purl: str) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    _find_stmt(vex, "CVE-2026-9538")["products"][0]["subcomponents"][0]["@id"] = bad_purl
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "SBOM PURL validation failed" in proc.stderr


# 23, 24, 25, 26: Artifact-binding mismatches fail closed.
@pytest.mark.parametrize(
    ("target", "expected_msg"),
    [
        ("trivy_image_id", "Trivy Metadata.ImageID mismatch"),
        ("sbom_image_id", "SBOM aquasecurity:trivy:ImageID mismatch"),
        ("prov_commit", "source_commit_sha mismatch"),
        ("prov_tar_sha", "subject.digest.sha256"),
    ],
)
def test_artifact_binding_mismatch_fails(tmp_path: Path, target: str, expected_msg: str) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    if target == "trivy_image_id":
        trivy["Metadata"]["ImageID"] = "sha256:" + "0" * 64
    elif target == "sbom_image_id":
        sbom["metadata"]["component"]["properties"][0]["value"] = "sha256:" + "1" * 64
    elif target == "prov_commit":
        prov["buildDefinition"]["externalParameters"]["source_commit_sha"] = "0" * 40
    elif target == "prov_tar_sha":
        prov["subject"]["digest"]["sha256"] = "f" * 64
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert expected_msg in proc.stderr


# 28: Bad or non-UTC timestamp fails.
@pytest.mark.parametrize(
    "bad_ts",
    [
        "2026-12-02",
        "2026-12-02T12:00:00-03:00",
        "2026-12-02T12:00:00",
        "not-a-timestamp",
    ],
)
def test_bad_or_non_utc_timestamp_fails(tmp_path: Path, bad_ts: str) -> None:
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex["timestamp"] = bad_ts
    proc = _run_validator(*_write_bundle(tmp_path, vex, trivy, sbom, prov))
    assert proc.returncode == 1
    assert "UTC timestamp" in proc.stderr


# =============================================================================
# VEX-2: Clearance Metadata, Approval State Machine, Expiry & Policy Tests
# =============================================================================


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_clearance_bundle(
    tmp_path: Path,
) -> tuple[dict[str, Any], dict[str, Any], Path, Path, Path, Path, Path, Path]:
    """Write canonical VEX + matching artifacts + clearance + policy into tmp_path."""
    vex = _load_canonical_vex()
    trivy, sbom, prov = _build_matching_artifacts(vex)
    vex_f, trivy_f, sbom_f, prov_f = _write_bundle(tmp_path, vex, trivy, sbom, prov)

    clearance = json.loads(CLEARANCE_PATH.read_text(encoding="utf-8"))
    clearance["artifact_binding"]["vex_sha256"] = _sha256_file(vex_f)
    clearance["artifact_binding"]["sbom_sha256"] = _sha256_file(sbom_f)
    clearance["artifact_binding"]["trivy_sha256"] = _sha256_file(trivy_f)
    clearance["artifact_binding"]["provenance_sha256"] = _sha256_file(prov_f)

    # Scope the historical 2026-12-02 clearance fixture's policy to the exact CVE set
    # covered by the historical 2026-12-02 OpenVEX artifact so later internal CI policy
    # additions do not break historical fixture tests (production Policy/OpenVEX parity
    # remains strictly enforced by scripts/ci/validate_vex_clearance.py).
    vex_cve_ids = {stmt["vulnerability"]["name"] for stmt in vex["statements"]}
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    policy["reviewed_highs"] = [
        entry for entry in policy["reviewed_highs"] if entry["id"] in vex_cve_ids
    ]

    clearance_f = tmp_path / "clearance.json"
    policy_f = tmp_path / "policy.json"
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    policy_f.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    return clearance, policy, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f


def _run_clearance_validator(
    vex_f: Path,
    clearance_f: Path,
    trivy_f: Path,
    sbom_f: Path,
    prov_f: Path,
    policy_f: Path,
    *,
    mode: str = "candidate",
    today: str = "2026-12-02",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(VALIDATOR),
            "--vex",
            str(vex_f),
            "--clearance",
            str(clearance_f),
            "--trivy",
            str(trivy_f),
            "--sbom",
            str(sbom_f),
            "--provenance",
            str(prov_f),
            "--policy",
            str(policy_f),
            "--mode",
            mode,
            "--today",
            today,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


# VEX-2 #1, #23, #29: Canonical candidate clearance passes (assessment != artifact commit allowed,
# and output explicitly states PUBLIC_RELEASE_CLEARANCE=NOT_GRANTED).
def test_vex2_canonical_candidate_clearance_passes(tmp_path: Path) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    assert (
        clearance["artifact_binding"]["assessment_repository_commit"]
        != clearance["artifact_binding"]["artifact_source_commit"]
    )

    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 0, proc.stderr
    assert "VEX_VALIDATION=PASS" in proc.stdout
    assert "CLEARANCE_METADATA=PASS" in proc.stdout
    assert "APPROVAL_STATE=READY_FOR_INDEPENDENT_REVIEW" in proc.stdout
    assert "CLEARANCE_EXPIRY=VALID" in proc.stdout
    assert "INDEPENDENT_REVIEW=REQUIRED" in proc.stdout
    assert "PUBLIC_RELEASE_CLEARANCE=NOT_GRANTED" in proc.stdout
    assert "CANDIDATE_REVIEW_PACKAGE=READY" in proc.stdout


# VEX-2 #2 & #30: public-release mode fails closed (exit 1) on READY_FOR_INDEPENDENT_REVIEW.
def test_vex2_public_release_mode_blocks_ready_state(tmp_path: Path) -> None:
    _, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(tmp_path)
    proc = _run_clearance_validator(
        vex_f,
        clearance_f,
        trivy_f,
        sbom_f,
        prov_f,
        policy_f,
        mode="public-release",
        today="2026-12-02",
    )
    assert proc.returncode == 1
    assert "VEX_VALIDATION=PASS" in proc.stdout
    assert "CLEARANCE_METADATA=PASS" in proc.stdout
    assert "PUBLIC_RELEASE_CLEARANCE=NOT_GRANTED" in proc.stdout
    assert "PUBLIC_RELEASE_GATE=BLOCKED" in proc.stdout
    assert "PUBLIC_RELEASE_CLEARANCE_NOT_GRANTED" in proc.stderr


# VEX-2 #3-#12: Approval state machine invariant checks.
@pytest.mark.parametrize(
    ("case_name", "mutate", "expected_err"),
    [
        (
            "unknown_state",
            lambda c: c.__setitem__("approval_state", "PRE_APPROVED"),
            "Unsupported clearance approval_state",
        ),
        (
            "draft_granted_true",
            lambda c: (
                c.__setitem__("approval_state", "DRAFT"),
                c["public_release_clearance"].__setitem__("granted", True),
            ),
            "DRAFT state cannot have public_release_clearance.granted=true",
        ),
        (
            "ready_decision_non_null",
            lambda c: c["independent_review"].__setitem__("decision", "approved"),
            "READY_FOR_INDEPENDENT_REVIEW requires independent_review.decision=null",
        ),
        (
            "ready_granted_true",
            lambda c: c["public_release_clearance"].__setitem__("granted", True),
            "READY_FOR_INDEPENDENT_REVIEW cannot have public_release_clearance.granted=true",
        ),
        (
            "approved_missing_decision_date",
            lambda c: (
                c.__setitem__("approval_state", "INDEPENDENT_REVIEW_APPROVED"),
                c["independent_review"].__setitem__("decision", "approved"),
            ),
            "decision_date",
        ),
        (
            "approved_public_granted_true",
            lambda c: (
                c.__setitem__("approval_state", "INDEPENDENT_REVIEW_APPROVED"),
                c["independent_review"].__setitem__("decision", "approved"),
                c["independent_review"].__setitem__("decision_date", "2026-12-02"),
                c["public_release_clearance"].__setitem__("granted", True),
            ),
            "INDEPENDENT_REVIEW_APPROVED cannot have public_release_clearance.granted=true",
        ),
        (
            "public_granted_without_independent_approval",
            lambda c: (
                c.__setitem__("approval_state", "PUBLIC_RELEASE_CLEARANCE_GRANTED"),
                c["public_release_clearance"].__setitem__("granted", True),
                c["public_release_clearance"].__setitem__("granted_date", "2026-12-02"),
                c["public_release_clearance"].__setitem__("granted_by_role", "security lead"),
            ),
            "PUBLIC_RELEASE_CLEARANCE_GRANTED requires independent_review.decision='approved'",
        ),
        (
            "public_granted_without_granted_date",
            lambda c: (
                c.__setitem__("approval_state", "PUBLIC_RELEASE_CLEARANCE_GRANTED"),
                c["independent_review"].__setitem__("decision", "approved"),
                c["independent_review"].__setitem__("decision_date", "2026-12-02"),
                c["public_release_clearance"].__setitem__("granted", True),
                c["public_release_clearance"].__setitem__("granted_by_role", "security lead"),
            ),
            "granted_date",
        ),
        (
            "public_granted_without_granted_by_role",
            lambda c: (
                c.__setitem__("approval_state", "PUBLIC_RELEASE_CLEARANCE_GRANTED"),
                c["independent_review"].__setitem__("decision", "approved"),
                c["independent_review"].__setitem__("decision_date", "2026-12-02"),
                c["public_release_clearance"].__setitem__("granted", True),
                c["public_release_clearance"].__setitem__("granted_date", "2026-12-02"),
            ),
            "granted_by_role",
        ),
        (
            "rejected_granted_true",
            lambda c: (
                c.__setitem__("approval_state", "REJECTED"),
                c["public_release_clearance"].__setitem__("granted", True),
            ),
            "REJECTED state cannot have public_release_clearance.granted=true",
        ),
    ],
)
def test_vex2_approval_state_machine_invariants(
    tmp_path: Path, case_name: str, mutate: Any, expected_err: str
) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    mutate(clearance)
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1, case_name
    assert expected_err in proc.stderr


def test_vex2_public_release_mode_passes_when_formally_granted(tmp_path: Path) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    clearance["approval_state"] = "PUBLIC_RELEASE_CLEARANCE_GRANTED"
    clearance["independent_review"]["decision"] = "approved"
    clearance["independent_review"]["decision_date"] = "2026-12-02"
    clearance["public_release_clearance"]["granted"] = True
    clearance["public_release_clearance"]["granted_date"] = "2026-12-02"
    clearance["public_release_clearance"]["granted_by_role"] = "security lead"
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")

    proc = _run_clearance_validator(
        vex_f,
        clearance_f,
        trivy_f,
        sbom_f,
        prov_f,
        policy_f,
        mode="public-release",
        today="2026-12-02",
    )
    assert proc.returncode == 0, proc.stderr
    assert "PUBLIC_RELEASE_CLEARANCE=GRANTED" in proc.stdout
    assert "PUBLIC_RELEASE_GATE=PASS" in proc.stdout


# VEX-2 #13, #14, #15: Expiry and review window bounds.
def test_vex2_expired_clearance_fails(tmp_path: Path) -> None:
    _, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(tmp_path)
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-27"
    )
    assert proc.returncode == 1
    assert "EXPIRED_CLEARANCE" in proc.stderr


def test_vex2_exact_expiry_date_passes_with_final_day_warning(tmp_path: Path) -> None:
    _, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(tmp_path)
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-26"
    )
    assert proc.returncode == 0, proc.stderr
    assert "CLEARANCE_EXPIRY=VALID_FINAL_DAY_WARNING" in proc.stdout


def test_vex2_review_window_exceeding_30_days_fails(tmp_path: Path) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    clearance["review_window"]["expires"] = "2027-01-15"
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert "exceeds max_window_days" in proc.stderr


# VEX-2 #16-#22: Clearance hash, image artifact, ImageID, and source-commit mismatch checks.
@pytest.mark.parametrize(
    ("field", "bad_value", "expected_err"),
    [
        ("vex_sha256", "0" * 64, "vex_sha256 mismatch"),
        ("sbom_sha256", "1" * 64, "sbom_sha256 mismatch"),
        ("trivy_sha256", "2" * 64, "trivy_sha256 mismatch"),
        ("provenance_sha256", "3" * 64, "provenance_sha256 mismatch"),
        ("image_artifact_sha256", "4" * 64, "mismatch"),
        ("image_id", "sha256:" + "5" * 64, "ImageID mismatch"),
        ("artifact_source_commit", "a" * 40, "source_commit_sha mismatch"),
    ],
)
def test_vex2_clearance_binding_mismatches_fail(
    tmp_path: Path, field: str, bad_value: str, expected_err: str
) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    clearance["artifact_binding"][field] = bad_value
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert expected_err in proc.stderr


# VEX-2 #24, #25, #26: Policy reconciliation guards.
def test_vex2_policy_cve_set_mismatch_fails(tmp_path: Path) -> None:
    _, policy, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    policy["reviewed_highs"] = [
        item for item in policy["reviewed_highs"] if item["id"] != "CVE-2026-9538"
    ]
    policy_f.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert "Policy/OpenVEX CVE set mismatch" in proc.stderr


def test_vex2_policy_missing_cve_2026_54369_fails(tmp_path: Path) -> None:
    _, policy, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    policy["reviewed_highs"] = [
        item for item in policy["reviewed_highs"] if item["id"] != "CVE-2026-54369"
    ]
    policy_f.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert "CVE-2026-54369" in proc.stderr


def test_vex2_policy_expiry_earlier_than_clearance_fails(tmp_path: Path) -> None:
    _, policy, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    policy["reviewed_highs"][0]["expires"] = "2026-12-10"
    policy_f.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert "earlier than clearance expiry" in proc.stderr


# VEX-2 #27 & #28: Affected finding mitigation record guards.
def test_vex2_missing_affected_mitigation_record_fails(tmp_path: Path) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    clearance["affected_findings_mitigation"] = []
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert "affected_findings_mitigation" in proc.stderr


def test_vex2_cve_2026_54369_risk_acceptance_false_fails(tmp_path: Path) -> None:
    clearance, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f = _build_clearance_bundle(
        tmp_path
    )
    clearance["affected_findings_mitigation"][0]["risk_acceptance_required"] = False
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    proc = _run_clearance_validator(
        vex_f, clearance_f, trivy_f, sbom_f, prov_f, policy_f, mode="candidate", today="2026-12-02"
    )
    assert proc.returncode == 1
    assert "risk_acceptance_required" in proc.stderr


# VEX-2 #31: Core VEX-1 invocation (without --clearance) stays compatible (NOT_EVALUATED).
def test_vex1_legacy_core_invocation_still_passes(tmp_path: Path) -> None:
    _, _, vex_f, _, trivy_f, sbom_f, prov_f, _ = _build_clearance_bundle(tmp_path)
    proc = _run_validator(vex_f, trivy_f, sbom_f, prov_f)
    assert proc.returncode == 0, proc.stderr
    assert "VEX_VALIDATION=PASS" in proc.stdout
    assert "PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED" in proc.stdout


def test_vex2_policy_extra_cves_not_in_openvex_fails_closed(tmp_path: Path) -> None:
    """Production validator must fail closed when Policy has CVEs absent from OpenVEX."""
    _, _, vex_f, clearance_f, trivy_f, sbom_f, prov_f, _ = _build_clearance_bundle(tmp_path)
    proc = _run_clearance_validator(
        vex_f,
        clearance_f,
        trivy_f,
        sbom_f,
        prov_f,
        POLICY_PATH,
        mode="candidate",
        today="2026-12-17",
    )
    assert proc.returncode == 1
    assert "Policy/OpenVEX CVE set mismatch" in proc.stderr
    assert "CVE-2026-119586" in proc.stderr
    assert "CVE-2026-91094" in proc.stderr
