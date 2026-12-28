"""Deterministic unit tests for the fail-closed OpenVEX and clearance validator."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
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

_spec = importlib.util.spec_from_file_location("validate_vex_clearance", VALIDATOR)
assert _spec is not None and _spec.loader is not None
_validator_mod = importlib.util.module_from_spec(_spec)
sys.modules["validate_vex_clearance"] = _validator_mod
_spec.loader.exec_module(_validator_mod)

TEST_REPO = "idsiaducki/sas-ram-mcp"
TEST_COMMIT = "9cda96c8d722ec9639ef37fe2d1af7d138cafbeb"
TEST_TAG = "v1.0.0"
TEST_RC_RUN_ID = "123456789"
TEST_IMAGE_ID = "sha256:" + ("1" * 64)
TEST_PRODUCT_ID = f"urn:sas-ram-mcp:oci-config:{TEST_IMAGE_ID}"
TEST_TAR_BYTES = b"synthetic-distroless-image-tar-payload"
TEST_TAR_SHA256 = hashlib.sha256(TEST_TAR_BYTES).hexdigest()
TEST_LIBC6_PURL = "pkg:deb/debian/libc6@2.41-12%2Bdeb13u6?arch=amd64&distro=debian-13.8"
TEST_BUILDER_IMG = "python:3.12-slim-trixie@sha256:" + ("3" * 64)
TEST_RUNTIME_IMG = "gcr.io/distroless/cc-debian13:nonroot@sha256:" + ("4" * 64)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_repo_vex() -> dict[str, Any]:
    return json.loads(VEX_PATH.read_text(encoding="utf-8"))


def _load_repo_clearance() -> dict[str, Any]:
    return json.loads(CLEARANCE_PATH.read_text(encoding="utf-8"))


def _load_repo_policy() -> dict[str, Any]:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def _make_bound_distroless_bundle(
    tmp_path: Path,
    *,
    approval_state: str = "READY_FOR_INDEPENDENT_REVIEW",
    granted: bool = False,
    reviewer_identity: str | None = None,
    decision: str | None = None,
    decision_date: str | None = None,
    granted_date: str | None = None,
    granted_by_role: str | None = None,
    rc_run_id: str = TEST_RC_RUN_ID,
    release_tag: str = TEST_TAG,
    vex_overrides: dict[str, Any] | None = None,
    trivy_vulns: list[dict[str, Any]] | None = None,
    policy_overrides: dict[str, Any] | None = None,
    approval_evidence_overrides: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Create a complete bound Distroless release-candidate artifact bundle in tmp_path."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    vex = _load_repo_vex()
    for stmt in vex["statements"]:
        for prod in stmt["products"]:
            prod["@id"] = TEST_PRODUCT_ID
            prod["hashes"] = {"sha-256": TEST_TAR_SHA256}
    if vex_overrides:
        vex.update(vex_overrides)

    vulns = (
        trivy_vulns
        if trivy_vulns is not None
        else [
            {
                "VulnerabilityID": "CVE-2026-146838",
                "PkgName": "libc6",
                "InstalledVersion": "2.41-12+deb13u6",
                "FixedVersion": "",
                "Status": "affected",
                "Severity": "HIGH",
            }
        ]
    )
    trivy = {
        "SchemaVersion": 2,
        "ArtifactName": "_build/image.tar",
        "Metadata": {"ImageID": TEST_IMAGE_ID},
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
                    {"name": "aquasecurity:trivy:ImageID", "value": TEST_IMAGE_ID},
                ],
            }
        },
        "components": [
            {
                "type": "library",
                "name": "libc6",
                "version": "2.41-12+deb13u6",
                "purl": TEST_LIBC6_PURL,
            }
        ],
    }
    provenance = {
        "schema": "slsa-compatible-provenance-metadata/v1",
        "subject": {
            "name": f"ghcr.io/idsiaducki/sas-ram-mcp:sha-{TEST_COMMIT}",
            "digest": {"sha256": TEST_TAR_SHA256},
        },
        "buildDefinition": {
            "buildType": "https://slsa.dev/container-based-build/v1",
            "externalParameters": {
                "source_commit_sha": TEST_COMMIT,
                "dockerfile": "Dockerfile",
                "lockfile": "requirements.lock",
            },
        },
        "runDetails": {
            "builder": {"id": f"github-actions:{rc_run_id}"},
            "metadata": {"finishedOn": "2026-12-28T00:00:00Z"},
        },
    }
    policy = _load_repo_policy()
    if policy_overrides:
        policy.update(policy_overrides)

    vex_f = tmp_path / "vex.json"
    trivy_f = tmp_path / "trivy.json"
    sbom_f = tmp_path / "sbom.json"
    prov_f = tmp_path / "provenance.json"
    policy_f = tmp_path / "policy.json"
    clearance_f = tmp_path / "clearance.json"
    image_tar_f = tmp_path / "image.tar"
    rc_manifest_f = tmp_path / "rc-manifest.json"
    rc_origin_f = tmp_path / "rc-origin.json"

    image_tar_f.write_bytes(TEST_TAR_BYTES)
    vex_f.write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")
    trivy_f.write_text(json.dumps(trivy, indent=2) + "\n", encoding="utf-8")
    sbom_f.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    prov_f.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    policy_f.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")

    rc_manifest = {
        "schema_version": 1,
        "generated_at": "2026-12-28T00:00:00Z",
        "source_repository": TEST_REPO,
        "source_commit_sha": TEST_COMMIT,
        "release_tag": release_tag,
        "rc_workflow_run_id": rc_run_id,
        "image_id": TEST_IMAGE_ID,
        "image_artifact_sha256": TEST_TAR_SHA256,
        "sbom_sha256": _sha256_bytes(sbom_f.read_bytes()),
        "trivy_sha256": _sha256_bytes(trivy_f.read_bytes()),
        "provenance_sha256": _sha256_bytes(prov_f.read_bytes()),
        "builder_image": TEST_BUILDER_IMG,
        "runtime_image": TEST_RUNTIME_IMG,
        "cve_policy_decision": "PASS_WITH_REVIEWED_HIGH_RISK",
    }
    rc_manifest_f.write_text(json.dumps(rc_manifest, indent=2) + "\n", encoding="utf-8")

    rc_origin = {
        "schema_version": 1,
        "verified": True,
        "repository": TEST_REPO,
        "repository_is_fork": False,
        "workflow_path": ".github/workflows/prepare-release-candidate.yml",
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "rc_workflow_run_id": rc_run_id,
        "head_sha": TEST_COMMIT,
        "head_branch": release_tag,
    }
    rc_origin_f.write_text(json.dumps(rc_origin, indent=2) + "\n", encoding="utf-8")

    clearance = _load_repo_clearance()
    clearance["release"] = release_tag
    clearance["approval_state"] = approval_state
    clearance["artifact_binding"].update(
        {
            "artifact_source_commit": TEST_COMMIT,
            "assessment_repository_commit": TEST_COMMIT,
            "rc_workflow_run_id": rc_run_id,
            "rc_manifest_sha256": _sha256_bytes(rc_manifest_f.read_bytes()),
            "image_id": TEST_IMAGE_ID,
            "image_artifact_sha256": TEST_TAR_SHA256,
            "vex_sha256": _sha256_bytes(vex_f.read_bytes()),
            "sbom_sha256": _sha256_bytes(sbom_f.read_bytes()),
            "trivy_sha256": _sha256_bytes(trivy_f.read_bytes()),
            "provenance_sha256": _sha256_bytes(prov_f.read_bytes()),
        }
    )
    clearance["independent_review"].update(
        {
            "reviewer_identity": reviewer_identity,
            "decision": decision,
            "decision_date": decision_date,
        }
    )
    clearance["public_release_clearance"].update(
        {
            "granted": granted,
            "granted_date": granted_date,
            "granted_by_role": granted_by_role,
        }
    )
    clearance_f.write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")

    pr_head = "c" * 40
    merge_sha = "b" * 40
    evidence: dict[str, Any] = {
        "schema_version": 1,
        "verification_method": "github_pr_review",
        "verified": True,
        "approval_branch": "release-approvals",
        "approval_branch_head": merge_sha,
        "approval_commit_sha": merge_sha,
        "pull_request_number": 7,
        "pr_merged": True,
        "pr_head_sha": pr_head,
        "merge_commit_sha": merge_sha,
        "reviewed_commit_sha": pr_head,
        "submitter": "idsiaducki",
        "source_commit_author": "idsiaducki",
        "release_dispatcher": "idsiaducki",
        "verified_reviewer": reviewer_identity or "independent-reviewer",
        "approval_state": "APPROVED",
        "reviewed_files": [
            f"approvals/{release_tag}/clearance.json",
            f"approvals/{release_tag}/openvex.json",
        ],
    }
    if approval_evidence_overrides:
        evidence.update(approval_evidence_overrides)
    evidence_f = tmp_path / "approval-evidence.json"
    evidence_f.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

    return {
        "vex": vex_f,
        "trivy": trivy_f,
        "sbom": sbom_f,
        "provenance": prov_f,
        "policy": policy_f,
        "clearance": clearance_f,
        "evidence": evidence_f,
        "rc_manifest": rc_manifest_f,
        "rc_origin": rc_origin_f,
        "image_tar": image_tar_f,
    }


def _run_vex1(bundle: dict[str, Path], *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(VALIDATOR),
            "--vex",
            str(bundle["vex"]),
            "--trivy",
            str(bundle["trivy"]),
            "--sbom",
            str(bundle["sbom"]),
            "--provenance",
            str(bundle["provenance"]),
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _run_vex2(
    bundle: dict[str, Path],
    *,
    mode: str = "candidate",
    today: str = "2026-12-28",
    expected_commit: str | None = None,
    expected_tag: str | None = None,
    expected_rc_run_id: str | None = None,
    include_evidence: bool = True,
    include_rc_origin: bool = True,
    include_rc_manifest: bool = True,
    include_image_tar: bool = True,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        str(VALIDATOR),
        "--vex",
        str(bundle["vex"]),
        "--trivy",
        str(bundle["trivy"]),
        "--sbom",
        str(bundle["sbom"]),
        "--provenance",
        str(bundle["provenance"]),
        "--clearance",
        str(bundle["clearance"]),
        "--policy",
        str(bundle["policy"]),
        "--mode",
        mode,
        "--today",
        today,
    ]
    if expected_commit is not None:
        cmd.extend(["--expected-commit", expected_commit])
    if expected_tag is not None:
        cmd.extend(["--expected-tag", expected_tag])
    if expected_rc_run_id is not None:
        cmd.extend(["--expected-rc-run-id", expected_rc_run_id])
    if include_evidence and "evidence" in bundle and mode == "public-release":
        cmd.extend(["--approval-evidence", str(bundle["evidence"])])
    if include_rc_origin and "rc_origin" in bundle and mode == "public-release":
        cmd.extend(["--rc-origin", str(bundle["rc_origin"])])
    if include_rc_manifest and "rc_manifest" in bundle and mode == "public-release":
        cmd.extend(["--rc-manifest", str(bundle["rc_manifest"])])
    if include_image_tar and "image_tar" in bundle and mode == "public-release":
        cmd.extend(["--image-tar", str(bundle["image_tar"])])
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


# --- Committed repository metadata invariants ---


def test_committed_openvex_and_clearance_are_reconciled_and_unapproved() -> None:
    vex = _load_repo_vex()
    clearance = _load_repo_clearance()

    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert vex["version"] == 2
    assert len(vex["statements"]) == 1
    stmt = vex["statements"][0]
    assert stmt["vulnerability"]["name"] == "CVE-2026-146838"
    assert stmt["status"] == "affected"
    assert "justification" not in stmt
    assert stmt["products"][0]["subcomponents"][0]["@id"] == TEST_LIBC6_PURL

    assert clearance["approval_state"] == "DRAFT"
    assert clearance["public_release_clearance"]["granted"] is False
    assert clearance["independent_review"]["required"] is True
    assert clearance["independent_review"]["decision"] is None
    assert clearance["artifact_binding"]["artifact_source_commit"] == TEST_COMMIT
    assert clearance["artifact_binding"]["published_oci_digest"] is None
    assert clearance["artifact_binding"]["vex_sha256"] == _sha256_bytes(VEX_PATH.read_bytes())
    assert clearance["review_window"]["review_date"] == "2026-12-28"
    assert clearance["review_window"]["expires"] == "2027-01-27"


def test_committed_pending_clearance_fails_closed_in_public_release_mode(tmp_path: Path) -> None:
    """Committed DRAFT clearance with null pending artifact hashes MUST fail closed."""
    bundle = _make_bound_distroless_bundle(tmp_path)
    bundle["clearance"] = CLEARANCE_PATH
    bundle["vex"] = VEX_PATH
    res = _run_vex2(bundle, mode="public-release")
    assert res.returncode == 1
    assert "CLEARANCE_METADATA=FAIL" in res.stdout


# --- Positive paths (VEX-1, candidate mode, formally granted public-release mode) ---


def test_bound_distroless_bundle_passes_vex1_and_candidate_mode_without_mutating_trivy(
    tmp_path: Path,
) -> None:
    bundle = _make_bound_distroless_bundle(tmp_path)
    trivy_before = bundle["trivy"].read_bytes()

    res1 = _run_vex1(bundle)
    assert res1.returncode == 0, res1.stderr
    assert "VEX_VALIDATION=PASS" in res1.stdout
    assert "CRITICAL=0" in res1.stdout
    assert "HIGH_UNIQUE=1" in res1.stdout
    assert "AFFECTED=1" in res1.stdout
    assert "NOT_AFFECTED=0" in res1.stdout
    assert "PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED" in res1.stdout
    assert bundle["trivy"].read_bytes() == trivy_before

    res2 = _run_vex2(bundle, mode="candidate", expected_commit=TEST_COMMIT)
    assert res2.returncode == 0, res2.stderr
    assert "CLEARANCE_METADATA=PASS" in res2.stdout
    assert "APPROVAL_STATE=READY_FOR_INDEPENDENT_REVIEW" in res2.stdout
    assert "PUBLIC_RELEASE_CLEARANCE=NOT_GRANTED" in res2.stdout
    assert "CANDIDATE_REVIEW_PACKAGE=READY" in res2.stdout


def test_public_release_mode_passes_only_when_formally_granted_with_reviewer_evidence(
    tmp_path: Path,
) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )
    res = _run_vex2(
        bundle,
        mode="public-release",
        expected_commit=TEST_COMMIT,
        expected_tag=TEST_TAG,
        expected_rc_run_id=TEST_RC_RUN_ID,
    )
    assert res.returncode == 0, res.stderr
    assert "PUBLIC_RELEASE_CLEARANCE=GRANTED" in res.stdout
    assert "PUBLIC_RELEASE_GATE=PASS" in res.stdout


def test_public_release_blocked_on_rc_run_id_tag_and_approval_evidence_failures(
    tmp_path: Path,
) -> None:
    granted_kwargs = dict(
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )

    # 1. Missing --approval-evidence fails closed (JSON alone is insufficient)
    b1 = _make_bound_distroless_bundle(tmp_path / "noev", **granted_kwargs)
    res_noev = _run_vex2(b1, mode="public-release", include_evidence=False)
    assert res_noev.returncode == 1
    assert "Missing --approval-evidence" in res_noev.stderr

    # 2. Incorrect rc_run_id fails closed
    res_rc = _run_vex2(b1, mode="public-release", expected_rc_run_id="999999999")
    assert res_rc.returncode == 1
    assert "rc_workflow_run_id mismatch" in res_rc.stderr

    # 3. Invalid / mismatched release tag fails closed
    res_tag = _run_vex2(b1, mode="public-release", expected_tag="v2.0.0")
    assert res_tag.returncode == 1
    assert "release tag mismatch" in res_tag.stderr

    # 4. Untrusted reviewer identity (mismatch with clearance) fails closed
    b_untrusted = _make_bound_distroless_bundle(
        tmp_path / "untrusted",
        **granted_kwargs,
        approval_evidence_overrides={"verified_reviewer": "someone-else"},
    )
    res_untrusted = _run_vex2(b_untrusted, mode="public-release")
    assert res_untrusted.returncode == 1
    assert "Untrusted reviewer identity" in res_untrusted.stderr

    # 5. Self-approval (verified_reviewer == submitter) fails closed
    b_self = _make_bound_distroless_bundle(
        tmp_path / "self",
        **granted_kwargs,
        approval_evidence_overrides={
            "submitter": "security-reviewer",
            "verified_reviewer": "security-reviewer",
        },
    )
    res_self = _run_vex2(b_self, mode="public-release")
    assert res_self.returncode == 1
    assert "Self-approval rejected" in res_self.stderr

    # 6. Unsupported approval format fails closed
    b_fmt = _make_bound_distroless_bundle(
        tmp_path / "badfmt",
        **granted_kwargs,
        approval_evidence_overrides={"verification_method": "self_asserted_json"},
    )
    res_fmt = _run_vex2(b_fmt, mode="public-release")
    assert res_fmt.returncode == 1
    assert "Unsupported approval verification_method" in res_fmt.stderr

    # 7. Rejected review fails closed
    b_rej = _make_bound_distroless_bundle(
        tmp_path / "rejected",
        approval_state="REJECTED",
        granted=False,
        reviewer_identity="security-reviewer",
        decision="rejected",
        decision_date="2026-12-28",
    )
    res_rej = _run_vex2(b_rej, mode="public-release")
    assert res_rej.returncode == 1
    assert "PUBLIC_RELEASE_GATE=BLOCKED" in res_rej.stdout


# --- Negative fail-closed tests ---


def test_public_release_blocked_when_clearance_not_granted(tmp_path: Path) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path, approval_state="READY_FOR_INDEPENDENT_REVIEW", granted=False
    )
    res = _run_vex2(bundle, mode="public-release")
    assert res.returncode == 1
    assert "PUBLIC_RELEASE_GATE=BLOCKED" in res.stdout
    assert "PUBLIC_RELEASE_CLEARANCE_NOT_GRANTED" in res.stderr


@pytest.mark.parametrize(
    ("missing_field", "kwargs"),
    [
        (
            "reviewer_identity",
            {
                "approval_state": "PUBLIC_RELEASE_CLEARANCE_GRANTED",
                "granted": True,
                "reviewer_identity": None,
                "decision": "approved",
                "decision_date": "2026-12-28",
                "granted_date": "2026-12-28",
                "granted_by_role": "release security approver",
            },
        ),
        (
            "decision",
            {
                "approval_state": "PUBLIC_RELEASE_CLEARANCE_GRANTED",
                "granted": True,
                "reviewer_identity": "security-reviewer@example.org",
                "decision": None,
                "decision_date": "2026-12-28",
                "granted_date": "2026-12-28",
                "granted_by_role": "release security approver",
            },
        ),
        (
            "granted_by_role",
            {
                "approval_state": "PUBLIC_RELEASE_CLEARANCE_GRANTED",
                "granted": True,
                "reviewer_identity": "security-reviewer@example.org",
                "decision": "approved",
                "decision_date": "2026-12-28",
                "granted_date": "2026-12-28",
                "granted_by_role": None,
            },
        ),
    ],
)
def test_public_release_blocked_when_reviewer_evidence_missing(
    tmp_path: Path, missing_field: str, kwargs: dict[str, Any]
) -> None:
    bundle = _make_bound_distroless_bundle(tmp_path, **kwargs)
    res = _run_vex2(bundle, mode="public-release")
    assert res.returncode == 1, f"Expected failure when {missing_field} is missing"
    assert "CLEARANCE_METADATA=FAIL" in res.stdout


def test_public_release_blocked_when_source_commit_mismatches(tmp_path: Path) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )
    wrong_commit = "a" * 40
    res = _run_vex2(bundle, mode="public-release", expected_commit=wrong_commit)
    assert res.returncode == 1
    assert "artifact_source_commit mismatch" in res.stderr


def test_public_release_blocked_when_image_identity_mismatches(tmp_path: Path) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )
    clearance = json.loads(bundle["clearance"].read_text(encoding="utf-8"))
    clearance["artifact_binding"]["image_id"] = "sha256:" + ("9" * 64)
    bundle["clearance"].write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    res = _run_vex2(bundle, mode="public-release")
    assert res.returncode == 1
    assert "ImageID mismatch" in res.stderr


@pytest.mark.parametrize(
    "hash_field",
    ["sbom_sha256", "trivy_sha256", "provenance_sha256", "vex_sha256"],
)
def test_public_release_blocked_on_artifact_checksum_mismatch(
    tmp_path: Path, hash_field: str
) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )
    clearance = json.loads(bundle["clearance"].read_text(encoding="utf-8"))
    clearance["artifact_binding"][hash_field] = "0" * 64
    bundle["clearance"].write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    res = _run_vex2(bundle, mode="public-release")
    assert res.returncode == 1
    assert f"{hash_field} mismatch" in res.stderr


def test_public_release_blocked_when_cve_review_expired(tmp_path: Path) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )
    res = _run_vex2(bundle, mode="public-release", today="2027-01-28")
    assert res.returncode == 1
    assert "EXPIRED_CLEARANCE" in res.stderr


def test_public_release_blocked_when_supported_fix_available(tmp_path: Path) -> None:
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
        trivy_vulns=[
            {
                "VulnerabilityID": "CVE-2026-146838",
                "PkgName": "libc6",
                "InstalledVersion": "2.41-12+deb13u6",
                "FixedVersion": "2.41-12+deb13u7",
                "Status": "fixed",
                "Severity": "HIGH",
            }
        ],
    )
    res = _run_vex2(bundle, mode="public-release")
    assert res.returncode == 1
    assert "Fixed-version guard failed" in res.stderr


def test_public_release_blocked_when_openvex_incomplete_or_missing_mitigation(
    tmp_path: Path,
) -> None:
    # 1. Trivy has an extra HIGH CVE missing from OpenVEX
    bundle_missing = _make_bound_distroless_bundle(
        tmp_path / "missing",
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
        trivy_vulns=[
            {
                "VulnerabilityID": "CVE-2026-146838",
                "PkgName": "libc6",
                "InstalledVersion": "2.41-12+deb13u6",
                "FixedVersion": "",
                "Status": "affected",
                "Severity": "HIGH",
            },
            {
                "VulnerabilityID": "CVE-2026-999999",
                "PkgName": "libssl3t64",
                "InstalledVersion": "3.5.10-1~deb13u1",
                "FixedVersion": "",
                "Status": "affected",
                "Severity": "HIGH",
            },
        ],
    )
    res_missing = _run_vex2(bundle_missing, mode="public-release")
    assert res_missing.returncode == 1
    assert "missing from OpenVEX" in res_missing.stderr

    # 2. Affected CVE missing from clearance affected_findings_mitigation
    (tmp_path / "nomit").mkdir()
    bundle_nomit = _make_bound_distroless_bundle(
        tmp_path / "nomit",
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer@example.org",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )
    clearance = json.loads(bundle_nomit["clearance"].read_text(encoding="utf-8"))
    clearance["affected_findings_mitigation"] = []
    bundle_nomit["clearance"].write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")
    res_nomit = _run_vex2(bundle_nomit, mode="public-release")
    assert res_nomit.returncode == 1
    assert "affected_findings_mitigation" in res_nomit.stderr

    # 3. OpenVEX status under_investigation fails closed
    (tmp_path / "underinv").mkdir()
    vex_bad = copy.deepcopy(_load_repo_vex())
    vex_bad["statements"][0]["status"] = "under_investigation"
    bundle_inv = _make_bound_distroless_bundle(
        tmp_path / "underinv",
        vex_overrides={"statements": vex_bad["statements"]},
    )
    res_inv = _run_vex2(bundle_inv, mode="candidate")
    assert res_inv.returncode == 1
    assert "unsupported status" in res_inv.stderr


# --- Mocked GitHub API tests: RC origin, RC manifest, PR & signed-commit approval ---


def _mock_rc_run_api(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": int(TEST_RC_RUN_ID),
        "path": ".github/workflows/prepare-release-candidate.yml",
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "head_sha": TEST_COMMIT,
        "head_branch": TEST_TAG,
        "repository": {"full_name": TEST_REPO, "fork": False},
        "head_repository": {"full_name": TEST_REPO, "fork": False},
    }
    data.update(overrides)
    return data


@pytest.mark.parametrize(
    ("label", "overrides", "err_fragment"),
    [
        (
            "wrong_repo",
            {"repository": {"full_name": "evil/sas-ram-mcp", "fork": False}},
            "repository mismatch",
        ),
        (
            "forked_repo",
            {"repository": {"full_name": TEST_REPO, "fork": True}},
            "forked repository",
        ),
        ("wrong_workflow", {"path": ".github/workflows/ci.yml"}, "unapproved workflow"),
        ("failed_run", {"conclusion": "failure"}, "did not succeed"),
        ("incomplete_run", {"status": "in_progress"}, "not completed"),
        ("wrong_event", {"event": "pull_request"}, "workflow_dispatch"),
        ("wrong_tag", {"head_branch": "v9.9.9"}, "head_branch mismatch"),
        ("wrong_commit", {"head_sha": "f" * 40}, "head_sha mismatch"),
        ("wrong_run_id", {"id": 999999999}, "RC run ID mismatch"),
    ],
)
def test_verify_rc_run_origin_rejects_untrusted_github_api_runs(
    label: str, overrides: dict[str, Any], err_fragment: str
) -> None:
    run_api = _mock_rc_run_api(**overrides)
    with pytest.raises(_validator_mod.VexValidationError, match=err_fragment):
        _validator_mod.verify_rc_run_origin(
            run_api,
            expected_repo=TEST_REPO,
            expected_commit=TEST_COMMIT,
            expected_tag=TEST_TAG,
            expected_rc_run_id=TEST_RC_RUN_ID,
        )


def test_public_release_blocked_on_missing_or_modified_rc_manifest_and_image_tar(
    tmp_path: Path,
) -> None:
    granted_kwargs = dict(
        approval_state="PUBLIC_RELEASE_CLEARANCE_GRANTED",
        granted=True,
        reviewer_identity="security-reviewer",
        decision="approved",
        decision_date="2026-12-28",
        granted_date="2026-12-28",
        granted_by_role="release security approver",
    )

    # 1. Missing --rc-manifest fails closed
    b1 = _make_bound_distroless_bundle(tmp_path / "nomanifest", **granted_kwargs)
    res_no_man = _run_vex2(b1, mode="public-release", include_rc_manifest=False)
    assert res_no_man.returncode == 1
    assert "Missing --rc-manifest" in res_no_man.stderr

    # 2. Missing --rc-origin fails closed
    res_no_orig = _run_vex2(b1, mode="public-release", include_rc_origin=False)
    assert res_no_orig.returncode == 1
    assert "Missing --rc-origin" in res_no_orig.stderr

    # 3. Modified rc-manifest.json fails closed against clearance binding
    b2 = _make_bound_distroless_bundle(tmp_path / "modmanifest", **granted_kwargs)
    man = json.loads(b2["rc_manifest"].read_text(encoding="utf-8"))
    man["cve_policy_decision"] = "TAMPERED"
    b2["rc_manifest"].write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
    res_mod_man = _run_vex2(b2, mode="public-release")
    assert res_mod_man.returncode == 1
    assert "RC manifest SHA-256 mismatch" in res_mod_man.stderr

    # 4. Modified image.tar fails closed
    b3 = _make_bound_distroless_bundle(tmp_path / "modtar", **granted_kwargs)
    b3["image_tar"].write_bytes(b"tampered-tar-contents")
    res_mod_tar = _run_vex2(b3, mode="public-release")
    assert res_mod_tar.returncode == 1
    assert "Actual image.tar SHA-256" in res_mod_tar.stderr


def test_evaluate_github_approval_evidence_handles_merge_squash_rebase_and_rejects_bypasses() -> (
    None
):
    pr_head = "c" * 40
    merge_sha = "b" * 40
    approval_files = [
        {"filename": f"approvals/{TEST_TAG}/clearance.json"},
        {"filename": f"approvals/{TEST_TAG}/openvex.json"},
    ]

    def _run_eval(
        *,
        approval_commit: str = merge_sha,
        prs: list[dict[str, Any]] | None = None,
        reviews: list[dict[str, Any]] | None = None,
        files: list[dict[str, Any]] | None = None,
        commit_data: dict[str, Any] | None = None,
        source_author: str = "idsiaducki",
        dispatcher: str = "idsiaducki",
    ) -> dict[str, Any]:
        pr_list = (
            prs
            if prs is not None
            else [
                {
                    "number": 7,
                    "base": {"ref": "release-approvals"},
                    "merged_at": "2026-12-28T01:00:00Z",
                    "head": {"sha": pr_head},
                    "merge_commit_sha": merge_sha,
                    "user": {"login": "idsiaducki"},
                }
            ]
        )
        rev_list = (
            reviews
            if reviews is not None
            else [
                {
                    "user": {"login": "sec-reviewer"},
                    "state": "APPROVED",
                    "commit_id": pr_head,
                }
            ]
        )
        c_data = (
            commit_data
            if commit_data is not None
            else {
                "sha": approval_commit,
                "author": {"login": "idsiaducki"},
                "commit": {},
                "files": [],
            }
        )
        return _validator_mod.evaluate_github_approval_evidence(
            release_tag=TEST_TAG,
            approval_branch="release-approvals",
            approval_commit_sha=approval_commit,
            approval_branch_head=approval_commit,
            source_commit_author=source_author,
            release_dispatcher=dispatcher,
            approval_commit_data=c_data,
            prs_data=pr_list,
            pr_reviews_by_number={7: rev_list},
            pr_files_by_number={7: files if files is not None else approval_files},
        )

    # Positive: merge/squash commit AND rebase/ff commit pass
    ev_merge = _run_eval(approval_commit=merge_sha)
    assert ev_merge["verification_method"] == "github_pr_review"
    assert ev_merge["verified_reviewer"] == "sec-reviewer"
    ev_rebase = _run_eval(approval_commit=pr_head)
    assert ev_rebase["verified_reviewer"] == "sec-reviewer"

    # Negative: unmerged PR rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(
            prs=[
                {
                    "number": 7,
                    "base": {"ref": "release-approvals"},
                    "merged_at": None,
                    "head": {"sha": pr_head},
                    "merge_commit_sha": merge_sha,
                    "user": {"login": "idsiaducki"},
                }
            ]
        )

    # Negative: PR targeting another branch rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(
            prs=[
                {
                    "number": 7,
                    "base": {"ref": "main"},
                    "merged_at": "2026-12-28T01:00:00Z",
                    "head": {"sha": pr_head},
                    "merge_commit_sha": merge_sha,
                    "user": {"login": "idsiaducki"},
                }
            ]
        )

    # Negative: PR missing openvex.json rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(files=[{"filename": f"approvals/{TEST_TAG}/clearance.json"}])

    # Negative: approval for another release tag rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(
            files=[
                {"filename": "approvals/v0.9.0/clearance.json"},
                {"filename": "approvals/v0.9.0/openvex.json"},
            ]
        )

    # Negative: stale APPROVED review (commit_id != pr_head) rejected (post-approval commit mod)
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(
            reviews=[
                {"user": {"login": "sec-reviewer"}, "state": "APPROVED", "commit_id": "d" * 40}
            ]
        )

    # Negative: review superseded by CHANGES_REQUESTED rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(
            reviews=[
                {"user": {"login": "sec-reviewer"}, "state": "APPROVED", "commit_id": pr_head},
                {
                    "user": {"login": "sec-reviewer"},
                    "state": "CHANGES_REQUESTED",
                    "commit_id": pr_head,
                },
            ]
        )

    # Negative: DISMISSED review rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(
            reviews=[
                {"user": {"login": "sec-reviewer"}, "state": "APPROVED", "commit_id": pr_head},
                {"user": {"login": "sec-reviewer"}, "state": "DISMISSED", "commit_id": pr_head},
            ]
        )

    # Negative: self-approval by source author rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(source_author="sec-reviewer")

    # Negative: self-approval by release dispatcher rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(dispatcher="sec-reviewer")

    # Negative: mismatched approval commit not linked to PR rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(approval_commit="e" * 40)

    # Signed-commit fallback: valid independent signed commit passes
    signed_commit = {
        "sha": merge_sha,
        "author": {"login": "sec-reviewer"},
        "committer": {"login": "sec-reviewer"},
        "commit": {
            "verification": {"verified": True},
            "author": {"email": "sec@example.org"},
            "committer": {"email": "sec@example.org"},
        },
        "files": approval_files,
    }
    ev_signed = _run_eval(prs=[], commit_data=signed_commit)
    assert ev_signed["verification_method"] == "github_verified_signed_commit"
    assert ev_signed["verified_reviewer"] == "sec-reviewer"

    # Negative: invalid signature rejected
    bad_sig = copy.deepcopy(signed_commit)
    bad_sig["commit"]["verification"]["verified"] = False
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(prs=[], commit_data=bad_sig)

    # Negative: mismatched Git author/committer attribution rejected
    bad_attr = copy.deepcopy(signed_commit)
    bad_attr["committer"]["login"] = "other-user"
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(prs=[], commit_data=bad_attr)

    # Negative: self-signed approval by source author or dispatcher rejected
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(prs=[], commit_data=signed_commit, source_author="sec-reviewer")
    with pytest.raises(_validator_mod.VexValidationError):
        _run_eval(prs=[], commit_data=signed_commit, dispatcher="sec-reviewer")


def test_maintainer_approved_mode_explicit_risk_acceptance_and_strict_separation(
    tmp_path: Path,
) -> None:
    """Maintainer-approved mode works only with explicit risk acceptance and verified commit,
    and can NEVER masquerade as independent review."""
    bundle = _make_bound_distroless_bundle(
        tmp_path,
        approval_state="MAINTAINER_RISK_ACCEPTED_RELEASE",
        granted=True,
        reviewer_identity=None,
        decision=None,
        decision_date=None,
        granted_date="2026-12-28",
        granted_by_role="project maintainer",
    )
    clearance = json.loads(bundle["clearance"].read_text(encoding="utf-8"))
    clearance["independent_review"]["required"] = False
    clearance["maintainer_approval"] = {
        "approved": True,
        "maintainer_identity": "idsiaducki",
        "approved_date": "2026-12-28",
        "explicit_risk_acceptance": True,
        "risk_acceptance_statement": (
            "Maintainer explicitly accepts bounded risk for CVE-2026-146838 through 2027-01-27."
        ),
    }
    bundle["clearance"].write_text(json.dumps(clearance, indent=2) + "\n", encoding="utf-8")

    # Verified maintainer commit evidence from GitHub API
    commit_sha = "a" * 40
    maint_commit = {
        "sha": commit_sha,
        "author": {"login": "idsiaducki"},
        "commit": {"verification": {"verified": True}},
        "files": [
            {"filename": f"approvals/{TEST_TAG}/clearance.json"},
            {"filename": f"approvals/{TEST_TAG}/openvex.json"},
        ],
    }
    ev = _validator_mod.evaluate_github_maintainer_approval_evidence(
        release_tag=TEST_TAG,
        approval_branch="release-approvals",
        approval_commit_sha=commit_sha,
        approval_branch_head=commit_sha,
        release_dispatcher="idsiaducki",
        approval_commit_data=maint_commit,
    )
    assert ev["verification_method"] == "github_verified_maintainer_commit"
    assert ev["independent_review_performed"] is False
    bundle["evidence"].write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")

    # 1. Passes in maintainer-approved mode with transparent output
    cmd_maint = [
        sys.executable,
        str(VALIDATOR),
        "--vex",
        str(bundle["vex"]),
        "--trivy",
        str(bundle["trivy"]),
        "--sbom",
        str(bundle["sbom"]),
        "--provenance",
        str(bundle["provenance"]),
        "--clearance",
        str(bundle["clearance"]),
        "--policy",
        str(bundle["policy"]),
        "--mode",
        "public-release",
        "--approval-mode",
        "maintainer-approved",
        "--expected-commit",
        TEST_COMMIT,
        "--expected-tag",
        TEST_TAG,
        "--expected-rc-run-id",
        TEST_RC_RUN_ID,
        "--rc-origin",
        str(bundle["rc_origin"]),
        "--rc-manifest",
        str(bundle["rc_manifest"]),
        "--image-tar",
        str(bundle["image_tar"]),
        "--approval-evidence",
        str(bundle["evidence"]),
        "--today",
        "2026-12-28",
    ]
    res_ok = subprocess.run(cmd_maint, capture_output=True, text=True, check=False)
    assert res_ok.returncode == 0, res_ok.stderr
    assert "APPROVAL_MODE=maintainer-approved" in res_ok.stdout
    assert "INDEPENDENT_REVIEW=NOT_PERFORMED_MAINTAINER_APPROVED" in res_ok.stdout
    assert "PUBLIC_RELEASE_GATE=PASS" in res_ok.stdout

    # 2. Same maintainer approval MUST FAIL CLOSED in independent-review mode
    cmd_ind = [c if c != "maintainer-approved" else "independent-review" for c in cmd_maint]
    res_ind = subprocess.run(cmd_ind, capture_output=True, text=True, check=False)
    assert res_ind.returncode == 1
    assert "PUBLIC_RELEASE_GATE=BLOCKED" in res_ind.stdout

    # 3. Unsigned maintainer commit fails closed
    unsigned = copy.deepcopy(maint_commit)
    unsigned["commit"]["verification"]["verified"] = False
    with pytest.raises(_validator_mod.VexValidationError, match="GitHub-verified signature"):
        _validator_mod.evaluate_github_maintainer_approval_evidence(
            release_tag=TEST_TAG,
            approval_branch="release-approvals",
            approval_commit_sha=commit_sha,
            approval_branch_head=commit_sha,
            release_dispatcher="idsiaducki",
            approval_commit_data=unsigned,
        )

    # 4. Claiming independent_review.decision='approved' inside maintainer state fails closed
    bad_claim = copy.deepcopy(clearance)
    bad_claim["independent_review"]["decision"] = "approved"
    bundle["clearance"].write_text(json.dumps(bad_claim, indent=2) + "\n", encoding="utf-8")
    res_bad_claim = subprocess.run(cmd_maint, capture_output=True, text=True, check=False)
    assert res_bad_claim.returncode == 1
    assert "must never claim" in res_bad_claim.stderr
