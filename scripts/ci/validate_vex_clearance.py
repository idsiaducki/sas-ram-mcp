#!/usr/bin/env python3
"""Fail-closed OpenVEX and container clearance validator for SAS RAM MCP Server.

Supports two invocation profiles without modifying or suppressing raw Trivy output:

1. **Core OpenVEX mode (VEX-1)** — ``--vex --trivy --sbom --provenance``:
   Validates OpenVEX v0.2.0 schema, exact CVE set, fixed-version guard,
   SBOM PURL presence, and cross-artifact binding (ImageID, product URN,
   provenance commit SHA, and ``image.tar`` SHA-256).
   Reports ``PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED``.

2. **Clearance governance mode (VEX-2)** — adds ``--clearance --policy --mode``:
   Also validates SHA-256 bindings for every artifact, review window expiry
   (<= 30 days), approval state machine, affected-finding mitigation records,
   and active-CVE policy reconciliation.
   - ``--mode candidate``: passes only when all artifact bindings and review
     evidence are complete and valid.
   - ``--mode public-release``: fails closed unless
     ``approval_state == "PUBLIC_RELEASE_CLEARANCE_GRANTED"``,
     ``independent_review.decision == "approved"``, and
     ``public_release_clearance.granted is True``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_ID_RE = re.compile(r"^urn:sas-ram-mcp:openvex:[A-Za-z0-9._-]+:[1-9]\d*$")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
RUN_ID_RE = re.compile(r"^[1-9]\d*$")
APPROVED_REPOSITORY = "idsiaducki/sas-ram-mcp"
APPROVED_RC_WORKFLOW_PATH = ".github/workflows/prepare-release-candidate.yml"
ALLOWED_APPROVAL_METHODS = frozenset(
    {
        "github_pr_review",
        "github_verified_signed_commit",
        "github_verified_maintainer_commit",
    }
)
ALLOWED_APPROVAL_MODES = frozenset({"independent-review", "maintainer-approved"})
EFFECTIVE_REVIEW_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})

ALLOWED_STATUSES = frozenset({"not_affected", "affected"})
ALLOWED_NOT_AFFECTED_JUSTIFICATIONS = frozenset(
    {
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
    }
)
ALLOWED_APPROVAL_STATES = frozenset(
    {
        "DRAFT",
        "READY_FOR_INDEPENDENT_REVIEW",
        "INDEPENDENT_REVIEW_APPROVED",
        "PUBLIC_RELEASE_CLEARANCE_GRANTED",
        "MAINTAINER_RISK_ACCEPTED_RELEASE",
        "REJECTED",
    }
)

MAX_REVIEW_WINDOW_DAYS = 30


class VexValidationError(ValueError):
    """Raised when OpenVEX or clearance validation fails closed."""


@dataclass(frozen=True)
class TrivySummary:
    critical_cves: frozenset[str]
    high_cves: frozenset[str]
    fixable_high_cves: frozenset[str]
    high_rows: int
    image_id: str | None


@dataclass(frozen=True)
class VexStatementSummary:
    cve_id: str
    status: str
    justification: str | None
    product_ids: tuple[str, ...]
    product_sha256s: tuple[str, ...]
    subcomponent_purls: tuple[str, ...]


@dataclass(frozen=True)
class OpenVexSummary:
    document_id: str
    version: int
    statements: dict[str, VexStatementSummary]
    not_affected_count: int
    affected_count: int


@dataclass(frozen=True)
class ClearanceSummary:
    release: str
    approval_state: str
    review_date: dt.date
    expires: dt.date
    expiry_status: str
    independent_review_status: str
    reviewer_identity: str | None
    maintainer_identity: str | None
    public_clearance_granted: bool
    artifact_source_commit: str
    assessment_repository_commit: str
    image_id: str
    image_artifact_sha256: str
    rc_workflow_run_id: str | None
    rc_manifest_sha256: str | None


def load_json(path: Path) -> Any:
    """Read and parse a UTF-8 JSON file, failing closed on I/O or syntax errors."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VexValidationError(f"Unable to read/parse JSON file '{path}': {exc}") from exc


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase hex SHA-256 digest for a file."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise VexValidationError(f"Unable to hash file '{path}': {exc}") from exc


def _require_non_empty_str(obj: dict[str, Any], field: str, context: str) -> str:
    val = obj.get(field)
    if not isinstance(val, str) or not val.strip():
        raise VexValidationError(f"{context}: '{field}' must be a non-empty string.")
    return val.strip()


def _require_iso_date(obj: dict[str, Any], field: str, context: str) -> dt.date:
    val = _require_non_empty_str(obj, field, context)
    try:
        return dt.date.fromisoformat(val)
    except ValueError as exc:
        raise VexValidationError(
            f"{context}: '{field}' must be a valid ISO date YYYY-MM-DD (got {val!r})."
        ) from exc


def _require_rfc3339_utc(obj: dict[str, Any], field: str, context: str) -> str:
    val = _require_non_empty_str(obj, field, context)
    if not RFC3339_UTC_RE.match(val):
        raise VexValidationError(
            f"{context}: '{field}' must be a valid RFC3339 UTC timestamp ending in 'Z' "
            f"(got {val!r})."
        )
    try:
        parsed = dt.datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError as exc:
        raise VexValidationError(f"{context}: '{field}' invalid timestamp {val!r}: {exc}") from exc
    if parsed.tzinfo != dt.UTC:
        raise VexValidationError(f"{context}: '{field}' must be UTC (got {val!r}).")
    return val


def extract_trivy_findings(trivy_data: Any) -> TrivySummary:
    """Extract CRITICAL/HIGH CVE sets, fix signals, and ImageID from raw Trivy JSON."""
    if not isinstance(trivy_data, dict) or not isinstance(trivy_data.get("Results"), list):
        raise VexValidationError(
            "Malformed Trivy report: expected JSON object with 'Results' list."
        )

    metadata = trivy_data.get("Metadata")
    image_id: str | None = None
    if isinstance(metadata, dict) and isinstance(metadata.get("ImageID"), str):
        image_id = metadata["ImageID"].strip() or None

    critical_cves: set[str] = set()
    high_cves: set[str] = set()
    fixable_high_cves: set[str] = set()
    high_rows = 0

    for result in trivy_data["Results"]:
        if not isinstance(result, dict):
            continue
        vulns = result.get("Vulnerabilities")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            raise VexValidationError("Malformed Trivy report: 'Vulnerabilities' must be a list.")
        for vuln in vulns:
            if not isinstance(vuln, dict):
                raise VexValidationError("Malformed Trivy vulnerability entry.")
            vid = vuln.get("VulnerabilityID")
            if not isinstance(vid, str) or not vid.strip():
                raise VexValidationError(
                    "Malformed Trivy vulnerability entry missing VulnerabilityID."
                )
            sev = str(vuln.get("Severity", "")).upper()
            if sev == "CRITICAL":
                critical_cves.add(vid)
            elif sev == "HIGH":
                high_rows += 1
                high_cves.add(vid)
                fixed_ver = vuln.get("FixedVersion")
                status = str(vuln.get("Status") or "").strip().lower()
                if (isinstance(fixed_ver, str) and fixed_ver.strip()) or status == "fixed":
                    fixable_high_cves.add(vid)

    return TrivySummary(
        critical_cves=frozenset(critical_cves),
        high_cves=frozenset(high_cves),
        fixable_high_cves=frozenset(fixable_high_cves),
        high_rows=high_rows,
        image_id=image_id,
    )


def extract_sbom_purls(sbom_data: Any) -> tuple[set[str], str | None]:
    """Extract verbatim component PURLs and Trivy ImageID property from CycloneDX JSON."""
    if not isinstance(sbom_data, dict) or not isinstance(sbom_data.get("components"), list):
        raise VexValidationError(
            "Malformed CycloneDX SBOM: expected JSON object with 'components' list."
        )

    purls: set[str] = set()
    for comp in sbom_data["components"]:
        if isinstance(comp, dict):
            purl = comp.get("purl")
            if isinstance(purl, str) and purl.strip():
                purls.add(purl.strip())

    image_id: str | None = None
    metadata = sbom_data.get("metadata")
    if isinstance(metadata, dict):
        comp = metadata.get("component")
        if isinstance(comp, dict) and isinstance(comp.get("properties"), list):
            for prop in comp["properties"]:
                if (
                    isinstance(prop, dict)
                    and prop.get("name") == "aquasecurity:trivy:ImageID"
                    and isinstance(prop.get("value"), str)
                    and prop["value"].strip()
                ):
                    image_id = prop["value"].strip()
                    break

    return purls, image_id


def validate_openvex_document(vex_data: Any) -> OpenVexSummary:
    """Strictly validate OpenVEX v0.2.0 schema, statuses, and justifications."""
    if not isinstance(vex_data, dict):
        raise VexValidationError("OpenVEX document root must be a JSON object.")

    if vex_data.get("@context") != OPENVEX_CONTEXT:
        raise VexValidationError(
            f"OpenVEX '@context' must equal '{OPENVEX_CONTEXT}' (got {vex_data.get('@context')!r})."
        )

    doc_id = _require_non_empty_str(vex_data, "@id", "OpenVEX root")
    if not OPENVEX_ID_RE.match(doc_id):
        raise VexValidationError(f"OpenVEX '@id' does not match expected URN pattern: {doc_id!r}")

    _require_non_empty_str(vex_data, "author", "OpenVEX root")
    _require_non_empty_str(vex_data, "role", "OpenVEX root")
    _require_rfc3339_utc(vex_data, "timestamp", "OpenVEX root")
    _require_rfc3339_utc(vex_data, "last_updated", "OpenVEX root")

    version = vex_data.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise VexValidationError(f"OpenVEX 'version' must be a positive integer (got {version!r}).")

    raw_statements = vex_data.get("statements")
    if not isinstance(raw_statements, list) or not raw_statements:
        raise VexValidationError("OpenVEX 'statements' must be a non-empty list.")

    statements: dict[str, VexStatementSummary] = {}
    not_affected_count = 0
    affected_count = 0

    for idx, stmt in enumerate(raw_statements):
        ctx = f"statement[{idx}]"
        if not isinstance(stmt, dict):
            raise VexValidationError(f"{ctx}: must be a JSON object.")

        vuln = stmt.get("vulnerability")
        if not isinstance(vuln, dict):
            raise VexValidationError(f"{ctx}: 'vulnerability' must be a JSON object.")
        cve_id = _require_non_empty_str(vuln, "name", f"{ctx}.vulnerability")
        if not CVE_ID_RE.match(cve_id):
            raise VexValidationError(f"{ctx}: invalid CVE identifier {cve_id!r}.")
        if cve_id in statements:
            raise VexValidationError(f"{ctx}: duplicate OpenVEX statement for {cve_id}.")

        _require_rfc3339_utc(stmt, "timestamp", f"{ctx} ({cve_id})")

        status = _require_non_empty_str(stmt, "status", f"{ctx} ({cve_id})")
        if status not in ALLOWED_STATUSES:
            raise VexValidationError(
                f"{ctx} ({cve_id}): unsupported status {status!r}; "
                f"allowed: {sorted(ALLOWED_STATUSES)}."
            )

        justification: str | None = None
        if status == "not_affected":
            not_affected_count += 1
            justification = _require_non_empty_str(stmt, "justification", f"{ctx} ({cve_id})")
            if justification not in ALLOWED_NOT_AFFECTED_JUSTIFICATIONS:
                raise VexValidationError(
                    f"{ctx} ({cve_id}): unsupported justification {justification!r}; "
                    f"allowed: {sorted(ALLOWED_NOT_AFFECTED_JUSTIFICATIONS)}."
                )
            _require_non_empty_str(stmt, "impact_statement", f"{ctx} ({cve_id})")
            _require_non_empty_str(stmt, "status_notes", f"{ctx} ({cve_id})")
        else:
            affected_count += 1
            if "justification" in stmt and stmt["justification"] is not None:
                raise VexValidationError(
                    f"{ctx} ({cve_id}): 'justification' is forbidden when status is 'affected'."
                )
            _require_non_empty_str(stmt, "status_notes", f"{ctx} ({cve_id})")
            _require_non_empty_str(stmt, "action_statement", f"{ctx} ({cve_id})")
            _require_rfc3339_utc(stmt, "action_statement_timestamp", f"{ctx} ({cve_id})")

        raw_products = stmt.get("products")
        if not isinstance(raw_products, list) or not raw_products:
            raise VexValidationError(f"{ctx} ({cve_id}): 'products' must be a non-empty list.")

        product_ids: list[str] = []
        product_sha256s: list[str] = []
        subcomponent_purls: list[str] = []
        for p_idx, prod in enumerate(raw_products):
            p_ctx = f"{ctx} ({cve_id}).products[{p_idx}]"
            if not isinstance(prod, dict):
                raise VexValidationError(f"{p_ctx}: must be a JSON object.")
            pid = _require_non_empty_str(prod, "@id", p_ctx)
            product_ids.append(pid)

            hashes = prod.get("hashes")
            if hashes is not None:
                if not isinstance(hashes, dict):
                    raise VexValidationError(f"{p_ctx}: 'hashes' must be a JSON object.")
                sha = hashes.get("sha-256")
                if sha is not None:
                    if not isinstance(sha, str) or not SHA256_HEX_RE.match(sha):
                        raise VexValidationError(
                            f"{p_ctx}: 'hashes.sha-256' must be a 64-char lowercase hex SHA-256."
                        )
                    product_sha256s.append(sha)

            subs = prod.get("subcomponents")
            if not isinstance(subs, list) or not subs:
                raise VexValidationError(f"{p_ctx}: 'subcomponents' must be a non-empty list.")
            for s_idx, sub in enumerate(subs):
                if not isinstance(sub, dict):
                    raise VexValidationError(f"{p_ctx}.subcomponents[{s_idx}]: must be an object.")
                purl = _require_non_empty_str(sub, "@id", f"{p_ctx}.subcomponents[{s_idx}]")
                subcomponent_purls.append(purl)

        statements[cve_id] = VexStatementSummary(
            cve_id=cve_id,
            status=status,
            justification=justification,
            product_ids=tuple(product_ids),
            product_sha256s=tuple(product_sha256s),
            subcomponent_purls=tuple(subcomponent_purls),
        )

    return OpenVexSummary(
        document_id=doc_id,
        version=version,
        statements=statements,
        not_affected_count=not_affected_count,
        affected_count=affected_count,
    )


def validate_vex_against_trivy(
    vex_summary: OpenVexSummary,
    trivy_summary: TrivySummary,
) -> None:
    """Enforce zero CRITICAL, exact HIGH CVE set equality, and fail-closed fixed-version guard."""
    if trivy_summary.critical_cves:
        raise VexValidationError(
            f"CRITICAL vulnerabilities present in Trivy scan: {sorted(trivy_summary.critical_cves)}"
        )

    if trivy_summary.fixable_high_cves:
        raise VexValidationError(
            "Fixed-version guard failed: Trivy reports a fixed version or status='fixed' for "
            f"HIGH CVE(s): {sorted(trivy_summary.fixable_high_cves)}"
        )

    vex_cves = frozenset(vex_summary.statements.keys())
    missing_from_vex = sorted(trivy_summary.high_cves - vex_cves)
    extra_in_vex = sorted(vex_cves - trivy_summary.high_cves)

    if missing_from_vex:
        raise VexValidationError(
            f"Trivy HIGH CVE(s) missing from OpenVEX document: {missing_from_vex}"
        )
    if extra_in_vex:
        raise VexValidationError(
            f"Extra OpenVEX CVE(s) not present in Trivy HIGH findings: {extra_in_vex}"
        )


def validate_vex_against_sbom(
    vex_summary: OpenVexSummary,
    sbom_purls: set[str],
) -> None:
    """Ensure every VEX subcomponent PURL exists verbatim in the CycloneDX SBOM."""
    for cve_id, stmt in sorted(vex_summary.statements.items()):
        for purl in stmt.subcomponent_purls:
            if purl not in sbom_purls:
                raise VexValidationError(
                    f"SBOM PURL validation failed for {cve_id}: subcomponent PURL not found "
                    f"verbatim in CycloneDX SBOM: {purl!r}"
                )


def validate_vex_artifact_binding(
    vex_summary: OpenVexSummary,
    trivy_summary: TrivySummary,
    sbom_image_id: str | None,
    provenance_data: Any,
    *,
    expected_source_commit: str | None = None,
    expected_image_id: str | None = None,
    expected_product_id: str | None = None,
    expected_image_tar_sha256: str | None = None,
    expected_rc_run_id: str | None = None,
) -> None:
    """Verify exact ImageID, product URN, provenance commit SHA, and image.tar artifact SHA-256."""
    if not trivy_summary.image_id or not IMAGE_ID_RE.match(trivy_summary.image_id):
        raise VexValidationError(
            f"Trivy Metadata.ImageID is missing or invalid: {trivy_summary.image_id!r}"
        )
    if not sbom_image_id or not IMAGE_ID_RE.match(sbom_image_id):
        raise VexValidationError(
            f"SBOM aquasecurity:trivy:ImageID is missing or invalid: {sbom_image_id!r}"
        )

    resolved_image_id = expected_image_id or trivy_summary.image_id
    if trivy_summary.image_id != resolved_image_id:
        raise VexValidationError(
            f"Trivy Metadata.ImageID mismatch: expected {resolved_image_id!r}, "
            f"got {trivy_summary.image_id!r}"
        )
    if sbom_image_id != resolved_image_id:
        raise VexValidationError(
            f"SBOM aquasecurity:trivy:ImageID mismatch: expected {resolved_image_id!r}, "
            f"got {sbom_image_id!r}"
        )

    if not isinstance(provenance_data, dict):
        raise VexValidationError("Malformed provenance.json: expected JSON object.")

    build_def = provenance_data.get("buildDefinition")
    ext_params = build_def.get("externalParameters") if isinstance(build_def, dict) else None
    source_sha = ext_params.get("source_commit_sha") if isinstance(ext_params, dict) else None
    if not isinstance(source_sha, str) or not GIT_SHA_RE.match(source_sha):
        raise VexValidationError(f"Provenance source_commit_sha missing or invalid: {source_sha!r}")
    if expected_source_commit is not None and source_sha != expected_source_commit:
        raise VexValidationError(
            f"Provenance source_commit_sha mismatch: expected {expected_source_commit!r}, "
            f"got {source_sha!r}"
        )

    subject = provenance_data.get("subject")
    digest = subject.get("digest") if isinstance(subject, dict) else None
    prov_tar_sha = digest.get("sha256") if isinstance(digest, dict) else None
    if not isinstance(prov_tar_sha, str) or not SHA256_HEX_RE.match(prov_tar_sha):
        raise VexValidationError(
            f"Provenance subject.digest.sha256 missing or invalid: {prov_tar_sha!r}"
        )
    resolved_tar_sha = expected_image_tar_sha256 or prov_tar_sha
    if prov_tar_sha != resolved_tar_sha:
        raise VexValidationError(
            f"Provenance subject.digest.sha256 (image.tar artifact SHA-256) mismatch: "
            f"expected {resolved_tar_sha!r}, got {prov_tar_sha!r}"
        )

    if expected_rc_run_id is not None:
        run_details = provenance_data.get("runDetails")
        builder = run_details.get("builder") if isinstance(run_details, dict) else None
        builder_id = builder.get("id") if isinstance(builder, dict) else None
        expected_builder_id = f"github-actions:{expected_rc_run_id}"
        if builder_id != expected_builder_id:
            raise VexValidationError(
                f"Provenance runDetails.builder.id mismatch: expected {expected_builder_id!r}, "
                f"got {builder_id!r}"
            )

    product_id = expected_product_id or f"urn:sas-ram-mcp:oci-config:{resolved_image_id}"
    for cve_id, stmt in sorted(vex_summary.statements.items()):
        for pid in stmt.product_ids:
            if pid != product_id:
                raise VexValidationError(
                    f"OpenVEX product @id mismatch for {cve_id}: expected {product_id!r}, "
                    f"got {pid!r}"
                )
        if not stmt.product_sha256s:
            raise VexValidationError(
                f"OpenVEX product hashes.sha-256 missing for {cve_id}: "
                "artifact hash binding is required before clearance."
            )
        for sha in stmt.product_sha256s:
            if sha != resolved_tar_sha:
                raise VexValidationError(
                    f"OpenVEX product sha-256 (CI image.tar digest) mismatch for {cve_id}: "
                    f"expected {resolved_tar_sha!r}, got {sha!r}"
                )


def validate_clearance_metadata(
    clearance_data: Any,
    *,
    vex_path: Path,
    trivy_path: Path,
    sbom_path: Path,
    provenance_path: Path,
    eval_date: dt.date,
    vex_summary: OpenVexSummary | None = None,
    expected_commit: str | None = None,
    expected_tag: str | None = None,
    expected_rc_run_id: str | None = None,
) -> ClearanceSummary:
    """Validate clearance metadata schema, hashes, expiry window, mitigations, and state machine."""
    if not isinstance(clearance_data, dict):
        raise VexValidationError("Clearance metadata root must be a JSON object.")

    if clearance_data.get("schema_version") != 1:
        raise VexValidationError("Clearance 'schema_version' must equal 1.")
    release_tag = _require_non_empty_str(clearance_data, "release", "clearance")
    if not SEMVER_TAG_RE.match(release_tag):
        raise VexValidationError(
            f"Clearance 'release' must be a semantic version tag vX.Y.Z (got {release_tag!r})."
        )
    if expected_tag is not None and release_tag != expected_tag:
        raise VexValidationError(
            f"Clearance release tag mismatch: expected {expected_tag!r}, got {release_tag!r}"
        )

    approval_state = _require_non_empty_str(clearance_data, "approval_state", "clearance")
    if approval_state not in ALLOWED_APPROVAL_STATES:
        raise VexValidationError(
            f"Unsupported clearance approval_state {approval_state!r}; "
            f"allowed: {sorted(ALLOWED_APPROVAL_STATES)}."
        )

    # 1. Artifact binding & cryptographic file hashes
    binding = clearance_data.get("artifact_binding")
    if not isinstance(binding, dict):
        raise VexValidationError("Clearance 'artifact_binding' must be a JSON object.")

    artifact_commit = _require_non_empty_str(binding, "artifact_source_commit", "artifact_binding")
    if not GIT_SHA_RE.match(artifact_commit):
        raise VexValidationError(f"Invalid artifact_source_commit SHA: {artifact_commit!r}")
    if expected_commit is not None and artifact_commit != expected_commit:
        raise VexValidationError(
            f"Clearance artifact_source_commit mismatch: expected {expected_commit!r}, "
            f"got {artifact_commit!r}"
        )
    assessment_commit = _require_non_empty_str(
        binding, "assessment_repository_commit", "artifact_binding"
    )
    if not GIT_SHA_RE.match(assessment_commit):
        raise VexValidationError(f"Invalid assessment_repository_commit SHA: {assessment_commit!r}")

    image_id = _require_non_empty_str(binding, "image_id", "artifact_binding")
    if not IMAGE_ID_RE.match(image_id):
        raise VexValidationError(f"Invalid image_id in clearance metadata: {image_id!r}")
    image_tar_sha = _require_non_empty_str(binding, "image_artifact_sha256", "artifact_binding")
    if not SHA256_HEX_RE.match(image_tar_sha):
        raise VexValidationError("Invalid image_artifact_sha256 in clearance metadata.")

    raw_rc_run_id = binding.get("rc_workflow_run_id")
    rc_run_id: str | None = None
    if raw_rc_run_id is not None:
        if not isinstance(raw_rc_run_id, str) or not RUN_ID_RE.match(raw_rc_run_id.strip()):
            raise VexValidationError(
                f"Invalid artifact_binding.rc_workflow_run_id: {raw_rc_run_id!r}"
            )
        rc_run_id = raw_rc_run_id.strip()
    if expected_rc_run_id is not None:
        if rc_run_id is None:
            raise VexValidationError(
                "Clearance artifact_binding.rc_workflow_run_id is required when "
                "--expected-rc-run-id is enforced."
            )
        if rc_run_id != expected_rc_run_id:
            raise VexValidationError(
                f"Clearance rc_workflow_run_id mismatch: expected {expected_rc_run_id!r}, "
                f"got {rc_run_id!r}"
            )

    hash_checks = (
        ("vex_sha256", vex_path),
        ("sbom_sha256", sbom_path),
        ("trivy_sha256", trivy_path),
        ("provenance_sha256", provenance_path),
    )
    for field, path in hash_checks:
        expected_hash = _require_non_empty_str(binding, field, "artifact_binding")
        if not SHA256_HEX_RE.match(expected_hash):
            raise VexValidationError(f"Invalid SHA-256 format in artifact_binding.{field}.")
        actual_hash = compute_file_sha256(path)
        if actual_hash != expected_hash:
            raise VexValidationError(
                f"Clearance {field} mismatch for '{path}': "
                f"expected {expected_hash}, got {actual_hash}."
            )

    # 2. Review window & expiry
    window = clearance_data.get("review_window")
    if not isinstance(window, dict):
        raise VexValidationError("Clearance 'review_window' must be a JSON object.")
    review_date = _require_iso_date(window, "review_date", "review_window")
    expires = _require_iso_date(window, "expires", "review_window")
    max_window = window.get("max_window_days")
    if (
        isinstance(max_window, bool)
        or not isinstance(max_window, int)
        or not (1 <= max_window <= MAX_REVIEW_WINDOW_DAYS)
    ):
        raise VexValidationError(
            f"review_window.max_window_days must be an int between 1 and {MAX_REVIEW_WINDOW_DAYS}."
        )
    if expires < review_date:
        raise VexValidationError("review_window.expires cannot be earlier than review_date.")
    if (expires - review_date).days > max_window:
        raise VexValidationError(
            f"review_window duration ({(expires - review_date).days} days) exceeds "
            f"max_window_days ({max_window})."
        )
    if eval_date > expires:
        raise VexValidationError(
            f"EXPIRED_CLEARANCE: review window expired on {expires.isoformat()} "
            f"(today={eval_date.isoformat()})."
        )
    expiry_status = "VALID_FINAL_DAY_WARNING" if eval_date == expires else "VALID"

    # 3. Affected finding mitigation guard (every OpenVEX 'affected' CVE must have a record)
    affected_cves = (
        sorted(cid for cid, st in vex_summary.statements.items() if st.status == "affected")
        if vex_summary is not None
        else []
    )
    mitigations = clearance_data.get("affected_findings_mitigation")
    if affected_cves:
        if not isinstance(mitigations, list) or not mitigations:
            raise VexValidationError(
                "Clearance 'affected_findings_mitigation' must be a non-empty list "
                f"covering affected CVE(s): {affected_cves}."
            )
        by_cve = {
            m.get("cve"): m
            for m in mitigations
            if isinstance(m, dict) and isinstance(m.get("cve"), str)
        }
        for cid in affected_cves:
            entry = by_cve.get(cid)
            if entry is None:
                raise VexValidationError(
                    f"Clearance 'affected_findings_mitigation' missing required entry for {cid}."
                )
            if entry.get("status") != "affected":
                raise VexValidationError(
                    f"Clearance mitigation entry for {cid} must have status 'affected'."
                )
            if entry.get("risk_acceptance_required") is not True:
                raise VexValidationError(
                    f"Clearance mitigation entry for {cid} must set "
                    "'risk_acceptance_required' to true."
                )
            _require_non_empty_str(entry, "impact_statement", f"mitigation[{cid}]")
            _require_non_empty_str(entry, "remediation_action", f"mitigation[{cid}]")
            mit_list = entry.get("mitigations")
            if not isinstance(mit_list, list) or not mit_list:
                raise VexValidationError(f"mitigation[{cid}].mitigations must be a non-empty list.")

    # 4. Approval state machine consistency
    ind = clearance_data.get("independent_review")
    pub = clearance_data.get("public_release_clearance")
    if not isinstance(ind, dict) or not isinstance(pub, dict):
        raise VexValidationError(
            "Clearance 'independent_review' and 'public_release_clearance' must be JSON objects."
        )

    ind_required = ind.get("required")
    ind_decision = ind.get("decision")
    ind_date = ind.get("decision_date")
    pub_granted = pub.get("granted")
    pub_date = pub.get("granted_date")
    pub_role = pub.get("granted_by_role")

    if not isinstance(pub_granted, bool):
        raise VexValidationError("public_release_clearance.granted must be a boolean.")

    if approval_state == "DRAFT":
        if pub_granted:
            raise VexValidationError(
                "DRAFT state cannot have public_release_clearance.granted=true."
            )
        ind_status = "PENDING"
    elif approval_state == "READY_FOR_INDEPENDENT_REVIEW":
        if ind_required is not True:
            raise VexValidationError(
                "READY_FOR_INDEPENDENT_REVIEW requires independent_review.required=true."
            )
        if ind_decision is not None:
            raise VexValidationError(
                "READY_FOR_INDEPENDENT_REVIEW requires independent_review.decision=null."
            )
        if pub_granted:
            raise VexValidationError(
                "READY_FOR_INDEPENDENT_REVIEW cannot have public_release_clearance.granted=true."
            )
        ind_status = "REQUIRED"
    elif approval_state == "INDEPENDENT_REVIEW_APPROVED":
        if ind_decision != "approved":
            raise VexValidationError(
                "INDEPENDENT_REVIEW_APPROVED requires independent_review.decision='approved'."
            )
        _require_iso_date(ind, "decision_date", "independent_review")
        if pub_granted:
            raise VexValidationError(
                "INDEPENDENT_REVIEW_APPROVED cannot have public_release_clearance.granted=true."
            )
        ind_status = "APPROVED"
    elif approval_state == "PUBLIC_RELEASE_CLEARANCE_GRANTED":
        if ind_decision != "approved":
            raise VexValidationError(
                "PUBLIC_RELEASE_CLEARANCE_GRANTED requires independent_review.decision='approved'."
            )
        _require_iso_date(ind, "decision_date", "independent_review")
        _require_non_empty_str(ind, "reviewer_identity", "independent_review")
        if not pub_granted:
            raise VexValidationError(
                "PUBLIC_RELEASE_CLEARANCE_GRANTED requires public_release_clearance.granted=true."
            )
        if not isinstance(pub_date, str) or not pub_date.strip():
            raise VexValidationError(
                "PUBLIC_RELEASE_CLEARANCE_GRANTED requires non-null granted_date."
            )
        _require_iso_date(pub, "granted_date", "public_release_clearance")
        if not isinstance(pub_role, str) or not pub_role.strip():
            raise VexValidationError(
                "PUBLIC_RELEASE_CLEARANCE_GRANTED requires non-null granted_by_role."
            )
        ind_status = "APPROVED"
    elif approval_state == "MAINTAINER_RISK_ACCEPTED_RELEASE":
        if ind_decision == "approved":
            raise VexValidationError(
                "MAINTAINER_RISK_ACCEPTED_RELEASE must never claim "
                "independent_review.decision='approved'."
            )
        maint = clearance_data.get("maintainer_approval")
        if not isinstance(maint, dict):
            raise VexValidationError(
                "MAINTAINER_RISK_ACCEPTED_RELEASE requires 'maintainer_approval' object."
            )
        if maint.get("approved") is not True:
            raise VexValidationError(
                "MAINTAINER_RISK_ACCEPTED_RELEASE requires maintainer_approval.approved=true."
            )
        _require_non_empty_str(maint, "maintainer_identity", "maintainer_approval")
        _require_iso_date(maint, "approved_date", "maintainer_approval")
        if maint.get("explicit_risk_acceptance") is not True:
            raise VexValidationError(
                "MAINTAINER_RISK_ACCEPTED_RELEASE requires "
                "maintainer_approval.explicit_risk_acceptance=true."
            )
        _require_non_empty_str(maint, "risk_acceptance_statement", "maintainer_approval")
        if not pub_granted:
            raise VexValidationError(
                "MAINTAINER_RISK_ACCEPTED_RELEASE requires public_release_clearance.granted=true."
            )
        _require_iso_date(pub, "granted_date", "public_release_clearance")
        _require_non_empty_str(pub, "granted_by_role", "public_release_clearance")
        ind_status = "NOT_PERFORMED_MAINTAINER_APPROVED"
    else:  # REJECTED
        if pub_granted:
            raise VexValidationError(
                "REJECTED state cannot have public_release_clearance.granted=true."
            )
        ind_status = "REJECTED"

    if ind_date is not None and approval_state in {"DRAFT", "READY_FOR_INDEPENDENT_REVIEW"}:
        raise VexValidationError(
            f"{approval_state} cannot have a non-null independent_review.decision_date."
        )

    raw_manifest_sha = binding.get("rc_manifest_sha256")
    rc_manifest_sha: str | None = None
    if raw_manifest_sha is not None:
        if not isinstance(raw_manifest_sha, str) or not SHA256_HEX_RE.match(
            raw_manifest_sha.strip()
        ):
            raise VexValidationError(
                f"Invalid artifact_binding.rc_manifest_sha256: {raw_manifest_sha!r}"
            )
        rc_manifest_sha = raw_manifest_sha.strip()

    raw_rev_id = ind.get("reviewer_identity")
    reviewer_identity = (
        raw_rev_id.strip() if isinstance(raw_rev_id, str) and raw_rev_id.strip() else None
    )
    maint_obj = clearance_data.get("maintainer_approval")
    raw_maint_id = maint_obj.get("maintainer_identity") if isinstance(maint_obj, dict) else None
    maintainer_identity = (
        raw_maint_id.strip() if isinstance(raw_maint_id, str) and raw_maint_id.strip() else None
    )
    return ClearanceSummary(
        release=release_tag,
        approval_state=approval_state,
        review_date=review_date,
        expires=expires,
        expiry_status=expiry_status,
        independent_review_status=ind_status,
        reviewer_identity=reviewer_identity,
        maintainer_identity=maintainer_identity,
        public_clearance_granted=pub_granted,
        artifact_source_commit=artifact_commit,
        assessment_repository_commit=assessment_commit,
        image_id=image_id,
        image_artifact_sha256=image_tar_sha,
        rc_workflow_run_id=rc_run_id,
        rc_manifest_sha256=rc_manifest_sha,
    )


def verify_rc_run_origin(
    run_api_data: Any,
    *,
    expected_repo: str = APPROVED_REPOSITORY,
    expected_commit: str,
    expected_tag: str,
    expected_rc_run_id: str,
) -> dict[str, Any]:
    """Verify GitHub Actions API run metadata for the originating RC build (fail closed)."""
    if not isinstance(run_api_data, dict):
        raise VexValidationError("RC origin GitHub API response must be a JSON object.")
    if not SEMVER_TAG_RE.match(expected_tag):
        raise VexValidationError(f"Expected release tag must be semver vX.Y.Z: {expected_tag!r}")

    run_id = str(run_api_data.get("id", "")).strip()
    if run_id != expected_rc_run_id:
        raise VexValidationError(
            f"RC run ID mismatch: expected {expected_rc_run_id!r}, got {run_id!r}."
        )

    repo = run_api_data.get("repository")
    if not isinstance(repo, dict):
        raise VexValidationError("RC run metadata missing 'repository' object.")
    repo_full = str(repo.get("full_name") or "").strip()
    if repo_full != expected_repo:
        raise VexValidationError(
            f"RC run repository mismatch: expected {expected_repo!r}, got {repo_full!r}."
        )
    if repo.get("fork") is not False:
        raise VexValidationError("RC run from a forked repository is forbidden.")

    head_repo = run_api_data.get("head_repository")
    if isinstance(head_repo, dict):
        head_repo_full = str(head_repo.get("full_name") or "").strip()
        if head_repo_full != expected_repo or head_repo.get("fork") is not False:
            raise VexValidationError(
                f"RC run head_repository mismatch or fork rejected: {head_repo_full!r}."
            )

    wf_path = str(run_api_data.get("path") or "").strip()
    if wf_path != APPROVED_RC_WORKFLOW_PATH:
        raise VexValidationError(
            f"RC run originated from unapproved workflow {wf_path!r}; "
            f"expected {APPROVED_RC_WORKFLOW_PATH!r}."
        )

    event = str(run_api_data.get("event") or "").strip()
    if event != "workflow_dispatch":
        raise VexValidationError(f"RC run event must be 'workflow_dispatch' (got {event!r}).")

    status = str(run_api_data.get("status") or "").strip()
    if status != "completed":
        raise VexValidationError(f"RC run is not completed (status={status!r}).")

    conclusion = str(run_api_data.get("conclusion") or "").strip()
    if conclusion != "success":
        raise VexValidationError(f"RC run did not succeed (conclusion={conclusion!r}).")

    head_sha = str(run_api_data.get("head_sha") or "").strip()
    if head_sha != expected_commit:
        raise VexValidationError(
            f"RC run head_sha mismatch: expected {expected_commit!r}, got {head_sha!r}."
        )

    head_branch = str(run_api_data.get("head_branch") or "").strip()
    if head_branch != expected_tag:
        raise VexValidationError(
            f"RC run head_branch mismatch: expected {expected_tag!r}, got {head_branch!r}."
        )

    return {
        "schema_version": 1,
        "verified": True,
        "repository": repo_full,
        "repository_is_fork": False,
        "workflow_path": wf_path,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "rc_workflow_run_id": run_id,
        "head_sha": head_sha,
        "head_branch": head_branch,
    }


def validate_rc_origin_evidence(
    origin_data: Any,
    clearance_summary: ClearanceSummary,
    *,
    expected_repo: str = APPROVED_REPOSITORY,
    expected_commit: str,
    expected_tag: str,
    expected_rc_run_id: str,
) -> None:
    """Validate independently verified GitHub Actions RC origin evidence."""
    if not isinstance(origin_data, dict):
        raise VexValidationError("RC origin evidence root must be a JSON object.")
    if origin_data.get("schema_version") != 1 or origin_data.get("verified") is not True:
        raise VexValidationError("RC origin evidence must have schema_version=1 and verified=true.")
    if origin_data.get("repository") != expected_repo:
        raise VexValidationError(
            f"RC origin repository mismatch: expected {expected_repo!r}, "
            f"got {origin_data.get('repository')!r}."
        )
    if origin_data.get("repository_is_fork") is not False:
        raise VexValidationError("RC origin repository cannot be a fork.")
    if origin_data.get("workflow_path") != APPROVED_RC_WORKFLOW_PATH:
        raise VexValidationError(
            f"RC origin workflow_path mismatch: {origin_data.get('workflow_path')!r}."
        )
    if origin_data.get("event") != "workflow_dispatch":
        raise VexValidationError(f"RC origin event mismatch: {origin_data.get('event')!r}.")
    if origin_data.get("status") != "completed" or origin_data.get("conclusion") != "success":
        raise VexValidationError(
            f"RC origin run not completed/success: status={origin_data.get('status')!r}, "
            f"conclusion={origin_data.get('conclusion')!r}."
        )
    if origin_data.get("head_sha") != expected_commit:
        raise VexValidationError(
            f"RC origin head_sha mismatch: expected {expected_commit!r}, "
            f"got {origin_data.get('head_sha')!r}."
        )
    if origin_data.get("head_branch") != expected_tag:
        raise VexValidationError(
            f"RC origin head_branch mismatch: expected {expected_tag!r}, "
            f"got {origin_data.get('head_branch')!r}."
        )
    if origin_data.get("rc_workflow_run_id") != expected_rc_run_id:
        raise VexValidationError(
            f"RC origin rc_workflow_run_id mismatch: expected {expected_rc_run_id!r}, "
            f"got {origin_data.get('rc_workflow_run_id')!r}."
        )
    if clearance_summary.rc_workflow_run_id != expected_rc_run_id:
        raise VexValidationError(
            "Clearance rc_workflow_run_id does not match verified RC origin run ID."
        )


def validate_rc_manifest(
    manifest_path: Path,
    clearance_summary: ClearanceSummary,
    *,
    sbom_path: Path,
    trivy_path: Path,
    provenance_path: Path,
    image_tar_path: Path | None = None,
    expected_repo: str = APPROVED_REPOSITORY,
    expected_commit: str,
    expected_tag: str,
    expected_rc_run_id: str,
    require_clearance_manifest_hash: bool = False,
) -> None:
    """Validate _build/rc-manifest.json against actual files, clearance, and RC origin."""
    manifest = load_json(manifest_path)
    if not isinstance(manifest, dict):
        raise VexValidationError("RC manifest root must be a JSON object.")
    if manifest.get("schema_version") != 1:
        raise VexValidationError("RC manifest 'schema_version' must equal 1.")

    if manifest.get("source_repository") != expected_repo:
        raise VexValidationError(
            f"RC manifest source_repository mismatch: expected {expected_repo!r}, "
            f"got {manifest.get('source_repository')!r}."
        )
    if manifest.get("source_commit_sha") != expected_commit:
        raise VexValidationError(
            f"RC manifest source_commit_sha mismatch: expected {expected_commit!r}, "
            f"got {manifest.get('source_commit_sha')!r}."
        )
    if manifest.get("release_tag") != expected_tag:
        raise VexValidationError(
            f"RC manifest release_tag mismatch: expected {expected_tag!r}, "
            f"got {manifest.get('release_tag')!r}."
        )
    if str(manifest.get("rc_workflow_run_id") or "") != expected_rc_run_id:
        raise VexValidationError(
            f"RC manifest rc_workflow_run_id mismatch: expected {expected_rc_run_id!r}, "
            f"got {manifest.get('rc_workflow_run_id')!r}."
        )
    if manifest.get("image_id") != clearance_summary.image_id:
        raise VexValidationError(
            f"RC manifest image_id mismatch: expected {clearance_summary.image_id!r}, "
            f"got {manifest.get('image_id')!r}."
        )

    for img_field in ("builder_image", "runtime_image"):
        val = _require_non_empty_str(manifest, img_field, "rc_manifest")
        if not re.search(r"@sha256:[0-9a-f]{64}$", val):
            raise VexValidationError(
                f"RC manifest '{img_field}' must be pinned by @sha256 digest (got {val!r})."
            )
    _require_non_empty_str(manifest, "cve_policy_decision", "rc_manifest")

    manifest_tar_sha = _require_non_empty_str(manifest, "image_artifact_sha256", "rc_manifest")
    if manifest_tar_sha != clearance_summary.image_artifact_sha256:
        raise VexValidationError(
            f"RC manifest image_artifact_sha256 mismatch: expected "
            f"{clearance_summary.image_artifact_sha256}, got {manifest_tar_sha}."
        )
    if image_tar_path is not None:
        actual_tar_sha = compute_file_sha256(image_tar_path)
        if actual_tar_sha != manifest_tar_sha:
            raise VexValidationError(
                f"Actual image.tar SHA-256 ({actual_tar_sha}) does not match RC manifest "
                f"({manifest_tar_sha})."
            )

    for field, path in (
        ("sbom_sha256", sbom_path),
        ("trivy_sha256", trivy_path),
        ("provenance_sha256", provenance_path),
    ):
        expected_sha = _require_non_empty_str(manifest, field, "rc_manifest")
        actual_sha = compute_file_sha256(path)
        if actual_sha != expected_sha:
            raise VexValidationError(
                f"RC manifest {field} mismatch for '{path}': "
                f"expected {expected_sha}, got {actual_sha}."
            )

    actual_manifest_sha = compute_file_sha256(manifest_path)
    if require_clearance_manifest_hash and clearance_summary.rc_manifest_sha256 is None:
        raise VexValidationError(
            "Clearance artifact_binding.rc_manifest_sha256 is required in public-release mode."
        )
    if (
        clearance_summary.rc_manifest_sha256 is not None
        and actual_manifest_sha != clearance_summary.rc_manifest_sha256
    ):
        raise VexValidationError(
            f"RC manifest SHA-256 mismatch against clearance binding: expected "
            f"{clearance_summary.rc_manifest_sha256}, got {actual_manifest_sha}."
        )


def evaluate_github_approval_evidence(
    *,
    release_tag: str,
    approval_branch: str,
    approval_commit_sha: str,
    approval_branch_head: str,
    source_commit_author: str,
    release_dispatcher: str,
    approval_commit_data: dict[str, Any],
    prs_data: list[dict[str, Any]],
    pr_reviews_by_number: dict[int, list[dict[str, Any]]],
    pr_files_by_number: dict[int, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Evaluate trusted GitHub PR or verified signed-commit approval evidence (fail closed)."""
    if approval_branch != "release-approvals":
        raise VexValidationError(f"Unsupported approval branch: {approval_branch!r}")
    if not GIT_SHA_RE.match(approval_commit_sha) or not GIT_SHA_RE.match(approval_branch_head):
        raise VexValidationError("Invalid approval commit or branch head SHA.")
    if not source_commit_author.strip():
        raise VexValidationError("Unverifiable frozen source commit author identity.")
    if not release_dispatcher.strip():
        raise VexValidationError("Unverifiable release workflow dispatcher identity.")

    expected_files = {
        f"approvals/{release_tag}/clearance.json",
        f"approvals/{release_tag}/openvex.json",
    }
    commit_author_login = ((approval_commit_data.get("author") or {}).get("login") or "").strip()

    # 1. Preferred: Merged GitHub PR review on release-approvals bound to exact head & files
    for pr in prs_data:
        if not isinstance(pr, dict):
            continue
        if (pr.get("base") or {}).get("ref") != approval_branch:
            continue
        if not pr.get("merged_at"):
            continue
        pr_head_sha = str((pr.get("head") or {}).get("sha") or "").strip()
        merge_commit_sha = str(pr.get("merge_commit_sha") or "").strip()
        if approval_commit_sha not in {merge_commit_sha, pr_head_sha}:
            continue
        pr_num = pr.get("number")
        if not isinstance(pr_num, int):
            continue
        pr_author = str((pr.get("user") or {}).get("login") or "").strip()
        if not pr_author:
            continue

        changed_files = sorted(
            {
                str(f.get("filename") or "").strip()
                for f in pr_files_by_number.get(pr_num, [])
                if isinstance(f, dict) and f.get("filename")
            }
        )
        if not expected_files.issubset(set(changed_files)):
            continue

        # Determine each reviewer's latest effective state chronologically
        latest_by_reviewer: dict[str, tuple[str, str]] = {}
        for rev in pr_reviews_by_number.get(pr_num, []):
            if not isinstance(rev, dict):
                continue
            state = str(rev.get("state") or "").strip().upper()
            if state not in EFFECTIVE_REVIEW_STATES:
                continue
            reviewer = str((rev.get("user") or {}).get("login") or "").strip()
            commit_id = str(rev.get("commit_id") or "").strip()
            if reviewer:
                latest_by_reviewer[reviewer] = (state, commit_id)

        excluded = {
            pr_author.lower(),
            source_commit_author.lower(),
            release_dispatcher.lower(),
        }
        if commit_author_login:
            excluded.add(commit_author_login.lower())

        for reviewer, (state, reviewed_commit) in latest_by_reviewer.items():
            if state != "APPROVED":
                continue
            if reviewed_commit != pr_head_sha:
                continue
            if reviewer.lower() in excluded:
                continue
            return {
                "schema_version": 1,
                "verification_method": "github_pr_review",
                "verified": True,
                "approval_branch": approval_branch,
                "approval_branch_head": approval_branch_head,
                "approval_commit_sha": approval_commit_sha,
                "pull_request_number": pr_num,
                "pr_merged": True,
                "pr_head_sha": pr_head_sha,
                "merge_commit_sha": merge_commit_sha or None,
                "reviewed_commit_sha": reviewed_commit,
                "submitter": pr_author,
                "source_commit_author": source_commit_author,
                "release_dispatcher": release_dispatcher,
                "verified_reviewer": reviewer,
                "approval_state": "APPROVED",
                "reviewed_files": changed_files,
            }

    # 2. Fallback: GitHub-verified signed commit on release-approvals by independent reviewer
    api_commit_sha = str(approval_commit_data.get("sha") or "").strip()
    commit_obj = approval_commit_data.get("commit") or {}
    verification = commit_obj.get("verification") or {}
    gh_committer = str((approval_commit_data.get("committer") or {}).get("login") or "").strip()
    git_author_email = str((commit_obj.get("author") or {}).get("email") or "").strip().lower()
    git_committer_email = (
        str((commit_obj.get("committer") or {}).get("email") or "").strip().lower()
    )
    commit_files = sorted(
        {
            str(f.get("filename") or "").strip()
            for f in (approval_commit_data.get("files") or [])
            if isinstance(f, dict) and f.get("filename")
        }
    )

    if (
        api_commit_sha == approval_commit_sha
        and verification.get("verified") is True
        and commit_author_login
        and gh_committer == commit_author_login
        and git_author_email
        and git_author_email == git_committer_email
        and expected_files.issubset(set(commit_files))
        and commit_author_login.lower()
        not in {source_commit_author.lower(), release_dispatcher.lower()}
    ):
        return {
            "schema_version": 1,
            "verification_method": "github_verified_signed_commit",
            "verified": True,
            "approval_branch": approval_branch,
            "approval_branch_head": approval_branch_head,
            "approval_commit_sha": approval_commit_sha,
            "submitter": source_commit_author,
            "source_commit_author": source_commit_author,
            "release_dispatcher": release_dispatcher,
            "verified_reviewer": commit_author_login,
            "signature_verified": True,
            "reviewed_files": commit_files,
        }

    raise VexValidationError(
        "No valid independent GitHub PR approval (merged, latest APPROVED on exact PR head) "
        "or GitHub-verified independent signed commit found for approval files."
    )


def evaluate_github_maintainer_approval_evidence(
    *,
    release_tag: str,
    approval_branch: str,
    approval_commit_sha: str,
    approval_branch_head: str,
    release_dispatcher: str,
    approval_commit_data: dict[str, Any],
) -> dict[str, Any]:
    """Verify explicit GitHub-authenticated maintainer commit on release-approvals."""
    if approval_branch != "release-approvals":
        raise VexValidationError(f"Unsupported approval branch: {approval_branch!r}")
    if not GIT_SHA_RE.match(approval_commit_sha) or not GIT_SHA_RE.match(approval_branch_head):
        raise VexValidationError("Invalid approval commit or branch head SHA.")
    if not release_dispatcher.strip():
        raise VexValidationError("Unverifiable release workflow dispatcher identity.")

    api_commit_sha = str(approval_commit_data.get("sha") or "").strip()
    if api_commit_sha != approval_commit_sha:
        raise VexValidationError(
            f"Approval commit SHA mismatch: expected {approval_commit_sha!r}, "
            f"got {api_commit_sha!r}."
        )
    commit_obj = approval_commit_data.get("commit") or {}
    verification = commit_obj.get("verification") or {}
    if verification.get("verified") is not True:
        raise VexValidationError(
            "Maintainer approval commit must have a GitHub-verified signature."
        )
    gh_author = str((approval_commit_data.get("author") or {}).get("login") or "").strip()
    if not gh_author:
        raise VexValidationError("Maintainer approval commit lacks verified GitHub author login.")
    if gh_author.lower() != release_dispatcher.strip().lower():
        raise VexValidationError(
            f"Maintainer identity mismatch: commit author ({gh_author!r}) != "
            f"release dispatcher ({release_dispatcher!r})."
        )

    expected_files = {
        f"approvals/{release_tag}/clearance.json",
        f"approvals/{release_tag}/openvex.json",
    }
    commit_files = sorted(
        {
            str(f.get("filename") or "").strip()
            for f in (approval_commit_data.get("files") or [])
            if isinstance(f, dict) and f.get("filename")
        }
    )
    if not expected_files.issubset(set(commit_files)):
        raise VexValidationError(
            f"Maintainer approval commit missing required approval files: "
            f"{sorted(expected_files - set(commit_files))}"
        )

    return {
        "schema_version": 1,
        "verification_method": "github_verified_maintainer_commit",
        "verified": True,
        "independent_review_performed": False,
        "approval_branch": approval_branch,
        "approval_branch_head": approval_branch_head,
        "approval_commit_sha": approval_commit_sha,
        "verified_maintainer": gh_author,
        "release_dispatcher": release_dispatcher.strip(),
        "signature_verified": True,
        "reviewed_files": commit_files,
    }


def validate_approval_evidence(
    evidence_data: Any,
    clearance_summary: ClearanceSummary,
    *,
    approval_mode: str = "independent-review",
) -> None:
    """Verify trusted GitHub PR/signed-commit independent review or verified maintainer commit."""
    if approval_mode not in ALLOWED_APPROVAL_MODES:
        raise VexValidationError(f"Unsupported approval_mode: {approval_mode!r}")
    if not isinstance(evidence_data, dict):
        raise VexValidationError("Approval evidence root must be a JSON object.")
    if evidence_data.get("schema_version") != 1:
        raise VexValidationError("Approval evidence 'schema_version' must equal 1.")
    method = _require_non_empty_str(evidence_data, "verification_method", "approval_evidence")
    if method not in ALLOWED_APPROVAL_METHODS:
        raise VexValidationError(
            f"Unsupported approval verification_method {method!r}; "
            f"allowed: {sorted(ALLOWED_APPROVAL_METHODS)}."
        )
    if evidence_data.get("verified") is not True:
        raise VexValidationError("Approval evidence must have 'verified': true.")
    branch = _require_non_empty_str(evidence_data, "approval_branch", "approval_evidence")
    if branch != "release-approvals":
        raise VexValidationError(
            f"Approval evidence must originate from 'release-approvals' branch (got {branch!r})."
        )
    commit_sha = _require_non_empty_str(evidence_data, "approval_commit_sha", "approval_evidence")
    if not GIT_SHA_RE.match(commit_sha):
        raise VexValidationError(f"Invalid approval_commit_sha: {commit_sha!r}")

    if approval_mode == "maintainer-approved":
        if method != "github_verified_maintainer_commit":
            raise VexValidationError(
                "Maintainer-approved mode requires verification_method="
                "'github_verified_maintainer_commit'."
            )
        if evidence_data.get("independent_review_performed") is not False:
            raise VexValidationError(
                "Maintainer approval evidence must explicitly set "
                "'independent_review_performed': false."
            )
        if evidence_data.get("signature_verified") is not True:
            raise VexValidationError(
                "Maintainer approval evidence requires signature_verified=true."
            )
        verified_maint = _require_non_empty_str(
            evidence_data, "verified_maintainer", "approval_evidence"
        )
        if (
            clearance_summary.maintainer_identity is None
            or verified_maint != clearance_summary.maintainer_identity
        ):
            raise VexValidationError(
                f"Maintainer identity mismatch: evidence ({verified_maint!r}) != "
                f"clearance maintainer_identity ({clearance_summary.maintainer_identity!r})."
            )
    else:
        if method == "github_verified_maintainer_commit":
            raise VexValidationError(
                "Maintainer approval evidence cannot satisfy independent-review mode."
            )
        verified_reviewer = _require_non_empty_str(
            evidence_data, "verified_reviewer", "approval_evidence"
        )
        submitter = _require_non_empty_str(evidence_data, "submitter", "approval_evidence")
        source_author = evidence_data.get("source_commit_author")
        dispatcher = evidence_data.get("release_dispatcher")
        disallowed = {submitter.lower()}
        if isinstance(source_author, str) and source_author.strip():
            disallowed.add(source_author.strip().lower())
        if isinstance(dispatcher, str) and dispatcher.strip():
            disallowed.add(dispatcher.strip().lower())
        if verified_reviewer.lower() in disallowed:
            raise VexValidationError(
                "Self-approval rejected: verified_reviewer must differ from submitter, "
                "source_commit_author, and release_dispatcher."
            )
        if (
            clearance_summary.reviewer_identity is None
            or verified_reviewer != clearance_summary.reviewer_identity
        ):
            raise VexValidationError(
                "Untrusted reviewer identity: approval evidence verified_reviewer "
                f"({verified_reviewer!r}) does not match clearance reviewer_identity "
                f"({clearance_summary.reviewer_identity!r})."
            )

        if method == "github_pr_review":
            if evidence_data.get("approval_state") != "APPROVED":
                raise VexValidationError(
                    "GitHub PR review approval evidence requires approval_state='APPROVED'."
                )
            if evidence_data.get("pr_merged") is not True:
                raise VexValidationError(
                    "GitHub PR review approval evidence requires pr_merged=true."
                )
            pr_head = _require_non_empty_str(evidence_data, "pr_head_sha", "approval_evidence")
            rev_commit = _require_non_empty_str(
                evidence_data, "reviewed_commit_sha", "approval_evidence"
            )
            if rev_commit != pr_head:
                raise VexValidationError(
                    f"Stale PR review rejected: reviewed_commit_sha ({rev_commit}) != "
                    f"pr_head_sha ({pr_head})."
                )
            merge_sha = evidence_data.get("merge_commit_sha")
            if commit_sha not in {pr_head, merge_sha}:
                raise VexValidationError(
                    f"Approval commit ({commit_sha}) is not linked to PR head ({pr_head}) "
                    f"or merge commit ({merge_sha})."
                )
        elif (
            method == "github_verified_signed_commit"
            and evidence_data.get("signature_verified") is not True
        ):
            raise VexValidationError(
                "Signed commit approval evidence requires signature_verified=true."
            )

    reviewed_files = evidence_data.get("reviewed_files")
    if not isinstance(reviewed_files, list) or not reviewed_files:
        raise VexValidationError("Approval evidence 'reviewed_files' must be a non-empty list.")
    expected_files = {
        f"approvals/{clearance_summary.release}/clearance.json",
        f"approvals/{clearance_summary.release}/openvex.json",
    }
    missing_files = sorted(expected_files - set(reviewed_files))
    if missing_files:
        raise VexValidationError(
            f"Approval evidence missing required reviewed approval file(s): {missing_files}"
        )


def validate_policy_reconciliation(
    policy_data: Any,
    vex_summary: OpenVexSummary,
    clearance_summary: ClearanceSummary,
    eval_date: dt.date,
) -> None:
    """Reconcile every active OpenVEX/Trivy CVE against non-expired policy reviewed_highs."""
    if not isinstance(policy_data, dict) or not isinstance(policy_data.get("reviewed_highs"), list):
        raise VexValidationError(
            "Malformed vulnerability policy: expected JSON object with 'reviewed_highs' list."
        )

    policy_expiry_by_cve: dict[str, dt.date] = {}
    for item in policy_data["reviewed_highs"]:
        if not isinstance(item, dict):
            raise VexValidationError("Malformed policy reviewed_highs entry.")
        cid = _require_non_empty_str(item, "id", "policy.reviewed_highs")
        pol_exp = _require_iso_date(item, "expires", f"policy.reviewed_highs[{cid}]")
        if cid in policy_expiry_by_cve:
            raise VexValidationError(f"Duplicate CVE ID in policy reviewed_highs: {cid}")
        policy_expiry_by_cve[cid] = pol_exp

    vex_cves = frozenset(vex_summary.statements.keys())
    missing_in_policy = sorted(vex_cves - frozenset(policy_expiry_by_cve.keys()))
    if missing_in_policy:
        raise VexValidationError(
            f"Policy reconciliation failed: active OpenVEX CVE(s) missing from "
            f"reviewed_highs: {missing_in_policy}"
        )

    for cid in sorted(vex_cves):
        pol_exp = policy_expiry_by_cve[cid]
        if eval_date > pol_exp:
            raise VexValidationError(
                f"Policy entry {cid} expired on {pol_exp.isoformat()} "
                f"(today={eval_date.isoformat()})."
            )
        if pol_exp < clearance_summary.expires:
            raise VexValidationError(
                f"Policy expiry for {cid} ({pol_exp.isoformat()}) is earlier than clearance "
                f"expiry ({clearance_summary.expires.isoformat()})."
            )


def validate_vex_bundle(
    vex_path: Path,
    trivy_path: Path,
    sbom_path: Path,
    provenance_path: Path,
    *,
    expected_source_commit: str | None = None,
    expected_image_id: str | None = None,
    expected_image_tar_sha256: str | None = None,
    expected_rc_run_id: str | None = None,
) -> tuple[OpenVexSummary, TrivySummary]:
    """Run all VEX-1 core validations fail-closed against the supplied artifact paths."""
    vex_data = load_json(vex_path)
    trivy_data = load_json(trivy_path)
    sbom_data = load_json(sbom_path)
    provenance_data = load_json(provenance_path)

    vex_summary = validate_openvex_document(vex_data)
    trivy_summary = extract_trivy_findings(trivy_data)
    sbom_purls, sbom_image_id = extract_sbom_purls(sbom_data)

    validate_vex_against_trivy(vex_summary, trivy_summary)
    validate_vex_against_sbom(vex_summary, sbom_purls)
    validate_vex_artifact_binding(
        vex_summary,
        trivy_summary,
        sbom_image_id,
        provenance_data,
        expected_source_commit=expected_source_commit,
        expected_image_id=expected_image_id,
        expected_image_tar_sha256=expected_image_tar_sha256,
        expected_rc_run_id=expected_rc_run_id,
    )

    return vex_summary, trivy_summary


def format_core_pass_output(vex_summary: OpenVexSummary, trivy_summary: TrivySummary) -> str:
    """Format deterministic VEX-1 core key=value output."""
    lines = [
        "VEX_VALIDATION=PASS",
        f"CRITICAL={len(trivy_summary.critical_cves)}",
        f"HIGH_UNIQUE={len(trivy_summary.high_cves)}",
        f"HIGH_ROWS={trivy_summary.high_rows}",
        f"NOT_AFFECTED={vex_summary.not_affected_count}",
        f"AFFECTED={vex_summary.affected_count}",
        "PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate OpenVEX v0.2.0 assessment and optional container clearance governance."
        )
    )
    parser.add_argument("--vex", type=Path, required=True, help="Path to OpenVEX JSON document.")
    parser.add_argument("--trivy", type=Path, required=True, help="Path to raw Trivy JSON report.")
    parser.add_argument("--sbom", type=Path, required=True, help="Path to CycloneDX SBOM JSON.")
    parser.add_argument(
        "--provenance", type=Path, required=True, help="Path to provenance metadata JSON."
    )
    parser.add_argument(
        "--clearance", type=Path, default=None, help="Optional clearance metadata JSON (VEX-2)."
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Container vulnerability policy JSON (required with --clearance).",
    )
    parser.add_argument(
        "--mode",
        choices=("candidate", "public-release"),
        default=None,
        help="Clearance validation mode (required with --clearance).",
    )
    parser.add_argument(
        "--expected-commit",
        default=None,
        help="Optional 40-char Git commit SHA to enforce against clearance and provenance.",
    )
    parser.add_argument(
        "--expected-tag",
        default=None,
        help="Optional semantic version tag (vX.Y.Z) to enforce against clearance.release.",
    )
    parser.add_argument(
        "--expected-rc-run-id",
        default=None,
        help="Optional positive integer RC workflow run ID to enforce across clearance/provenance.",
    )
    parser.add_argument(
        "--approval-evidence",
        type=Path,
        default=None,
        help="Trusted GitHub PR review or signed-commit JSON (required in public-release mode).",
    )
    parser.add_argument(
        "--rc-origin",
        type=Path,
        default=None,
        help="Verified GitHub Actions RC run origin JSON (required in public-release mode).",
    )
    parser.add_argument(
        "--rc-manifest",
        type=Path,
        default=None,
        help="Path to _build/rc-manifest.json (required in public-release mode).",
    )
    parser.add_argument(
        "--image-tar",
        type=Path,
        default=None,
        help="Optional path to _build/image.tar for direct SHA-256 verification.",
    )
    parser.add_argument(
        "--expected-repo",
        default=APPROVED_REPOSITORY,
        help=f"Expected GitHub repository full name (default: {APPROVED_REPOSITORY}).",
    )
    parser.add_argument(
        "--approval-mode",
        choices=("independent-review", "maintainer-approved"),
        default="independent-review",
        help="Approval governance mode (default: independent-review).",
    )
    parser.add_argument(
        "--today",
        default=None,
        help="Optional ISO date (YYYY-MM-DD) override for deterministic expiry checks.",
    )
    args = parser.parse_args(argv)

    if args.expected_commit is not None and not GIT_SHA_RE.match(args.expected_commit):
        print(f"ERROR: Invalid --expected-commit SHA: {args.expected_commit!r}", file=sys.stderr)
        return 2
    if args.expected_tag is not None and not SEMVER_TAG_RE.match(args.expected_tag):
        print(f"ERROR: Invalid --expected-tag semver: {args.expected_tag!r}", file=sys.stderr)
        return 2
    if args.expected_rc_run_id is not None and not RUN_ID_RE.match(args.expected_rc_run_id):
        print(
            f"ERROR: Invalid --expected-rc-run-id: {args.expected_rc_run_id!r}",
            file=sys.stderr,
        )
        return 2

    # VEX-1 core mode (no --clearance provided)
    if args.clearance is None:
        if args.mode is not None or args.policy is not None:
            print(
                "ERROR: --policy and --mode require --clearance.",
                file=sys.stderr,
            )
            return 2
        try:
            vex_summary, trivy_summary = validate_vex_bundle(
                args.vex,
                args.trivy,
                args.sbom,
                args.provenance,
                expected_source_commit=args.expected_commit,
            )
        except VexValidationError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            print("VEX_VALIDATION=FAIL")
            print("PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED")
            return 1
        print(format_core_pass_output(vex_summary, trivy_summary))
        return 0

    # VEX-2 clearance mode
    if args.policy is None or args.mode is None:
        print("ERROR: --clearance requires both --policy and --mode.", file=sys.stderr)
        return 2

    if args.today is not None:
        try:
            eval_date = dt.date.fromisoformat(args.today)
        except ValueError:
            print(f"ERROR: Invalid --today ISO date: {args.today!r}", file=sys.stderr)
            return 2
    else:
        eval_date = dt.datetime.now(dt.UTC).date()

    try:
        vex_data = load_json(args.vex)
        vex_summary = validate_openvex_document(vex_data)
        clearance_data = load_json(args.clearance)
        clearance_summary = validate_clearance_metadata(
            clearance_data,
            vex_path=args.vex,
            trivy_path=args.trivy,
            sbom_path=args.sbom,
            provenance_path=args.provenance,
            eval_date=eval_date,
            vex_summary=vex_summary,
            expected_commit=args.expected_commit,
            expected_tag=args.expected_tag,
            expected_rc_run_id=args.expected_rc_run_id,
        )
        vex_summary, trivy_summary = validate_vex_bundle(
            args.vex,
            args.trivy,
            args.sbom,
            args.provenance,
            expected_source_commit=clearance_summary.artifact_source_commit,
            expected_image_id=clearance_summary.image_id,
            expected_image_tar_sha256=clearance_summary.image_artifact_sha256,
            expected_rc_run_id=args.expected_rc_run_id or clearance_summary.rc_workflow_run_id,
        )
        policy_data = load_json(args.policy)
        validate_policy_reconciliation(policy_data, vex_summary, clearance_summary, eval_date)
        expected_granted_state = (
            "MAINTAINER_RISK_ACCEPTED_RELEASE"
            if args.approval_mode == "maintainer-approved"
            else "PUBLIC_RELEASE_CLEARANCE_GRANTED"
        )
        if args.mode == "public-release":
            if (
                clearance_summary.approval_state == expected_granted_state
                and clearance_summary.public_clearance_granted
            ):
                if args.approval_evidence is None:
                    raise VexValidationError(
                        "Missing --approval-evidence: JSON clearance alone cannot prove "
                        "release approval in public-release mode."
                    )
                if args.rc_origin is None:
                    raise VexValidationError(
                        "Missing --rc-origin: verified GitHub Actions RC origin is required "
                        "in public-release mode."
                    )
                if args.rc_manifest is None:
                    raise VexValidationError(
                        "Missing --rc-manifest: _build/rc-manifest.json is required "
                        "in public-release mode."
                    )
                resolved_commit = args.expected_commit or clearance_summary.artifact_source_commit
                resolved_tag = args.expected_tag or clearance_summary.release
                resolved_run_id = args.expected_rc_run_id or clearance_summary.rc_workflow_run_id
                if resolved_run_id is None:
                    raise VexValidationError(
                        "Missing rc_workflow_run_id for public-release origin verification."
                    )
                origin_data = load_json(args.rc_origin)
                validate_rc_origin_evidence(
                    origin_data,
                    clearance_summary,
                    expected_repo=args.expected_repo,
                    expected_commit=resolved_commit,
                    expected_tag=resolved_tag,
                    expected_rc_run_id=resolved_run_id,
                )
                validate_rc_manifest(
                    args.rc_manifest,
                    clearance_summary,
                    sbom_path=args.sbom,
                    trivy_path=args.trivy,
                    provenance_path=args.provenance,
                    image_tar_path=args.image_tar,
                    expected_repo=args.expected_repo,
                    expected_commit=resolved_commit,
                    expected_tag=resolved_tag,
                    expected_rc_run_id=resolved_run_id,
                    require_clearance_manifest_hash=True,
                )
                evidence_data = load_json(args.approval_evidence)
                validate_approval_evidence(
                    evidence_data,
                    clearance_summary,
                    approval_mode=args.approval_mode,
                )
        else:
            if args.rc_origin is not None:
                resolved_commit = args.expected_commit or clearance_summary.artifact_source_commit
                resolved_tag = args.expected_tag or clearance_summary.release
                resolved_run_id = args.expected_rc_run_id or clearance_summary.rc_workflow_run_id
                if resolved_run_id is None:
                    raise VexValidationError("Missing rc_workflow_run_id for RC origin check.")
                validate_rc_origin_evidence(
                    load_json(args.rc_origin),
                    clearance_summary,
                    expected_repo=args.expected_repo,
                    expected_commit=resolved_commit,
                    expected_tag=resolved_tag,
                    expected_rc_run_id=resolved_run_id,
                )
            if args.rc_manifest is not None:
                resolved_commit = args.expected_commit or clearance_summary.artifact_source_commit
                resolved_tag = args.expected_tag or clearance_summary.release
                resolved_run_id = args.expected_rc_run_id or clearance_summary.rc_workflow_run_id
                if resolved_run_id is None:
                    raise VexValidationError("Missing rc_workflow_run_id for RC manifest check.")
                validate_rc_manifest(
                    args.rc_manifest,
                    clearance_summary,
                    sbom_path=args.sbom,
                    trivy_path=args.trivy,
                    provenance_path=args.provenance,
                    image_tar_path=args.image_tar,
                    expected_repo=args.expected_repo,
                    expected_commit=resolved_commit,
                    expected_tag=resolved_tag,
                    expected_rc_run_id=resolved_run_id,
                    require_clearance_manifest_hash=False,
                )
            if args.approval_evidence is not None:
                evidence_data = load_json(args.approval_evidence)
                validate_approval_evidence(
                    evidence_data,
                    clearance_summary,
                    approval_mode=args.approval_mode,
                )
    except VexValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("VEX_VALIDATION=FAIL")
        print("CLEARANCE_METADATA=FAIL")
        return 1

    pub_label = "GRANTED" if clearance_summary.public_clearance_granted else "NOT_GRANTED"
    base_lines = [
        "VEX_VALIDATION=PASS",
        "CLEARANCE_METADATA=PASS",
        f"APPROVAL_MODE={args.approval_mode}",
        f"APPROVAL_STATE={clearance_summary.approval_state}",
        f"CLEARANCE_EXPIRY={clearance_summary.expiry_status}",
        f"INDEPENDENT_REVIEW={clearance_summary.independent_review_status}",
        f"PUBLIC_RELEASE_CLEARANCE={pub_label}",
    ]

    if args.mode == "candidate":
        base_lines.append("CANDIDATE_REVIEW_PACKAGE=READY")
        print("\n".join(base_lines))
        return 0

    # --mode public-release: fail closed unless formally granted for the selected approval_mode
    if (
        clearance_summary.approval_state != expected_granted_state
        or not clearance_summary.public_clearance_granted
    ):
        base_lines.append("PUBLIC_RELEASE_GATE=BLOCKED")
        print("\n".join(base_lines))
        print(
            "ERROR: PUBLIC_RELEASE_CLEARANCE_NOT_GRANTED: "
            f"approval_mode={args.approval_mode} "
            f"approval_state={clearance_summary.approval_state}",
            file=sys.stderr,
        )
        return 1

    base_lines.append("PUBLIC_RELEASE_GATE=PASS")
    print("\n".join(base_lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
