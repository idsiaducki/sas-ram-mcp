#!/usr/bin/env python3
"""Fail-closed OpenVEX and container clearance validator for SAS RAM MCP Server.

Supports two invocation profiles without modifying or suppressing raw Trivy output:

1. **Core OpenVEX mode (VEX-1)** — ``--vex --trivy --sbom --provenance``:
   Validates OpenVEX v0.2.0 schema, exact CVE set, fixed-version guard,
   CVE-2026-54369 affected guard, SBOM PURL presence, and artifact binding.
   Reports ``PUBLIC_RELEASE_CLEARANCE=NOT_EVALUATED``.

2. **Clearance governance mode (VEX-2)** — adds ``--clearance --policy --mode``:
   Also validates SHA-256 bindings, dual-commit provenance semantics, review
   window expiry (<= 30 days), approval state machine, CVE-2026-54369 mitigation
   record, and policy CVE-set/expiry reconciliation.
   - ``--mode candidate``: passes when the independent-review package is valid.
   - ``--mode public-release``: fails closed unless
     ``approval_state == "PUBLIC_RELEASE_CLEARANCE_GRANTED"`` and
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
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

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
        "REJECTED",
    }
)

MAX_REVIEW_WINDOW_DAYS = 30
SPECIAL_AFFECTED_CVE = "CVE-2026-54369"

EXPECTED_SOURCE_COMMIT = "6127a5c40eb2e9425df0a37d5a953d9ae323989c"
EXPECTED_IMAGE_ID = "sha256:dc1489e6ebb67dc75c308abd341940fac3561b37f63cdfe6139cfc2b9e86f465"
EXPECTED_PRODUCT_ID = f"urn:sas-ram-mcp:oci-config:{EXPECTED_IMAGE_ID}"
EXPECTED_IMAGE_TAR_SHA256 = "a0e894f4bb79e3eba47ff323326d77da792f9c96a1405cac6998055f8d823196"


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
    approval_state: str
    review_date: dt.date
    expires: dt.date
    expiry_status: str
    independent_review_status: str
    public_clearance_granted: bool
    artifact_source_commit: str
    assessment_repository_commit: str
    image_id: str
    image_artifact_sha256: str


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
    """Strictly validate OpenVEX v0.2.0 schema, statuses, justifications, and special guards."""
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

    if SPECIAL_AFFECTED_CVE not in statements:
        raise VexValidationError(
            f"Special guard failed: required residual finding {SPECIAL_AFFECTED_CVE} is missing."
        )
    if statements[SPECIAL_AFFECTED_CVE].status != "affected":
        raise VexValidationError(
            f"Special guard failed: {SPECIAL_AFFECTED_CVE} MUST have status 'affected' "
            f"(got {statements[SPECIAL_AFFECTED_CVE].status!r})."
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
    expected_source_commit: str = EXPECTED_SOURCE_COMMIT,
    expected_image_id: str = EXPECTED_IMAGE_ID,
    expected_product_id: str | None = None,
    expected_image_tar_sha256: str = EXPECTED_IMAGE_TAR_SHA256,
) -> None:
    """Verify exact ImageID, product URN, provenance commit SHA, and image.tar artifact SHA-256."""
    product_id = expected_product_id or f"urn:sas-ram-mcp:oci-config:{expected_image_id}"

    if trivy_summary.image_id != expected_image_id:
        raise VexValidationError(
            f"Trivy Metadata.ImageID mismatch: expected {expected_image_id!r}, "
            f"got {trivy_summary.image_id!r}"
        )
    if sbom_image_id != expected_image_id:
        raise VexValidationError(
            f"SBOM aquasecurity:trivy:ImageID mismatch: expected {expected_image_id!r}, "
            f"got {sbom_image_id!r}"
        )

    for cve_id, stmt in sorted(vex_summary.statements.items()):
        for pid in stmt.product_ids:
            if pid != product_id:
                raise VexValidationError(
                    f"OpenVEX product @id mismatch for {cve_id}: expected {product_id!r}, "
                    f"got {pid!r}"
                )
        for sha in stmt.product_sha256s:
            if sha != expected_image_tar_sha256:
                raise VexValidationError(
                    f"OpenVEX product sha-256 (CI image.tar digest) mismatch for {cve_id}: "
                    f"expected {expected_image_tar_sha256!r}, got {sha!r}"
                )

    if not isinstance(provenance_data, dict):
        raise VexValidationError("Malformed provenance.json: expected JSON object.")

    build_def = provenance_data.get("buildDefinition")
    ext_params = build_def.get("externalParameters") if isinstance(build_def, dict) else None
    source_sha = ext_params.get("source_commit_sha") if isinstance(ext_params, dict) else None
    if source_sha != expected_source_commit:
        raise VexValidationError(
            f"Provenance source_commit_sha mismatch: expected {expected_source_commit!r}, "
            f"got {source_sha!r}"
        )

    subject = provenance_data.get("subject")
    digest = subject.get("digest") if isinstance(subject, dict) else None
    prov_tar_sha = digest.get("sha256") if isinstance(digest, dict) else None
    if prov_tar_sha != expected_image_tar_sha256:
        raise VexValidationError(
            f"Provenance subject.digest.sha256 (image.tar artifact SHA-256) mismatch: "
            f"expected {expected_image_tar_sha256!r}, got {prov_tar_sha!r}"
        )


def validate_clearance_metadata(
    clearance_data: Any,
    *,
    vex_path: Path,
    trivy_path: Path,
    sbom_path: Path,
    provenance_path: Path,
    eval_date: dt.date,
) -> ClearanceSummary:
    """Validate clearance metadata schema, hashes, expiry window, mitigations, and state machine."""
    if not isinstance(clearance_data, dict):
        raise VexValidationError("Clearance metadata root must be a JSON object.")

    if clearance_data.get("schema_version") != 1:
        raise VexValidationError("Clearance 'schema_version' must equal 1.")
    _require_non_empty_str(clearance_data, "release", "clearance")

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
    assessment_commit = _require_non_empty_str(
        binding, "assessment_repository_commit", "artifact_binding"
    )
    if not GIT_SHA_RE.match(assessment_commit):
        raise VexValidationError(f"Invalid assessment_repository_commit SHA: {assessment_commit!r}")

    image_id = _require_non_empty_str(binding, "image_id", "artifact_binding")
    image_tar_sha = _require_non_empty_str(binding, "image_artifact_sha256", "artifact_binding")
    if not SHA256_HEX_RE.match(image_tar_sha):
        raise VexValidationError("Invalid image_artifact_sha256 in clearance metadata.")

    hash_checks = (
        ("vex_sha256", vex_path),
        ("sbom_sha256", sbom_path),
        ("trivy_sha256", trivy_path),
        ("provenance_sha256", provenance_path),
    )
    for field, path in hash_checks:
        expected_hash = _require_non_empty_str(binding, field, "artifact_binding")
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

    # 3. Affected finding mitigation guard (CVE-2026-54369)
    mitigations = clearance_data.get("affected_findings_mitigation")
    if not isinstance(mitigations, list) or not mitigations:
        raise VexValidationError(
            "Clearance 'affected_findings_mitigation' must be a non-empty list."
        )
    acl_entry = next(
        (m for m in mitigations if isinstance(m, dict) and m.get("cve") == SPECIAL_AFFECTED_CVE),
        None,
    )
    if acl_entry is None:
        raise VexValidationError(
            f"Clearance 'affected_findings_mitigation' missing required entry for "
            f"{SPECIAL_AFFECTED_CVE}."
        )
    if acl_entry.get("status") != "affected":
        raise VexValidationError(
            f"Clearance mitigation entry for {SPECIAL_AFFECTED_CVE} must have status 'affected'."
        )
    if acl_entry.get("risk_acceptance_required") is not True:
        raise VexValidationError(
            f"Clearance mitigation entry for {SPECIAL_AFFECTED_CVE} must set "
            "'risk_acceptance_required' to true."
        )
    _require_non_empty_str(acl_entry, "impact_statement", f"mitigation[{SPECIAL_AFFECTED_CVE}]")
    _require_non_empty_str(acl_entry, "remediation_action", f"mitigation[{SPECIAL_AFFECTED_CVE}]")
    mit_list = acl_entry.get("mitigations")
    if not isinstance(mit_list, list) or not mit_list:
        raise VexValidationError(
            f"mitigation[{SPECIAL_AFFECTED_CVE}].mitigations must be a non-empty list."
        )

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
    else:  # REJECTED
        if pub_granted:
            raise VexValidationError(
                "REJECTED state cannot have public_release_clearance.granted=true."
            )
        ind_status = "REJECTED"

    # Keep unused check quiet while validating optional ind_date when present
    if ind_date is not None and approval_state in {"DRAFT", "READY_FOR_INDEPENDENT_REVIEW"}:
        raise VexValidationError(
            f"{approval_state} cannot have a non-null independent_review.decision_date."
        )

    return ClearanceSummary(
        approval_state=approval_state,
        review_date=review_date,
        expires=expires,
        expiry_status=expiry_status,
        independent_review_status=ind_status,
        public_clearance_granted=pub_granted,
        artifact_source_commit=artifact_commit,
        assessment_repository_commit=assessment_commit,
        image_id=image_id,
        image_artifact_sha256=image_tar_sha,
    )


def validate_policy_reconciliation(
    policy_data: Any,
    vex_summary: OpenVexSummary,
    clearance_summary: ClearanceSummary,
    eval_date: dt.date,
) -> None:
    """Reconcile vulnerability policy reviewed_highs set and expiry against VEX/clearance."""
    if not isinstance(policy_data, dict) or not isinstance(policy_data.get("reviewed_highs"), list):
        raise VexValidationError(
            "Malformed vulnerability policy: expected JSON object with 'reviewed_highs' list."
        )

    policy_cves: set[str] = set()
    for item in policy_data["reviewed_highs"]:
        if not isinstance(item, dict):
            raise VexValidationError("Malformed policy reviewed_highs entry.")
        cid = _require_non_empty_str(item, "id", "policy.reviewed_highs")
        pol_exp = _require_iso_date(item, "expires", f"policy.reviewed_highs[{cid}]")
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
        policy_cves.add(cid)

    if SPECIAL_AFFECTED_CVE not in policy_cves:
        raise VexValidationError(
            f"Policy reconciliation failed: {SPECIAL_AFFECTED_CVE} missing from reviewed_highs."
        )

    vex_cves = frozenset(vex_summary.statements.keys())
    if policy_cves != vex_cves:
        raise VexValidationError(
            "Policy/OpenVEX CVE set mismatch: "
            f"only_in_policy={sorted(policy_cves - vex_cves)}, "
            f"only_in_vex={sorted(vex_cves - policy_cves)}"
        )


def validate_vex_bundle(
    vex_path: Path,
    trivy_path: Path,
    sbom_path: Path,
    provenance_path: Path,
    *,
    expected_source_commit: str = EXPECTED_SOURCE_COMMIT,
    expected_image_id: str = EXPECTED_IMAGE_ID,
    expected_image_tar_sha256: str = EXPECTED_IMAGE_TAR_SHA256,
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
    )

    return vex_summary, trivy_summary


def format_core_pass_output(vex_summary: OpenVexSummary, trivy_summary: TrivySummary) -> str:
    """Format deterministic VEX-1 core key=value output."""
    acl_status = vex_summary.statements[SPECIAL_AFFECTED_CVE].status
    lines = [
        "VEX_VALIDATION=PASS",
        f"CRITICAL={len(trivy_summary.critical_cves)}",
        f"HIGH_UNIQUE={len(trivy_summary.high_cves)}",
        f"HIGH_ROWS={trivy_summary.high_rows}",
        f"NOT_AFFECTED={vex_summary.not_affected_count}",
        f"AFFECTED={vex_summary.affected_count}",
        f"CVE_2026_54369_STATUS={acl_status}",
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
        "--today",
        default=None,
        help="Optional ISO date (YYYY-MM-DD) override for deterministic expiry checks.",
    )
    args = parser.parse_args(argv)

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
                args.vex, args.trivy, args.sbom, args.provenance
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
        clearance_data = load_json(args.clearance)
        clearance_summary = validate_clearance_metadata(
            clearance_data,
            vex_path=args.vex,
            trivy_path=args.trivy,
            sbom_path=args.sbom,
            provenance_path=args.provenance,
            eval_date=eval_date,
        )
        vex_summary, trivy_summary = validate_vex_bundle(
            args.vex,
            args.trivy,
            args.sbom,
            args.provenance,
            expected_source_commit=clearance_summary.artifact_source_commit,
            expected_image_id=clearance_summary.image_id,
            expected_image_tar_sha256=clearance_summary.image_artifact_sha256,
        )
        policy_data = load_json(args.policy)
        validate_policy_reconciliation(policy_data, vex_summary, clearance_summary, eval_date)
    except VexValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("VEX_VALIDATION=FAIL")
        print("CLEARANCE_METADATA=FAIL")
        return 1

    pub_label = "GRANTED" if clearance_summary.public_clearance_granted else "NOT_GRANTED"
    base_lines = [
        "VEX_VALIDATION=PASS",
        "CLEARANCE_METADATA=PASS",
        f"APPROVAL_STATE={clearance_summary.approval_state}",
        f"CLEARANCE_EXPIRY={clearance_summary.expiry_status}",
        f"INDEPENDENT_REVIEW={clearance_summary.independent_review_status}",
        f"PUBLIC_RELEASE_CLEARANCE={pub_label}",
    ]

    if args.mode == "candidate":
        base_lines.append("CANDIDATE_REVIEW_PACKAGE=READY")
        print("\n".join(base_lines))
        return 0

    # --mode public-release: fail closed unless formally granted
    if (
        clearance_summary.approval_state != "PUBLIC_RELEASE_CLEARANCE_GRANTED"
        or not clearance_summary.public_clearance_granted
    ):
        base_lines.append("PUBLIC_RELEASE_GATE=BLOCKED")
        print("\n".join(base_lines))
        print(
            "ERROR: PUBLIC_RELEASE_CLEARANCE_NOT_GRANTED: "
            f"approval_state={clearance_summary.approval_state}",
            file=sys.stderr,
        )
        return 1

    base_lines.append("PUBLIC_RELEASE_GATE=PASS")
    print("\n".join(base_lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
