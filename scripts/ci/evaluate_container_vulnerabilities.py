#!/usr/bin/env python3
"""Fail-closed container vulnerability policy evaluator for SAS RAM MCP Server.

Evaluates a raw Trivy JSON vulnerability report against the project's reviewed
machine-readable vulnerability policy without suppressing or mutating Trivy output.

Policy semantics:
- BLOCK_CRITICAL: Any CRITICAL vulnerability -> fail (exit 1).
- BLOCK_FIX_AVAILABLE: Any HIGH vulnerability with a supported fix
  (non-empty ``FixedVersion`` OR Trivy ``Status == "fixed"``) -> fail (exit 1),
  even if previously listed in ``reviewed_highs``.
- UNREVIEWED_HIGH: Any HIGH vulnerability not in ``reviewed_highs`` or whose
  reviewed disposition has expired (``today > expires``) -> fail (exit 1).
- REVIEWED_NO_FIX: HIGH vulnerability with no supported remediation (empty
  ``FixedVersion`` and Trivy status in ``affected`` / ``fix_deferred`` /
  ``will_not_fix`` / ``end_of_life`` / ``under_investigation`` / ``unknown`` / ``""``),
  explicitly listed in ``reviewed_highs`` with an active non-expired review ->
  reported visibly and allowed for controlled internal deployment
  (``PASS_WITH_REVIEWED_HIGH_RISK``).
- REMEDIATED: Previously remediated CVEs (``remediated_history``) cannot be
  re-added to ``reviewed_highs``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_ALLOWED_WINDOW_DAYS = 30
NO_FIX_TRIVY_STATUSES = frozenset(
    {
        "",
        "affected",
        "fix_deferred",
        "will_not_fix",
        "end_of_life",
        "under_investigation",
        "unknown",
    }
)


class PolicyError(ValueError):
    """Raised when the policy file or Trivy JSON report is malformed."""


@dataclass(frozen=True)
class ReviewedEntry:
    cve_id: str
    source_package: str
    disposition: str
    review_date: dt.date
    expires: dt.date
    documentation_ref: str


@dataclass(frozen=True)
class EvaluationSummary:
    critical_unique: tuple[str, ...]
    high_unique: tuple[str, ...]
    high_fix_available: tuple[str, ...]
    high_reviewed_no_fix: tuple[str, ...]
    high_unreviewed: tuple[str, ...]
    high_expired: tuple[str, ...]
    absent_reviewed: tuple[str, ...]
    decision: str
    passed: bool


def _parse_iso_date(raw: object, *, field: str, cve_id: str) -> dt.date:
    if not isinstance(raw, str):
        raise PolicyError(f"Policy entry {cve_id} field '{field}' must be an ISO date string.")
    try:
        return dt.date.fromisoformat(raw)
    except ValueError as exc:
        raise PolicyError(f"Policy entry {cve_id} invalid ISO date '{raw}' in '{field}'.") from exc


def load_policy(policy_path: Path) -> tuple[dict[str, ReviewedEntry], set[str]]:
    """Load and strictly validate ``security/container-vulnerability-policy.json``."""
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Unable to read/parse policy file '{policy_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError("Policy root must be a JSON object.")
    if data.get("schema_version") != 1:
        raise PolicyError("Policy 'schema_version' must be 1.")

    max_window = data.get("max_review_window_days")
    if (
        isinstance(max_window, bool)
        or not isinstance(max_window, int)
        or not (1 <= max_window <= MAX_ALLOWED_WINDOW_DAYS)
    ):
        raise PolicyError(
            f"Policy 'max_review_window_days' must be an integer between 1 and "
            f"{MAX_ALLOWED_WINDOW_DAYS}."
        )

    remediated_ids: set[str] = set()
    raw_remediated = data.get("remediated_history", [])
    if not isinstance(raw_remediated, list):
        raise PolicyError("Policy 'remediated_history' must be a list.")
    for item in raw_remediated:
        if not isinstance(item, dict):
            raise PolicyError("Each 'remediated_history' entry must be an object.")
        cid = item.get("id")
        if not isinstance(cid, str) or not CVE_ID_RE.match(cid):
            raise PolicyError(f"Invalid CVE ID in remediated_history: {cid!r}")
        if item.get("disposition") != "REMEDIATED":
            raise PolicyError(f"remediated_history entry {cid} must have disposition 'REMEDIATED'.")
        if cid in remediated_ids:
            raise PolicyError(f"Duplicate CVE ID in remediated_history: {cid}")
        remediated_ids.add(cid)

    raw_reviewed = data.get("reviewed_highs")
    if not isinstance(raw_reviewed, list):
        raise PolicyError("Policy 'reviewed_highs' must be a list.")

    reviewed: dict[str, ReviewedEntry] = {}
    for item in raw_reviewed:
        if not isinstance(item, dict):
            raise PolicyError("Each 'reviewed_highs' entry must be an object.")
        cid = item.get("id")
        if not isinstance(cid, str) or not CVE_ID_RE.match(cid):
            raise PolicyError(f"Invalid CVE ID in reviewed_highs: {cid!r}")
        if cid in reviewed:
            raise PolicyError(f"Duplicate CVE ID in reviewed_highs: {cid}")
        if cid in remediated_ids:
            raise PolicyError(
                f"Remediated CVE {cid} cannot be listed in active reviewed_highs policy."
            )
        disposition = item.get("disposition")
        if disposition != "REVIEWED_NO_FIX":
            raise PolicyError(
                f"Policy entry {cid} has invalid disposition {disposition!r}; "
                "only 'REVIEWED_NO_FIX' is permitted in reviewed_highs."
            )
        review_date = _parse_iso_date(item.get("review_date"), field="review_date", cve_id=cid)
        expires = _parse_iso_date(item.get("expires"), field="expires", cve_id=cid)
        if expires < review_date:
            raise PolicyError(f"Policy entry {cid} expires ({expires}) before review_date.")
        if (expires - review_date).days > max_window:
            raise PolicyError(
                f"Policy entry {cid} review window exceeds max_review_window_days ({max_window})."
            )
        doc_ref = item.get("documentation_ref")
        if not isinstance(doc_ref, str) or not doc_ref.strip():
            raise PolicyError(f"Policy entry {cid} requires a non-empty 'documentation_ref'.")
        src_pkg = item.get("source_package", "")
        if not isinstance(src_pkg, str):
            raise PolicyError(f"Policy entry {cid} 'source_package' must be a string.")
        reviewed[cid] = ReviewedEntry(
            cve_id=cid,
            source_package=src_pkg,
            disposition=disposition,
            review_date=review_date,
            expires=expires,
            documentation_ref=doc_ref.strip(),
        )

    return reviewed, remediated_ids


def _has_supported_fix(vuln: dict[str, Any]) -> bool:
    """Return True if Trivy reports a supported fixed version or 'fixed' status."""
    fixed_ver = vuln.get("FixedVersion")
    if isinstance(fixed_ver, str) and fixed_ver.strip():
        return True
    status = vuln.get("Status")
    if isinstance(status, str):
        norm = status.strip().lower()
        if norm == "fixed":
            return True
        if norm not in NO_FIX_TRIVY_STATUSES:
            # Fail closed on unrecognized Trivy vulnerability status values
            return True
    return False


def evaluate_report(
    trivy_path: Path,
    policy_path: Path,
    *,
    today: dt.date | None = None,
) -> EvaluationSummary:
    """Evaluate Trivy JSON report against the reviewed policy fail-closed."""
    eval_date = today or dt.datetime.now(dt.UTC).date()
    reviewed, _remediated = load_policy(policy_path)

    try:
        report = json.loads(trivy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Unable to read/parse Trivy report '{trivy_path}': {exc}") from exc

    if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
        raise PolicyError("Malformed Trivy report: expected JSON object with 'Results' list.")

    critical_ids: set[str] = set()
    high_fix_flags: dict[str, bool] = {}

    for result in report["Results"]:
        if not isinstance(result, dict):
            continue
        vulns = result.get("Vulnerabilities")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            raise PolicyError("Malformed Trivy report: 'Vulnerabilities' must be a list.")
        for vuln in vulns:
            if not isinstance(vuln, dict):
                raise PolicyError("Malformed Trivy vulnerability entry.")
            vid = vuln.get("VulnerabilityID")
            sev = str(vuln.get("Severity", "")).upper()
            if not isinstance(vid, str) or not vid.strip():
                raise PolicyError("Malformed Trivy vulnerability entry missing VulnerabilityID.")
            if sev == "CRITICAL":
                critical_ids.add(vid)
            elif sev == "HIGH":
                fixable = _has_supported_fix(vuln)
                high_fix_flags[vid] = high_fix_flags.get(vid, False) or fixable

    high_fix_available: list[str] = []
    high_reviewed_no_fix: list[str] = []
    high_unreviewed: list[str] = []
    high_expired: list[str] = []

    for vid in sorted(high_fix_flags):
        if high_fix_flags[vid]:
            high_fix_available.append(vid)
            continue
        entry = reviewed.get(vid)
        if entry is None:
            high_unreviewed.append(vid)
        elif eval_date > entry.expires:
            high_expired.append(vid)
        else:
            high_reviewed_no_fix.append(vid)

    absent_reviewed = sorted(cid for cid in reviewed if cid not in high_fix_flags)

    blocked = bool(critical_ids or high_fix_available or high_unreviewed or high_expired)
    if blocked:
        decision = "BLOCK"
    elif high_reviewed_no_fix:
        decision = "PASS_WITH_REVIEWED_HIGH_RISK"
    else:
        decision = "PASS_ZERO_CRITICAL_HIGH"

    return EvaluationSummary(
        critical_unique=tuple(sorted(critical_ids)),
        high_unique=tuple(sorted(high_fix_flags)),
        high_fix_available=tuple(high_fix_available),
        high_reviewed_no_fix=tuple(high_reviewed_no_fix),
        high_unreviewed=tuple(high_unreviewed),
        high_expired=tuple(high_expired),
        absent_reviewed=tuple(absent_reviewed),
        decision=decision,
        passed=not blocked,
    )


def format_summary(summary: EvaluationSummary) -> str:
    """Format a concise, auditable human-readable CI summary."""
    lines = [
        "Container vulnerability policy:",
        f"  CRITICAL:                 {len(summary.critical_unique)}",
        f"  HIGH unique:              {len(summary.high_unique)}",
        f"  HIGH with supported fix:  {len(summary.high_fix_available)}",
        f"  Reviewed no-fix HIGH:     {len(summary.high_reviewed_no_fix)}",
        f"  Unreviewed HIGH:          {len(summary.high_unreviewed)}",
        f"  Expired reviews:          {len(summary.high_expired)}",
        f"  Decision:                 {summary.decision}",
    ]
    if summary.critical_unique:
        lines.append(f"  BLOCK_CRITICAL:           {', '.join(summary.critical_unique)}")
    if summary.high_fix_available:
        lines.append(f"  BLOCK_FIX_AVAILABLE:      {', '.join(summary.high_fix_available)}")
    if summary.high_unreviewed:
        lines.append(f"  UNREVIEWED_HIGH:          {', '.join(summary.high_unreviewed)}")
    if summary.high_expired:
        lines.append(f"  EXPIRED_REVIEW_HIGH:      {', '.join(summary.high_expired)}")
    if summary.absent_reviewed:
        lines.append(f"  INFO absent reviewed CVE: {', '.join(summary.absent_reviewed)}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate raw Trivy JSON against reviewed container vulnerability policy."
    )
    parser.add_argument("trivy_json", type=Path, help="Path to raw Trivy JSON report.")
    parser.add_argument("policy_json", type=Path, help="Path to vulnerability policy JSON.")
    parser.add_argument(
        "--today",
        default=None,
        help="Optional ISO date (YYYY-MM-DD) override for deterministic expiry checks.",
    )
    args = parser.parse_args(argv)

    eval_date: dt.date | None = None
    if args.today is not None:
        try:
            eval_date = dt.date.fromisoformat(args.today)
        except ValueError:
            print(f"ERROR: Invalid --today ISO date: {args.today!r}", file=sys.stderr)
            return 2

    try:
        summary = evaluate_report(args.trivy_json, args.policy_json, today=eval_date)
    except PolicyError as exc:
        print(f"ERROR: Container vulnerability policy check failed: {exc}", file=sys.stderr)
        print("Decision: BLOCK")
        return 1

    print(format_summary(summary))
    return 0 if summary.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
