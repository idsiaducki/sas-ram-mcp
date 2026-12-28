#!/usr/bin/env python3
"""Validate digest-pinned container image references before Kubernetes deployment.

Requires immutable ``@sha256:<64 lowercase hex chars>`` digests and rejects
malformed digests (such as 63- or 65-character typos), mutable tags without a
digest, and unresolved placeholders. Uses only the Python standard library so
it runs directly on any workstation or bastion host.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

SHA256_HEX_LENGTH = 64
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_NAME_RE = re.compile(
    r"^[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?$"
)
PLACEHOLDER_RE = re.compile(r"<[^>]+>")
MANIFEST_IMAGE_LINE_RE = re.compile(r"^\s*(?:-\s*)?image\s*:\s*(.+?)\s*$")


class ImageDigestValidationError(ValueError):
    """Raised when a container image reference fails immutable SHA-256 validation."""


def validate_image_reference(image_ref: str) -> str:
    """Validate that ``image_ref`` uses a well-formed ``@sha256:<64 hex>`` digest."""
    cleaned = image_ref.strip()
    if not cleaned:
        raise ImageDigestValidationError("Container image reference must not be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ImageDigestValidationError(
            f"Container image reference must not contain whitespace: {cleaned!r}"
        )
    if PLACEHOLDER_RE.search(cleaned):
        raise ImageDigestValidationError(
            f"Container image reference still contains an unresolved placeholder: {cleaned!r}"
        )
    if "@sha256:" not in cleaned:
        raise ImageDigestValidationError(
            f"Container image reference must be pinned with '@sha256:<64 lowercase hex chars>': "
            f"{cleaned!r}"
        )

    repo_part, digest_hex = cleaned.split("@sha256:", 1)
    if "@" in digest_hex:
        raise ImageDigestValidationError(
            f"Container image reference contains multiple '@' digest separators: {cleaned!r}"
        )
    if not repo_part or not REPO_NAME_RE.fullmatch(repo_part):
        raise ImageDigestValidationError(
            f"Container image repository portion is invalid before '@sha256:': {repo_part!r}"
        )
    if len(digest_hex) != SHA256_HEX_LENGTH:
        raise ImageDigestValidationError(
            f"SHA-256 digest must be exactly {SHA256_HEX_LENGTH} hexadecimal characters "
            f"(got {len(digest_hex)}): {cleaned!r}"
        )
    if not SHA256_HEX_RE.fullmatch(digest_hex):
        raise ImageDigestValidationError(
            f"SHA-256 digest must contain only lowercase hexadecimal characters [0-9a-f]: "
            f"{cleaned!r}"
        )
    return cleaned


def extract_manifest_images(manifest_text: str) -> list[str]:
    """Extract all container ``image:`` values from a rendered Kubernetes YAML manifest."""
    images: list[str] = []
    for raw_line in manifest_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = MANIFEST_IMAGE_LINE_RE.match(raw_line)
        if not match:
            continue
        value = match.group(1).strip()
        # Strip inline comment only when unquoted
        if value and value[0] in ("'", '"'):
            quote = value[0]
            end_idx = value.find(quote, 1)
            if end_idx != -1:
                value = value[1:end_idx]
        else:
            value = value.split(" #", 1)[0].strip()
        images.append(value)
    return images


def validate_manifest_images(manifest_text: str) -> list[str]:
    """Validate every ``image:`` field in a rendered Kubernetes manifest."""
    images = extract_manifest_images(manifest_text)
    if not images:
        raise ImageDigestValidationError(
            "No container 'image:' fields were found in the rendered manifest."
        )
    return [validate_image_reference(img) for img in images]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="validate_image_digest.py",
        description=(
            "Validate that a container image reference or rendered Kubernetes manifest uses "
            "a valid immutable @sha256:<64 lowercase hex chars> digest."
        ),
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--image-ref",
        help="Single container image reference to validate (e.g. registry/repo@sha256:...).",
    )
    group.add_argument(
        "--manifest",
        type=Path,
        help="Path to a rendered Kubernetes YAML manifest whose image: fields will be validated.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        if args.image_ref is not None:
            validated = [validate_image_reference(args.image_ref)]
        else:
            manifest_path: Path = args.manifest
            if not manifest_path.is_file():
                raise ImageDigestValidationError(f"Manifest file not found: {manifest_path}")
            validated = validate_manifest_images(manifest_path.read_text(encoding="utf-8"))
    except ImageDigestValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    for ref in validated:
        print(f"OK: {ref}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
