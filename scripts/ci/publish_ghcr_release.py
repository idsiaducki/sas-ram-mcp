#!/usr/bin/env python3
"""Promote an already-built, security-verified OCI tarball (_build/image.tar) to GHCR.

Uses rootless ``skopeo`` (no Docker daemon, no privileged mode, TLS verification enforced):
1. Validates the destination strictly against the approved GHCR registry and repository
   (``ghcr.io/idsiaducki/sas-ram-mcp``), full 40-char lowercase ``GITHUB_SHA``, and
   optional semver release tag ``vX.Y.Z`` (never ``:latest``).
2. Validates that all required pipeline build/security artifacts exist in ``_build/`` and
   that ``_build/image.tar`` matches ``_build/image.tar.sha256`` (same-artifact integrity).
3. Authenticates via ``skopeo login --password-stdin`` using short-lived ``GITHUB_TOKEN``
   and ``GITHUB_ACTOR`` into a temporary ``0600`` authfile inside a ``0700`` directory
   with best-effort zeroing and guaranteed cleanup in ``finally``.
4. Copies ``docker-archive:_build/image.tar`` to
   ``ghcr.io/idsiaducki/sas-ram-mcp:sha-<GITHUB_SHA>`` (and optional semver tag) without
   rebuilding.
5. Verifies the remote OCI manifest digest via ``skopeo inspect`` against the OCI manifest
   digest produced by ``skopeo copy --digestfile`` (never compares the raw ``image.tar``
   file SHA-256 against the OCI manifest digest).
6. Writes the verified immutable image reference to ``_build/ghcr-published-image.txt``
   and the remote OCI manifest digest to ``_build/ghcr-published-digest.txt``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

APPROVED_GHCR_REGISTRY = "ghcr.io"
APPROVED_GHCR_REPOSITORY = "idsiaducki/sas-ram-mcp"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PINNED_IMAGE_RE = re.compile(r"^[^:\s]+:[^@\s]+@sha256:[0-9a-f]{64}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
CONTROL_CHAR_RE = re.compile(r"[\r\n\x00]")
AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*\S+(?:\s+\S+)?|bearer\s+\S+|basic\s+\S+|"
    r"password\s*[:=]\s*\S+|token\s*[:=]\s*\S+)"
)

MAX_ERROR_CHARS = 512

REQUIRED_BUILD_ARTIFACTS: tuple[str, ...] = (
    "image.tar",
    "image.tar.sha256",
    "sbom-image.cdx.json",
    "sbom-image.cdx.json.sha256",
    "trivy-image.json",
    "provenance.json",
)


class PublishError(RuntimeError):
    """Raised when GHCR publication, archive verification, or digest check fails."""


def _build_sensitive_values(username: str, token: str) -> tuple[str, ...]:
    """Collect raw and encoded credential representations for output redaction."""
    candidates: list[str] = []
    if token:
        candidates.append(token)
        candidates.append(base64.b64encode(token.encode()).decode("ascii"))
        if username:
            candidates.append(base64.b64encode(f"{username}:{token}".encode()).decode("ascii"))
    return tuple(sorted({c for c in candidates if c}, key=len, reverse=True))


def redact_sensitive(text: str, *, sensitive_values: tuple[str, ...] = ()) -> str:
    """Scrub tokens, auth headers, and newlines from diagnostic text."""
    scrubbed = " ".join(text.splitlines()).strip()
    for secret in sensitive_values:
        if secret and secret in scrubbed:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
    scrubbed = AUTH_HEADER_RE.sub("[REDACTED]", scrubbed)
    if len(scrubbed) > MAX_ERROR_CHARS:
        scrubbed = scrubbed[:MAX_ERROR_CHARS] + "... [truncated]"
    return scrubbed


def validate_ghcr_destination(registry: str, repository: str) -> tuple[str, str]:
    """Validate that registry and repository exactly match the approved GHCR target."""
    if not registry or registry != APPROVED_GHCR_REGISTRY:
        raise PublishError(
            f"Unapproved or invalid GHCR registry host: {registry!r}. "
            f"Expected {APPROVED_GHCR_REGISTRY!r}."
        )
    if not repository or ":latest" in repository.lower() or repository != APPROVED_GHCR_REPOSITORY:
        raise PublishError(
            f"Unapproved or invalid GHCR repository: {repository!r}. "
            f"Expected {APPROVED_GHCR_REPOSITORY!r}."
        )
    return registry, repository


def validate_commit_sha(commit_sha: str) -> str:
    """Validate that GITHUB_SHA is a full 40-character lowercase hexadecimal SHA."""
    if not commit_sha or not SHA40_RE.fullmatch(commit_sha):
        raise PublishError(f"Invalid commit SHA (expected 40 lowercase hex chars): {commit_sha!r}.")
    return commit_sha


def validate_release_tag(release_tag: str | None) -> str | None:
    """Validate optional semver tag vX.Y.Z; reject :latest or non-semver tags."""
    if release_tag is None or not release_tag.strip():
        return None
    cleaned = release_tag.strip()
    if cleaned.lower() == "latest" or not SEMVER_TAG_RE.fullmatch(cleaned):
        raise PublishError(
            f"Invalid release tag {cleaned!r}. Expected semantic version tag 'vX.Y.Z'."
        )
    return cleaned


def validate_credentials(actor: str | None, token: str | None) -> tuple[str, str]:
    """Validate required GitHub Actions GHCR credentials without echoing token values."""
    if not actor or not actor.strip():
        raise PublishError("Missing required GHCR credential: GITHUB_ACTOR.")
    if not token or not token.strip():
        raise PublishError("Missing required GHCR credential: GITHUB_TOKEN.")
    if CONTROL_CHAR_RE.search(actor):
        raise PublishError("Invalid GITHUB_ACTOR: control characters are not permitted.")
    if CONTROL_CHAR_RE.search(token):
        raise PublishError("Invalid GITHUB_TOKEN: control characters are not permitted.")
    return actor.strip(), token


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_build_artifacts(
    build_dir: Path,
    *,
    expected_archive_sha256: str | None = None,
) -> str:
    """Ensure all required pre-validated artifacts exist and image.tar matches checksums."""
    for artifact_name in REQUIRED_BUILD_ARTIFACTS:
        artifact_path = build_dir / artifact_name
        if not artifact_path.is_file() or artifact_path.stat().st_size == 0:
            raise PublishError(
                f"Required verified build/security artifact missing or empty: {artifact_path}"
            )

    expected_parts = (build_dir / "image.tar.sha256").read_text(encoding="utf-8").strip().split()
    if not expected_parts or not SHA256_HEX_RE.fullmatch(expected_parts[0]):
        raise PublishError("image.tar.sha256 is empty or malformed.")
    actual_tar_sha = _sha256_file(build_dir / "image.tar")
    if actual_tar_sha != expected_parts[0]:
        raise PublishError(
            "Archive integrity failure: _build/image.tar SHA-256 does not match image.tar.sha256."
        )

    if expected_archive_sha256 is not None:
        cleaned_expected = expected_archive_sha256.strip()
        if not cleaned_expected or not SHA256_HEX_RE.fullmatch(cleaned_expected):
            raise PublishError(
                "Cross-job archive checksum is missing or malformed "
                "(expected 64 lowercase hex characters)."
            )
        if actual_tar_sha != cleaned_expected:
            raise PublishError(
                "Cross-job archive integrity failure: _build/image.tar SHA-256 does not match "
                "the independently transferred build-and-validate job output checksum."
            )
    return actual_tar_sha


def validate_workflow_binding(
    *,
    commit_sha: str,
    expected_commit_sha: str | None = None,
    workflow_run_id: str | None = None,
    expected_workflow_run_id: str | None = None,
) -> None:
    """Verify the publication job is bound to the exact same commit and workflow run."""
    if expected_commit_sha is not None:
        cleaned_commit = expected_commit_sha.strip()
        if not cleaned_commit or cleaned_commit != commit_sha:
            raise PublishError(
                "Cross-job source commit mismatch: publication commit does not match "
                "build-and-validate source commit."
            )
    if expected_workflow_run_id is not None:
        cleaned_expected_run = expected_workflow_run_id.strip()
        cleaned_current_run = (workflow_run_id or "").strip()
        if not cleaned_expected_run or not cleaned_current_run:
            raise PublishError("Missing workflow run ID for same-workflow-run binding.")
        if cleaned_current_run != cleaned_expected_run:
            raise PublishError(
                "Cross-job workflow run mismatch: publication run ID does not match "
                "build-and-validate run ID."
            )


def validate_rc_artifact_identity(
    build_dir: Path,
    *,
    commit_sha: str,
    actual_tar_sha: str,
    release_tag: str | None = None,
    expected_rc_workflow_run_id: str | None = None,
) -> None:
    """Validate frozen commit, tag, archive SHA, and RC run ID against provenance/manifest."""
    prov_path = build_dir / "provenance.json"
    try:
        prov_data = json.loads(prov_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PublishError(f"Malformed provenance.json: {exc}") from exc
    if not isinstance(prov_data, dict):
        raise PublishError("Malformed provenance.json: expected JSON object.")

    build_def = prov_data.get("buildDefinition")
    if isinstance(build_def, dict):
        ext_params = build_def.get("externalParameters")
        prov_commit = ext_params.get("source_commit_sha") if isinstance(ext_params, dict) else None
        if prov_commit != commit_sha:
            raise PublishError(
                "Provenance source commit mismatch: provenance.json does not match "
                "frozen release source commit."
            )
    subject = prov_data.get("subject")
    if isinstance(subject, dict):
        digest = subject.get("digest")
        prov_tar_sha = digest.get("sha256") if isinstance(digest, dict) else None
        if prov_tar_sha != actual_tar_sha:
            raise PublishError(
                "Provenance archive SHA-256 mismatch: provenance.json does not match image.tar."
            )
    if expected_rc_workflow_run_id is not None:
        cleaned_rc_run = expected_rc_workflow_run_id.strip()
        if not cleaned_rc_run:
            raise PublishError("EXPECTED_RC_WORKFLOW_RUN_ID is empty.")
        run_details = prov_data.get("runDetails")
        builder = run_details.get("builder") if isinstance(run_details, dict) else None
        builder_id = builder.get("id") if isinstance(builder, dict) else None
        if builder_id != f"github-actions:{cleaned_rc_run}":
            raise PublishError(
                f"Provenance RC workflow run ID mismatch: expected "
                f"'github-actions:{cleaned_rc_run}', got {builder_id!r}."
            )

    manifest_path = build_dir / "rc-manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PublishError(f"Malformed rc-manifest.json: {exc}") from exc
        if not isinstance(manifest, dict):
            raise PublishError("Malformed rc-manifest.json: expected JSON object.")
        if manifest.get("source_commit_sha") != commit_sha:
            raise PublishError(
                "RC manifest source commit mismatch: rc-manifest.json does not match "
                "frozen release source commit."
            )
        if manifest.get("image_artifact_sha256") != actual_tar_sha:
            raise PublishError(
                "RC manifest archive SHA-256 mismatch: rc-manifest.json does not match image.tar."
            )
        if release_tag is not None and manifest.get("release_tag") != release_tag:
            raise PublishError(
                f"RC manifest release tag mismatch: expected {release_tag!r}, "
                f"got {manifest.get('release_tag')!r}."
            )
        if (
            expected_rc_workflow_run_id is not None
            and str(manifest.get("rc_workflow_run_id") or "") != expected_rc_workflow_run_id.strip()
        ):
            raise PublishError(
                f"RC manifest workflow run ID mismatch: expected "
                f"{expected_rc_workflow_run_id.strip()!r}, "
                f"got {manifest.get('rc_workflow_run_id')!r}."
            )
    elif expected_rc_workflow_run_id is not None:
        raise PublishError("Required verified RC manifest missing: _build/rc-manifest.json.")


def _create_restrictive_auth_dir() -> tuple[Path, Path]:
    """Create a 0700 temporary directory and pre-initialize a 0600 auth.json file."""
    tmpdir = Path(tempfile.mkdtemp(prefix="ghcr-auth-"))
    os.chmod(tmpdir, 0o700)
    authfile = tmpdir / "auth.json"
    fd = os.open(authfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, b'{"auths":{}}\n')
    finally:
        os.close(fd)
    os.chmod(authfile, 0o600)
    return tmpdir, authfile


def _cleanup_auth_dir(tmpdir: Path, authfile: Path) -> None:
    """Best-effort scrub and guaranteed removal of temporary credentials directory."""
    try:
        if authfile.is_file():
            try:
                size = authfile.stat().st_size
                with authfile.open("r+b") as handle:
                    handle.write(b"\x00" * max(size, 64))
                    handle.flush()
            except OSError:
                pass
            authfile.unlink(missing_ok=True)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _validate_skopeo_image(skopeo_image: str | None) -> str | None:
    """Validate optional pinned Skopeo container image reference (must include @sha256 digest)."""
    if skopeo_image is None or not skopeo_image.strip():
        return None
    cleaned = skopeo_image.strip()
    if ":latest" in cleaned.lower() or not PINNED_IMAGE_RE.fullmatch(cleaned):
        raise PublishError(
            f"SKOPEO_IMAGE must be pinned by immutable @sha256 digest (got {cleaned!r})."
        )
    return cleaned


def _inspect_image_identity(
    image_ref: str,
    *,
    authfile: Path | None,
    skopeo_image: str | None,
    mount_dirs: tuple[Path, ...],
) -> tuple[str, str, list[str]]:
    """Return (manifest_digest, config_digest, rootfs_diff_ids) via skopeo inspect."""
    auth_args = ["--authfile", str(authfile)] if authfile is not None else []
    raw_res = subprocess.run(
        _build_skopeo_cmd(
            ["inspect", *auth_args, "--raw", image_ref],
            skopeo_image=skopeo_image,
            mount_dirs=mount_dirs,
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    if raw_res.returncode != 0 or not raw_res.stdout.strip():
        raise PublishError(f"Unable to inspect raw manifest for {image_ref}.")
    raw_bytes = raw_res.stdout.encode("utf-8")
    manifest_digest = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    try:
        manifest_obj = json.loads(raw_res.stdout)
    except json.JSONDecodeError as exc:
        raise PublishError(f"Malformed raw manifest JSON for {image_ref}: {exc}") from exc
    config_digest = str((manifest_obj.get("config") or {}).get("digest") or "").strip()
    layers = manifest_obj.get("layers")
    if not DIGEST_RE.fullmatch(config_digest) or not isinstance(layers, list) or not layers:
        raise PublishError(f"Invalid manifest config digest or layers for {image_ref}.")

    cfg_res = subprocess.run(
        _build_skopeo_cmd(
            ["inspect", *auth_args, "--config", image_ref],
            skopeo_image=skopeo_image,
            mount_dirs=mount_dirs,
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    if cfg_res.returncode != 0 or not cfg_res.stdout.strip():
        raise PublishError(f"Unable to inspect image config for {image_ref}.")
    try:
        cfg_obj = json.loads(cfg_res.stdout)
    except json.JSONDecodeError as exc:
        raise PublishError(f"Malformed image config JSON for {image_ref}: {exc}") from exc
    diff_ids = (cfg_obj.get("rootfs") or {}).get("diff_ids")
    if (
        not isinstance(diff_ids, list)
        or len(diff_ids) != len(layers)
        or not all(isinstance(d, str) and DIGEST_RE.fullmatch(d) for d in diff_ids)
    ):
        raise PublishError(
            f"Invalid rootfs.diff_ids in image config for {image_ref} "
            f"(diff_ids={len(diff_ids) if isinstance(diff_ids, list) else 'invalid'}, "
            f"layers={len(layers)})."
        )
    return manifest_digest, config_digest, diff_ids


def _build_skopeo_cmd(
    skopeo_args: list[str],
    *,
    skopeo_image: str | None,
    mount_dirs: tuple[Path, ...],
    interactive: bool = False,
) -> list[str]:
    """Build either a direct skopeo command or a rootless podman invocation of SKOPEO_IMAGE."""
    if skopeo_image is None:
        return ["skopeo", *skopeo_args]
    cmd = ["podman", "run", "--rm"]
    if interactive:
        cmd.append("--interactive")
    cmd.append("--userns=keep-id")
    seen: set[Path] = set()
    for directory in mount_dirs:
        resolved = directory.resolve()
        if resolved not in seen:
            seen.add(resolved)
            cmd.extend(["-v", f"{resolved}:{resolved}:rw,Z"])
    cmd.append(skopeo_image)
    cmd.extend(skopeo_args)
    return cmd


def publish_archive_to_ghcr(
    *,
    build_dir: Path,
    registry_host: str,
    repository: str,
    commit_sha: str,
    actor: str | None,
    token: str | None,
    release_tag: str | None = None,
    expected_archive_sha256: str | None = None,
    expected_commit_sha: str | None = None,
    workflow_run_id: str | None = None,
    expected_workflow_run_id: str | None = None,
    expected_rc_workflow_run_id: str | None = None,
    skopeo_image: str | None = None,
) -> str:
    """Publish verified ``_build/image.tar`` to GHCR and return immutable ``@sha256:...`` ref."""
    validated_registry, validated_repo = validate_ghcr_destination(registry_host, repository)
    validated_sha = validate_commit_sha(commit_sha)
    validated_tag = validate_release_tag(release_tag)
    validated_actor, validated_token = validate_credentials(actor, token)
    validated_skopeo_image = _validate_skopeo_image(skopeo_image)
    validate_workflow_binding(
        commit_sha=validated_sha,
        expected_commit_sha=expected_commit_sha,
        workflow_run_id=workflow_run_id,
        expected_workflow_run_id=expected_workflow_run_id,
    )
    build_dir = build_dir.resolve()
    actual_tar_sha = validate_build_artifacts(
        build_dir, expected_archive_sha256=expected_archive_sha256
    )
    validate_rc_artifact_identity(
        build_dir,
        commit_sha=validated_sha,
        actual_tar_sha=actual_tar_sha,
        release_tag=validated_tag,
        expected_rc_workflow_run_id=expected_rc_workflow_run_id,
    )

    primary_tag = f"sha-{validated_sha}"
    tags_to_publish = [primary_tag]
    if validated_tag is not None:
        tags_to_publish.append(validated_tag)

    secrets = _build_sensitive_values(validated_actor, validated_token)
    tmpdir, authfile = _create_restrictive_auth_dir()
    mount_dirs = (build_dir, tmpdir)
    remote_manifest_digest = ""
    try:
        login_res = subprocess.run(
            _build_skopeo_cmd(
                [
                    "login",
                    "--authfile",
                    str(authfile),
                    "--username",
                    validated_actor,
                    "--password-stdin",
                    validated_registry,
                ],
                skopeo_image=validated_skopeo_image,
                mount_dirs=mount_dirs,
                interactive=True,
            ),
            input=validated_token,
            capture_output=True,
            text=True,
            check=False,
        )
        if authfile.is_file():
            os.chmod(authfile, 0o600)
        if login_res.returncode != 0:
            detail = redact_sensitive(login_res.stderr, sensitive_values=secrets)
            suffix = f": {detail}" if detail else "."
            raise PublishError(f"skopeo login to GHCR failed{suffix}")

        expected_manifest_digest: str | None = None
        local_identity: tuple[str, list[str]] | None = None
        for idx, tag in enumerate(tags_to_publish):
            target_ref = f"{validated_registry}/{validated_repo}:{tag}"

            # Pre-flight check: never overwrite an existing destination tag with a different image.
            # Compare invariant Image Config digest + ordered rootfs.diff_ids (stable across
            # docker-archive -> remote gzip/OCI manifest conversion).
            preflight_res = subprocess.run(
                _build_skopeo_cmd(
                    [
                        "inspect",
                        "--authfile",
                        str(authfile),
                        "--format",
                        "{{.Digest}}",
                        f"docker://{target_ref}",
                    ],
                    skopeo_image=validated_skopeo_image,
                    mount_dirs=mount_dirs,
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            if preflight_res.returncode == 0:
                existing_digest = preflight_res.stdout.strip()
                if not DIGEST_RE.fullmatch(existing_digest):
                    raise PublishError(
                        f"Existing GHCR tag {target_ref} returned an invalid digest: "
                        f"{existing_digest!r}."
                    )
                if local_identity is None:
                    _, local_cfg_digest, local_diff_ids = _inspect_image_identity(
                        f"docker-archive:{build_dir / 'image.tar'}",
                        authfile=None,
                        skopeo_image=validated_skopeo_image,
                        mount_dirs=mount_dirs,
                    )
                    manifest_path = build_dir / "rc-manifest.json"
                    if manifest_path.is_file():
                        rc_man = json.loads(manifest_path.read_text(encoding="utf-8"))
                        rc_img_id = rc_man.get("image_id")
                        if rc_img_id and rc_img_id != local_cfg_digest:
                            raise PublishError(
                                f"Local archive config digest ({local_cfg_digest}) does not match "
                                f"rc-manifest.json image_id ({rc_img_id})."
                            )
                    local_identity = (local_cfg_digest, local_diff_ids)
                _, remote_cfg_digest, remote_diff_ids = _inspect_image_identity(
                    f"docker://{target_ref}",
                    authfile=authfile,
                    skopeo_image=validated_skopeo_image,
                    mount_dirs=mount_dirs,
                )
                local_cfg_digest, local_diff_ids = local_identity
                if remote_cfg_digest != local_cfg_digest:
                    raise PublishError(
                        f"Refusing to overwrite existing GHCR tag {target_ref}: "
                        f"remote config digest {remote_cfg_digest!r} does not match approved RC "
                        f"config digest {local_cfg_digest!r}."
                    )
                if remote_diff_ids != local_diff_ids:
                    raise PublishError(
                        f"Refusing to overwrite existing GHCR tag {target_ref}: "
                        "remote rootfs.diff_ids layers do not match approved RC layers."
                    )
                inspected_digest = existing_digest
            else:
                tmp_digest_file = tmpdir / f"copied-digest-{idx}.txt"
                copy_res = subprocess.run(
                    _build_skopeo_cmd(
                        [
                            "copy",
                            "--authfile",
                            str(authfile),
                            "--digestfile",
                            str(tmp_digest_file),
                            f"docker-archive:{build_dir / 'image.tar'}",
                            f"docker://{target_ref}",
                        ],
                        skopeo_image=validated_skopeo_image,
                        mount_dirs=mount_dirs,
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if copy_res.returncode != 0:
                    detail = redact_sensitive(copy_res.stderr, sensitive_values=secrets)
                    suffix = f": {detail}" if detail else "."
                    raise PublishError(f"skopeo copy to GHCR failed{suffix}")

                if not tmp_digest_file.is_file():
                    raise PublishError("skopeo copy did not produce a manifest digest file.")
                copied_digest = tmp_digest_file.read_text(encoding="utf-8").strip()
                if not DIGEST_RE.fullmatch(copied_digest):
                    raise PublishError(
                        f"skopeo copy produced an invalid OCI manifest digest: {copied_digest!r}."
                    )

                inspect_res = subprocess.run(
                    _build_skopeo_cmd(
                        [
                            "inspect",
                            "--authfile",
                            str(authfile),
                            "--format",
                            "{{.Digest}}",
                            f"docker://{target_ref}",
                        ],
                        skopeo_image=validated_skopeo_image,
                        mount_dirs=mount_dirs,
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if inspect_res.returncode != 0:
                    detail = redact_sensitive(inspect_res.stderr, sensitive_values=secrets)
                    suffix = f": {detail}" if detail else "."
                    raise PublishError(f"skopeo inspect remote digest verification failed{suffix}")

                inspected_digest = inspect_res.stdout.strip()
                if not DIGEST_RE.fullmatch(inspected_digest) or copied_digest != inspected_digest:
                    raise PublishError(
                        "Published OCI manifest digest mismatch "
                        f"(copied={copied_digest!r}, remote={inspected_digest!r})."
                    )

            if expected_manifest_digest is None:
                expected_manifest_digest = inspected_digest
            elif inspected_digest != expected_manifest_digest:
                raise PublishError(
                    "Published tag digest mismatch across promoted tags "
                    f"({expected_manifest_digest!r} != {inspected_digest!r})."
                )
            remote_manifest_digest = inspected_digest
    finally:
        _cleanup_auth_dir(tmpdir, authfile)

    immutable_ref = f"{validated_registry}/{validated_repo}@{remote_manifest_digest}"
    (build_dir / "ghcr-published-digest.txt").write_text(
        f"{remote_manifest_digest}\n",
        encoding="utf-8",
    )
    (build_dir / "ghcr-published-image.txt").write_text(
        f"{immutable_ref}\n",
        encoding="utf-8",
    )
    return immutable_ref


def main() -> int:
    try:
        registry_host = os.environ.get("GHCR_REGISTRY", APPROVED_GHCR_REGISTRY).strip()
        repository = os.environ.get("GHCR_REPOSITORY", APPROVED_GHCR_REPOSITORY).strip()
        # Prefer explicit frozen release source commit over reserved runner GITHUB_SHA
        # (which holds main HEAD when release-ghcr.yml is dispatched from main).
        commit_sha = (
            os.environ.get("RELEASE_SOURCE_COMMIT_SHA") or os.environ.get("GITHUB_SHA") or ""
        ).strip()
        release_tag = os.environ.get("RELEASE_TAG")
        actor = os.environ.get("GITHUB_ACTOR")
        token = os.environ.get("GITHUB_TOKEN")
        expected_archive_sha256 = os.environ.get("EXPECTED_IMAGE_TAR_SHA256")
        expected_commit_sha = os.environ.get("EXPECTED_SOURCE_COMMIT_SHA")
        workflow_run_id = os.environ.get("GITHUB_RUN_ID")
        expected_workflow_run_id = os.environ.get("EXPECTED_WORKFLOW_RUN_ID")
        expected_rc_workflow_run_id = os.environ.get("EXPECTED_RC_WORKFLOW_RUN_ID")
        skopeo_image = os.environ.get("SKOPEO_IMAGE")
        if not commit_sha:
            raise PublishError(
                "Missing required GHCR publication variable: RELEASE_SOURCE_COMMIT_SHA."
            )
        if expected_archive_sha256 is None:
            raise PublishError(
                "Missing required cross-job archive checksum: EXPECTED_IMAGE_TAR_SHA256."
            )
        immutable_ref = publish_archive_to_ghcr(
            build_dir=Path("_build"),
            registry_host=registry_host,
            repository=repository,
            commit_sha=commit_sha,
            actor=actor,
            token=token,
            release_tag=release_tag,
            expected_archive_sha256=expected_archive_sha256,
            expected_commit_sha=expected_commit_sha,
            workflow_run_id=workflow_run_id,
            expected_workflow_run_id=expected_workflow_run_id,
            expected_rc_workflow_run_id=expected_rc_workflow_run_id,
            skopeo_image=skopeo_image,
        )
    except PublishError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"OK: Published verified GHCR release {immutable_ref}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
