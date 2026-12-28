"""Offline unit tests for scripts/ci/publish_ghcr_release.py."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "publish_ghcr_release.py"

_SPEC = importlib.util.spec_from_file_location("publish_ghcr_release", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["publish_ghcr_release"] = _MOD
_SPEC.loader.exec_module(_MOD)

VALID_COMMIT_SHA = "489c923a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e"
VALID_MANIFEST_DIGEST = "sha256:" + ("a1b2c3d4" * 8)
OTHER_MANIFEST_DIGEST = "sha256:" + ("f9e8d7c6" * 8)
ACTOR = "idsiaducki"
FAKE_TOKEN = "ghs_FakeShortLivedGitHubActionsToken987654321"


def _prepare_build_dir(tmp_path: Path) -> Path:
    build_dir = tmp_path / "_build"
    build_dir.mkdir(parents=True, exist_ok=True)
    tar_bytes = b"fake-oci-tarball-bytes-distinct-from-manifest-digest"
    (build_dir / "image.tar").write_bytes(tar_bytes)
    tar_sha = hashlib.sha256(tar_bytes).hexdigest()
    (build_dir / "image.tar.sha256").write_text(f"{tar_sha}  _build/image.tar\n", encoding="utf-8")
    (build_dir / "sbom-image.cdx.json").write_text('{"bomFormat":"CycloneDX"}\n', encoding="utf-8")
    (build_dir / "sbom-image.cdx.json.sha256").write_text(
        f"{'0' * 64}  _build/sbom-image.cdx.json\n", encoding="utf-8"
    )
    (build_dir / "trivy-image.json").write_text('{"Results":[]}\n', encoding="utf-8")
    (build_dir / "provenance.json").write_text('{"_type":"in-toto"}\n', encoding="utf-8")
    return build_dir


def _completed(
    args: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=args, returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_ghcr_destination_sha_and_tag_validation() -> None:
    assert _MOD.validate_ghcr_destination("ghcr.io", "idsiaducki/sas-ram-mcp") == (
        "ghcr.io",
        "idsiaducki/sas-ram-mcp",
    )
    for bad_reg in ("", "https://ghcr.io", "docker.io", "ghcr.io.evil.example"):
        with pytest.raises(_MOD.PublishError, match="GHCR registry"):
            _MOD.validate_ghcr_destination(bad_reg, "idsiaducki/sas-ram-mcp")

    for bad_repo in (
        "",
        "idsiaducki/sas-ram-mcp:latest",
        "other/sas-ram-mcp",
        "ghcr.io/idsiaducki/sas-ram-mcp",
    ):
        with pytest.raises(_MOD.PublishError, match="GHCR repository"):
            _MOD.validate_ghcr_destination("ghcr.io", bad_repo)

    assert _MOD.validate_commit_sha(VALID_COMMIT_SHA) == VALID_COMMIT_SHA
    for bad_sha in ("", "489c923", VALID_COMMIT_SHA.upper(), "latest"):
        with pytest.raises(_MOD.PublishError, match="commit SHA"):
            _MOD.validate_commit_sha(bad_sha)

    assert _MOD.validate_release_tag(None) is None
    assert _MOD.validate_release_tag("v1.0.0") == "v1.0.0"
    for bad_tag in ("latest", "v1.0", "1.0.0", "v1.0.0-rc1"):
        with pytest.raises(_MOD.PublishError, match="release tag"):
            _MOD.validate_release_tag(bad_tag)


def test_archive_integrity_tamper_fails_closed_before_login(tmp_path: Path) -> None:
    build_dir = _prepare_build_dir(tmp_path)
    (build_dir / "image.tar").write_bytes(b"tampered-archive-bytes")
    with (
        patch.object(_MOD.subprocess, "run") as mock_run,
        pytest.raises(_MOD.PublishError, match="Archive integrity failure"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=build_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
        )
    mock_run.assert_not_called()


def test_successful_same_artifact_promotion_and_cleanup(tmp_path: Path) -> None:
    build_dir = _prepare_build_dir(tmp_path)
    tar_sha = "sha256:" + hashlib.sha256((build_dir / "image.tar").read_bytes()).hexdigest()
    assert tar_sha != VALID_MANIFEST_DIGEST

    observed_auth_paths: list[Path] = []
    observed_modes: list[tuple[int, int]] = []
    copied_targets: list[str] = []
    published_tags: set[str] = set()

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        authfile = Path(cmd[cmd.index("--authfile") + 1])
        observed_auth_paths.append(authfile)
        observed_modes.append(
            (
                stat.S_IMODE(authfile.parent.stat().st_mode),
                stat.S_IMODE(authfile.stat().st_mode),
            )
        )
        for arg in cmd:
            assert FAKE_TOKEN not in arg
            assert "tls-verify=false" not in arg.lower()
            assert "insecure" not in arg.lower()

        if cmd[1] == "login":
            assert kwargs.get("input") == FAKE_TOKEN
            assert "--password-stdin" in cmd
            return _completed(cmd, returncode=0)
        if cmd[1] == "copy":
            assert "input" not in kwargs
            assert cmd[-2] == f"docker-archive:{build_dir.resolve() / 'image.tar'}"
            assert ":latest" not in cmd[-1]
            copied_targets.append(cmd[-1])
            published_tags.add(cmd[-1])
            Path(cmd[cmd.index("--digestfile") + 1]).write_text(
                f"{VALID_MANIFEST_DIGEST}\n", encoding="utf-8"
            )
            return _completed(cmd, returncode=0)
        if cmd[1] == "inspect":
            if cmd[-1] not in published_tags:
                return _completed(cmd, returncode=1, stderr="manifest unknown")
            return _completed(cmd, returncode=0, stdout=f"{VALID_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with patch.object(_MOD.subprocess, "run", side_effect=_fake_run):
        ref = _MOD.publish_archive_to_ghcr(
            build_dir=build_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            release_tag="v1.0.0",
        )

    expected_ref = f"ghcr.io/idsiaducki/sas-ram-mcp@{VALID_MANIFEST_DIGEST}"
    assert ref == expected_ref
    assert copied_targets == [
        f"docker://ghcr.io/idsiaducki/sas-ram-mcp:sha-{VALID_COMMIT_SHA}",
        "docker://ghcr.io/idsiaducki/sas-ram-mcp:v1.0.0",
    ]
    assert (build_dir / "ghcr-published-image.txt").read_text(
        encoding="utf-8"
    ) == f"{expected_ref}\n"
    assert (build_dir / "ghcr-published-digest.txt").read_text(encoding="utf-8") == (
        f"{VALID_MANIFEST_DIGEST}\n"
    )
    for dir_mode, file_mode in observed_modes:
        assert dir_mode == 0o700
        assert file_mode == 0o600
    for authfile in observed_auth_paths:
        assert not authfile.exists()
        assert not authfile.parent.exists()


def test_auth_failure_redacts_token_and_digest_mismatch_fails_closed(tmp_path: Path) -> None:
    build_dir = _prepare_build_dir(tmp_path / "auth_fail")
    basic_b64 = base64.b64encode(f"{ACTOR}:{FAKE_TOKEN}".encode()).decode("ascii")
    auth_dirs: list[Path] = []

    def _fail_login(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        auth_dirs.append(Path(cmd[cmd.index("--authfile") + 1]).parent)
        return _completed(
            cmd,
            returncode=1,
            stderr=f"denied token={FAKE_TOKEN} Authorization: Basic {basic_b64}",
        )

    with (
        patch.object(_MOD.subprocess, "run", side_effect=_fail_login),
        pytest.raises(_MOD.PublishError) as exc_info,
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=build_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
        )
    assert FAKE_TOKEN not in str(exc_info.value)
    assert basic_b64 not in str(exc_info.value)
    assert not (build_dir / "ghcr-published-image.txt").exists()
    assert not (build_dir / "ghcr-published-digest.txt").exists()
    for d in auth_dirs:
        assert not d.exists()

    # Remote digest mismatch fails closed
    mismatch_dir = _prepare_build_dir(tmp_path / "mismatch")
    mismatch_copied: set[str] = set()

    def _mismatch(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "login":
            return _completed(cmd, returncode=0)
        if cmd[1] == "copy":
            mismatch_copied.add(cmd[-1])
            Path(cmd[cmd.index("--digestfile") + 1]).write_text(
                f"{VALID_MANIFEST_DIGEST}\n", encoding="utf-8"
            )
            return _completed(cmd, returncode=0)
        if cmd[1] == "inspect":
            if cmd[-1] not in mismatch_copied:
                return _completed(cmd, returncode=1, stderr="manifest unknown")
            return _completed(cmd, returncode=0, stdout=f"{OTHER_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with (
        patch.object(_MOD.subprocess, "run", side_effect=_mismatch),
        pytest.raises(_MOD.PublishError, match="digest mismatch"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=mismatch_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
        )
    assert not (mismatch_dir / "ghcr-published-image.txt").exists()
    assert not (mismatch_dir / "ghcr-published-digest.txt").exists()


def test_cross_job_archive_checksum_and_workflow_run_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    build_dir = _prepare_build_dir(tmp_path)
    valid_tar_sha = (build_dir / "image.tar.sha256").read_text(encoding="utf-8").strip().split()[0]

    # 1. Missing or malformed cross-job checksum fails closed before login
    for bad_expected in ("", "not-a-sha256", valid_tar_sha[:-1], valid_tar_sha.upper()):
        with (
            patch.object(_MOD.subprocess, "run") as mock_run,
            pytest.raises(_MOD.PublishError, match="Cross-job archive checksum"),
        ):
            _MOD.publish_archive_to_ghcr(
                build_dir=build_dir,
                registry_host="ghcr.io",
                repository="idsiaducki/sas-ram-mcp",
                commit_sha=VALID_COMMIT_SHA,
                actor=ACTOR,
                token=FAKE_TOKEN,
                expected_archive_sha256=bad_expected,
            )
        mock_run.assert_not_called()

    # 2. Both image.tar and image.tar.sha256 replaced together still fails against job output
    tampered_dir = _prepare_build_dir(tmp_path / "both_replaced")
    tampered_bytes = b"attacker-replaced-archive-with-matching-bundle-shafile"
    (tampered_dir / "image.tar").write_bytes(tampered_bytes)
    tampered_sha = hashlib.sha256(tampered_bytes).hexdigest()
    (tampered_dir / "image.tar.sha256").write_text(
        f"{tampered_sha}  _build/image.tar\n", encoding="utf-8"
    )
    with (
        patch.object(_MOD.subprocess, "run") as mock_run,
        pytest.raises(_MOD.PublishError, match="Cross-job archive integrity failure"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=tampered_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            expected_archive_sha256=valid_tar_sha,
        )
    mock_run.assert_not_called()

    # 3. Cross-job source commit or workflow run ID mismatch fails closed
    with (
        patch.object(_MOD.subprocess, "run") as mock_run,
        pytest.raises(_MOD.PublishError, match="source commit mismatch"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=build_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            expected_archive_sha256=valid_tar_sha,
            expected_commit_sha="0" * 40,
        )
    mock_run.assert_not_called()

    with (
        patch.object(_MOD.subprocess, "run") as mock_run,
        pytest.raises(_MOD.PublishError, match="workflow run mismatch"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=build_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            expected_archive_sha256=valid_tar_sha,
            expected_commit_sha=VALID_COMMIT_SHA,
            workflow_run_id="999999",
            expected_workflow_run_id="123456",
        )
    mock_run.assert_not_called()

    # 4. main() requires EXPECTED_IMAGE_TAR_SHA256
    monkeypatch.setenv("GITHUB_SHA", VALID_COMMIT_SHA)
    monkeypatch.setenv("GITHUB_ACTOR", ACTOR)
    monkeypatch.setenv("GITHUB_TOKEN", FAKE_TOKEN)
    monkeypatch.delenv("EXPECTED_IMAGE_TAR_SHA256", raising=False)
    assert _MOD.main() == 1


def test_pinned_skopeo_container_invocation_and_existing_tag_safety(tmp_path: Path) -> None:
    pinned_skopeo = "quay.io/skopeo/stable:v1.18.0@sha256:" + ("c" * 64)

    # 1. Unpinned SKOPEO_IMAGE fails closed before any subprocess call
    build_dir = _prepare_build_dir(tmp_path / "unpinned")
    with (
        patch.object(_MOD.subprocess, "run") as mock_run,
        pytest.raises(_MOD.PublishError, match="SKOPEO_IMAGE must be pinned"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=build_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            skopeo_image="quay.io/skopeo/stable:v1.18.0",
        )
    mock_run.assert_not_called()

    # 2. Pinned SKOPEO_IMAGE runs podman with Skopeo subcommands directly (never python3)
    podman_dir = _prepare_build_dir(tmp_path / "podman")
    podman_cmds: list[list[str]] = []
    copied: set[str] = set()

    def _fake_podman(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        podman_cmds.append(cmd)
        assert cmd[:3] == ["podman", "run", "--rm"]
        assert "--userns=keep-id" in cmd
        assert "python3" not in cmd
        assert FAKE_TOKEN not in " ".join(cmd)
        img_idx = cmd.index(pinned_skopeo)
        subcmd = cmd[img_idx + 1]
        if subcmd == "login":
            assert "--interactive" in cmd[:img_idx]
            assert kwargs.get("input") == FAKE_TOKEN
            return _completed(cmd, returncode=0)
        if subcmd == "copy":
            assert "--interactive" not in cmd[:img_idx]
            copied.add(cmd[-1])
            Path(cmd[cmd.index("--digestfile") + 1]).write_text(
                f"{VALID_MANIFEST_DIGEST}\n", encoding="utf-8"
            )
            return _completed(cmd, returncode=0)
        if subcmd == "inspect":
            if cmd[-1] not in copied:
                return _completed(cmd, returncode=1, stderr="manifest unknown")
            return _completed(cmd, returncode=0, stdout=f"{VALID_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with patch.object(_MOD.subprocess, "run", side_effect=_fake_podman):
        ref = _MOD.publish_archive_to_ghcr(
            build_dir=podman_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            release_tag="v1.0.0",
            skopeo_image=pinned_skopeo,
        )
    assert ref == f"ghcr.io/idsiaducki/sas-ram-mcp@{VALID_MANIFEST_DIGEST}"
    assert len(podman_cmds) >= 5

    # 3. Existing destination tag with DIFFERENT manifest representation (docker-archive vs
    # remote gzipped manifest) but IDENTICAL config digest & rootfs.diff_ids -> idempotent pass
    import json

    cfg_digest = "sha256:" + ("3a7ff8ce" * 8)
    other_cfg_digest = "sha256:" + ("99999999" * 8)
    layer_diff_ids = ["sha256:" + ("aa" * 32), "sha256:" + ("bb" * 32)]
    other_layer_diff_ids = ["sha256:" + ("aa" * 32), "sha256:" + ("cc" * 32)]

    def _raw_manifest(config_d: str, media_type: str, layer_mt: str) -> str:
        return json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": media_type,
                "config": {"digest": config_d, "size": 100},
                "layers": [
                    {"mediaType": layer_mt, "digest": "sha256:" + ("11" * 32), "size": 10},
                    {"mediaType": layer_mt, "digest": "sha256:" + ("22" * 32), "size": 20},
                ],
            }
        )

    def _config_json(diffs: list[str]) -> str:
        return json.dumps({"rootfs": {"type": "layers", "diff_ids": diffs}})

    idem_dir = _prepare_build_dir(tmp_path / "idempotent")
    copy_called = False

    def _already_published_diff_manifest(
        cmd: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        nonlocal copy_called
        if cmd[1] == "login":
            return _completed(cmd, returncode=0)
        if cmd[1] == "copy":
            copy_called = True
            return _completed(cmd, returncode=0)
        if cmd[1] == "inspect":
            if "--raw" in cmd:
                if cmd[-1].startswith("docker-archive:"):
                    return _completed(
                        cmd,
                        stdout=_raw_manifest(
                            cfg_digest,
                            "application/vnd.oci.image.manifest.v1+json",
                            "application/vnd.oci.image.layer.v1.tar",
                        ),
                    )
                return _completed(
                    cmd,
                    stdout=_raw_manifest(
                        cfg_digest,
                        "application/vnd.docker.distribution.manifest.v2+json",
                        "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    ),
                )
            if "--config" in cmd:
                return _completed(cmd, stdout=_config_json(layer_diff_ids))
            return _completed(cmd, returncode=0, stdout=f"{VALID_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with patch.object(_MOD.subprocess, "run", side_effect=_already_published_diff_manifest):
        ref_idem = _MOD.publish_archive_to_ghcr(
            build_dir=idem_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            release_tag="v1.0.0",
        )
    assert ref_idem == f"ghcr.io/idsiaducki/sas-ram-mcp@{VALID_MANIFEST_DIGEST}"
    assert copy_called is False

    # 4. Existing destination tag with DIFFERENT image config fails closed without overwriting
    conflict_dir = _prepare_build_dir(tmp_path / "conflict_cfg")
    conflict_copy_called = False

    def _conflicting_config(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal conflict_copy_called
        if cmd[1] == "login":
            return _completed(cmd, returncode=0)
        if cmd[1] == "copy":
            conflict_copy_called = True
            return _completed(cmd, returncode=0)
        if cmd[1] == "inspect":
            if "--raw" in cmd:
                d = cfg_digest if cmd[-1].startswith("docker-archive:") else other_cfg_digest
                return _completed(
                    cmd,
                    stdout=_raw_manifest(
                        d,
                        "application/vnd.docker.distribution.manifest.v2+json",
                        "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    ),
                )
            if "--config" in cmd:
                return _completed(cmd, stdout=_config_json(layer_diff_ids))
            return _completed(cmd, returncode=0, stdout=f"{OTHER_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with (
        patch.object(_MOD.subprocess, "run", side_effect=_conflicting_config),
        pytest.raises(_MOD.PublishError, match="remote config digest"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=conflict_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            release_tag="v1.0.0",
        )
    assert conflict_copy_called is False

    # 5. Existing destination tag with DIFFERENT rootfs.diff_ids layers fails closed
    conflict_layers_dir = _prepare_build_dir(tmp_path / "conflict_layers")
    conflict_layers_copy = False

    def _conflicting_layers(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal conflict_layers_copy
        if cmd[1] == "login":
            return _completed(cmd, returncode=0)
        if cmd[1] == "copy":
            conflict_layers_copy = True
            return _completed(cmd, returncode=0)
        if cmd[1] == "inspect":
            if "--raw" in cmd:
                return _completed(
                    cmd,
                    stdout=_raw_manifest(
                        cfg_digest,
                        "application/vnd.docker.distribution.manifest.v2+json",
                        "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    ),
                )
            if "--config" in cmd:
                diffs = (
                    layer_diff_ids
                    if cmd[-1].startswith("docker-archive:")
                    else other_layer_diff_ids
                )
                return _completed(cmd, stdout=_config_json(diffs))
            return _completed(cmd, returncode=0, stdout=f"{OTHER_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with (
        patch.object(_MOD.subprocess, "run", side_effect=_conflicting_layers),
        pytest.raises(_MOD.PublishError, match="rootfs.diff_ids layers"),
    ):
        _MOD.publish_archive_to_ghcr(
            build_dir=conflict_layers_dir,
            registry_host="ghcr.io",
            repository="idsiaducki/sas-ram-mcp",
            commit_sha=VALID_COMMIT_SHA,
            actor=ACTOR,
            token=FAKE_TOKEN,
            release_tag="v1.0.0",
        )
    assert conflict_layers_copy is False


def test_release_ghcr_4_regression_main_head_differs_from_frozen_source_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reproduce Release GHCR #4: runner GITHUB_SHA (main HEAD) differs from frozen v1.0.0 SHA,
    while RELEASE_SOURCE_COMMIT_SHA, provenance.json, and rc-manifest.json all match."""
    import json

    frozen_sha = "6ab01a956e80dbfbece3030681744e06f4f6246b"
    main_head_sha = "9c279ea111111111111111111111111111111111"
    rc_run_id = "52349608829"
    promo_run_id = "999888777"

    build_dir = _prepare_build_dir(tmp_path)
    tar_sha = (build_dir / "image.tar.sha256").read_text(encoding="utf-8").strip().split()[0]
    (build_dir / "provenance.json").write_text(
        json.dumps(
            {
                "schema": "slsa-compatible-provenance-metadata/v1",
                "subject": {"digest": {"sha256": tar_sha}},
                "buildDefinition": {"externalParameters": {"source_commit_sha": frozen_sha}},
                "runDetails": {"builder": {"id": f"github-actions:{rc_run_id}"}},
            }
        ),
        encoding="utf-8",
    )
    (build_dir / "rc-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_commit_sha": frozen_sha,
                "release_tag": "v1.0.0",
                "rc_workflow_run_id": rc_run_id,
                "image_artifact_sha256": tar_sha,
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GHCR_REGISTRY", "ghcr.io")
    monkeypatch.setenv("GHCR_REPOSITORY", "idsiaducki/sas-ram-mcp")
    monkeypatch.setenv("GITHUB_SHA", main_head_sha)
    monkeypatch.setenv("RELEASE_SOURCE_COMMIT_SHA", frozen_sha)
    monkeypatch.setenv("EXPECTED_SOURCE_COMMIT_SHA", frozen_sha)
    monkeypatch.setenv("RELEASE_TAG", "v1.0.0")
    monkeypatch.setenv("GITHUB_ACTOR", ACTOR)
    monkeypatch.setenv("GITHUB_TOKEN", FAKE_TOKEN)
    monkeypatch.setenv("EXPECTED_IMAGE_TAR_SHA256", tar_sha)
    monkeypatch.setenv("GITHUB_RUN_ID", promo_run_id)
    monkeypatch.setenv("EXPECTED_WORKFLOW_RUN_ID", promo_run_id)
    monkeypatch.setenv("EXPECTED_RC_WORKFLOW_RUN_ID", rc_run_id)
    monkeypatch.delenv("SKOPEO_IMAGE", raising=False)

    copied_targets: list[str] = []
    published: set[str] = set()

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "login":
            return _completed(cmd, returncode=0)
        if cmd[1] == "copy":
            copied_targets.append(cmd[-1])
            published.add(cmd[-1])
            Path(cmd[cmd.index("--digestfile") + 1]).write_text(
                f"{VALID_MANIFEST_DIGEST}\n", encoding="utf-8"
            )
            return _completed(cmd, returncode=0)
        if cmd[1] == "inspect":
            if cmd[-1] not in published:
                return _completed(cmd, returncode=1, stderr="manifest unknown")
            return _completed(cmd, returncode=0, stdout=f"{VALID_MANIFEST_DIGEST}\n")
        raise AssertionError(cmd)

    with patch.object(_MOD.subprocess, "run", side_effect=_fake_run):
        assert _MOD.main() == 0

    # Published tag MUST use frozen_sha, NEVER main_head_sha
    assert copied_targets == [
        f"docker://ghcr.io/idsiaducki/sas-ram-mcp:sha-{frozen_sha}",
        "docker://ghcr.io/idsiaducki/sas-ram-mcp:v1.0.0",
    ]
    assert all(main_head_sha not in t for t in copied_targets)

    # Genuine mismatch in provenance source_commit_sha MUST fail closed before login
    (build_dir / "provenance.json").write_text(
        json.dumps(
            {
                "schema": "slsa-compatible-provenance-metadata/v1",
                "subject": {"digest": {"sha256": tar_sha}},
                "buildDefinition": {"externalParameters": {"source_commit_sha": "0" * 40}},
                "runDetails": {"builder": {"id": f"github-actions:{rc_run_id}"}},
            }
        ),
        encoding="utf-8",
    )
    with patch.object(_MOD.subprocess, "run") as mock_run:
        assert _MOD.main() == 1
    mock_run.assert_not_called()

    # Genuine mismatch in rc-manifest.json source_commit_sha MUST fail closed before login
    (build_dir / "provenance.json").write_text(
        json.dumps(
            {
                "schema": "slsa-compatible-provenance-metadata/v1",
                "subject": {"digest": {"sha256": tar_sha}},
                "buildDefinition": {"externalParameters": {"source_commit_sha": frozen_sha}},
                "runDetails": {"builder": {"id": f"github-actions:{rc_run_id}"}},
            }
        ),
        encoding="utf-8",
    )
    (build_dir / "rc-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_commit_sha": "0" * 40,
                "release_tag": "v1.0.0",
                "rc_workflow_run_id": rc_run_id,
                "image_artifact_sha256": tar_sha,
            }
        ),
        encoding="utf-8",
    )
    with patch.object(_MOD.subprocess, "run") as mock_run:
        assert _MOD.main() == 1
    mock_run.assert_not_called()
