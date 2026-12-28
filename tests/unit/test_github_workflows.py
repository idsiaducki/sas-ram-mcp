"""Static security and architecture tests for GitHub Actions CI/CD workflows and Dockerfile."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
PREPARE_RC_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "prepare-release-candidate.yml"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release-ghcr.yml"
DOCKERFILE = REPO_ROOT / "Dockerfile"
GITLEAKS_CONFIG = REPO_ROOT / ".gitleaks.toml"

PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
PINNED_IMAGE_DIGEST_RE = re.compile(r"^[^:\s]+:[^@\s]+@sha256:[0-9a-f]{64}$")
SHA40_RE = re.compile(r"\b[0-9a-f]{40}\b")


def _load_yaml(path: Path) -> dict[str, Any]:
    assert path.is_file(), f"Missing workflow file: {path}"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _workflow_triggers(wf: dict[str, Any]) -> dict[str, Any]:
    # PyYAML 1.1 parses unquoted `on:` as boolean True
    triggers = wf.get("on", wf.get(True))
    assert isinstance(triggers, dict)
    return triggers


def _collect_uses(wf: dict[str, Any]) -> list[str]:
    uses_list: list[str] = []
    for job in wf.get("jobs", {}).values():
        for step in job.get("steps", []):
            if isinstance(step, dict) and "uses" in step:
                uses_list.append(str(step["uses"]))
    return uses_list


def test_all_github_actions_pinned_by_full_40_char_sha() -> None:
    for wf_path in (CI_WORKFLOW, PREPARE_RC_WORKFLOW, RELEASE_WORKFLOW):
        wf = _load_yaml(wf_path)
        uses_list = _collect_uses(wf)
        assert uses_list, f"No actions found in {wf_path.name}"
        for ref in uses_list:
            assert PINNED_ACTION_RE.fullmatch(ref), (
                f"Unpinned GitHub Action in {wf_path.name}: {ref!r} (must use full 40-char SHA)"
            )


def test_ci_workflow_triggers_least_privilege_and_security_gates() -> None:
    raw = CI_WORKFLOW.read_text(encoding="utf-8")
    wf = _load_yaml(CI_WORKFLOW)
    triggers = _workflow_triggers(wf)

    assert "pull_request" in triggers
    assert "push" in triggers
    assert "workflow_dispatch" in triggers
    assert "pull_request_target" not in triggers

    assert wf["permissions"] == {"contents": "read"}
    jobs = wf["jobs"]
    assert set(jobs.keys()) == {"static-validation", "security", "tests", "container-security"}
    for job_name, job in jobs.items():
        assert job.get("permissions") == {"contents": "read"}, f"{job_name} must be read-only"

    assert "packages: write" not in raw
    assert "id-token: write" not in raw
    assert "kubectl" not in raw
    assert "--ignore-unfixed" not in raw
    assert ":latest" not in raw
    assert "gitleaks" in raw
    assert "bandit" in raw
    assert "pip-audit" in raw
    assert "evaluate_container_vulnerabilities.py" in raw
    assert "generate_provenance.sh" in raw
    assert "cyclonedx" in raw
    assert "CRITICAL,HIGH" in raw


def test_prepare_rc_workflow_builds_once_without_publishing() -> None:
    raw = PREPARE_RC_WORKFLOW.read_text(encoding="utf-8")
    wf = _load_yaml(PREPARE_RC_WORKFLOW)
    triggers = _workflow_triggers(wf)

    assert list(triggers.keys()) == ["workflow_dispatch"]
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert {"release_tag", "authorize_rc"}.issubset(inputs.keys())
    assert wf["permissions"] == {"contents": "read"}
    assert wf["concurrency"]["cancel-in-progress"] is False

    jobs = wf["jobs"]
    assert set(jobs.keys()) == {"prepare-rc"}
    rc_job = jobs["prepare-rc"]
    assert rc_job["permissions"] == {"contents": "read"}
    rc_script = "\n".join(str(s.get("run", "")) for s in rc_job["steps"])
    assert "PREPARE-RELEASE-CANDIDATE" in rc_script
    assert "docker buildx build" in rc_script
    assert "evaluate_container_vulnerabilities.py" in rc_script
    assert "rc-manifest.json" in rc_script
    assert "verified-rc-bundle" in raw
    assert "retention-days: 30" in raw
    assert "packages: write" not in raw
    assert "id-token: write" not in raw
    assert "skopeo" not in raw.lower()
    assert "kubectl" not in raw
    assert "--ignore-unfixed" not in raw
    assert ":latest" not in raw


def test_release_workflow_manual_only_clearance_gated_and_same_artifact_promotion() -> None:
    raw = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    wf = _load_yaml(RELEASE_WORKFLOW)
    triggers = _workflow_triggers(wf)

    # Manual workflow_dispatch ONLY (never on push or pull_request)
    assert list(triggers.keys()) == ["workflow_dispatch"]
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert "release_tag" in inputs
    assert "rc_run_id" in inputs
    assert "approval_mode" in inputs
    assert "authorize_release" in inputs

    # Zero default workflow permissions; strictly scoped per job
    assert wf["permissions"] == {}

    # Release concurrency serializes per ref without cancelling in-progress publication
    conc = wf["concurrency"]
    assert conc["group"] == "release-ghcr-${{ inputs.release_tag || github.ref }}"
    assert conc["cancel-in-progress"] is False

    jobs = wf["jobs"]
    assert set(jobs.keys()) == {"verify-approved-rc", "publish-ghcr", "attest-and-sign"}

    # No rebuild allowed anywhere in release-ghcr.yml
    assert "docker build" not in raw

    verify_job = jobs["verify-approved-rc"]
    assert verify_job["permissions"] == {
        "contents": "read",
        "actions": "read",
        "pull-requests": "read",
    }
    assert set(verify_job["outputs"].keys()) == {
        "image_tar_sha256",
        "source_commit_sha",
        "workflow_run_id",
        "rc_workflow_run_id",
    }
    verify_script = "\n".join(str(s.get("run", "")) for s in verify_job["steps"])
    assert "PUBLISH-GHCR-RELEASE" in verify_script
    assert "PUBLISH-GHCR-MAINTAINER-APPROVED" in verify_script
    assert 'REF_TYPE}" = "tag"' in verify_script
    assert "evaluate_container_vulnerabilities.py" in verify_script
    assert "validate_vex_clearance.py" in verify_script
    assert "--mode public-release" in verify_script
    assert "--approval-mode" in verify_script
    assert "--expected-rc-run-id" in verify_script
    assert "--approval-evidence" in verify_script
    assert "--rc-origin" in verify_script
    assert "--rc-manifest" in verify_script
    assert "--image-tar" in verify_script
    assert "verify_rc_run_origin" in verify_script
    assert "evaluate_github_approval_evidence" in verify_script
    assert "evaluate_github_maintainer_approval_evidence" in verify_script
    assert "sha256sum -c _build/image.tar.sha256" in verify_script

    # RC origin verification must run BEFORE actions/download-artifact
    step_names = [str(s.get("name", "")) for s in verify_job["steps"]]
    origin_idx = next(i for i, n in enumerate(step_names) if "originating RC workflow run" in n)
    dl_idx = next(
        i for i, n in enumerate(step_names) if "Download immutable verified-rc-bundle" in n
    )
    assert origin_idx < dl_idx, "RC workflow origin must be verified before downloading artifacts"

    pub_job = jobs["publish-ghcr"]
    assert pub_job["needs"] == ["verify-approved-rc"]
    assert pub_job["runs-on"] == "ubuntu-latest"
    assert "container" not in pub_job
    assert pub_job["environment"] == "ghcr-release"
    assert pub_job["permissions"] == {
        "contents": "read",
        "actions": "read",
        "packages": "write",
    }
    pub_script = "\n".join(str(s.get("run", "")) for s in pub_job["steps"])
    assert "python3 scripts/ci/publish_ghcr_release.py" in pub_script
    assert "docker build" not in pub_script
    assert "docker push" not in pub_script
    assert "docker run" not in pub_script
    pub_step = next(
        s for s in pub_job["steps"] if "publish_ghcr_release.py" in str(s.get("run", ""))
    )
    assert pub_step["env"]["SKOPEO_IMAGE"] == "${{ env.SKOPEO_IMAGE }}"
    assert "GITHUB_SHA" not in pub_step["env"]
    assert (
        pub_step["env"]["RELEASE_SOURCE_COMMIT_SHA"]
        == "${{ needs.verify-approved-rc.outputs.source_commit_sha }}"
    )
    assert (
        pub_step["env"]["EXPECTED_IMAGE_TAR_SHA256"]
        == "${{ needs.verify-approved-rc.outputs.image_tar_sha256 }}"
    )
    assert (
        pub_step["env"]["EXPECTED_SOURCE_COMMIT_SHA"]
        == "${{ needs.verify-approved-rc.outputs.source_commit_sha }}"
    )
    assert (
        pub_step["env"]["EXPECTED_WORKFLOW_RUN_ID"]
        == "${{ needs.verify-approved-rc.outputs.workflow_run_id }}"
    )
    assert (
        pub_step["env"]["EXPECTED_RC_WORKFLOW_RUN_ID"]
        == "${{ needs.verify-approved-rc.outputs.rc_workflow_run_id }}"
    )

    sign_job = jobs["attest-and-sign"]
    assert set(sign_job["needs"]) == {"verify-approved-rc", "publish-ghcr"}
    assert sign_job["environment"] == "ghcr-release"
    assert sign_job["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }
    sign_script = "\n".join(str(s.get("run", "")) for s in sign_job["steps"])
    assert "_build/ghcr-published-digest.txt" in sign_script
    assert "_build/ghcr-published-image.txt" in sign_script
    assert "cosign" in raw.lower()
    assert "attest-build-provenance" in raw

    # attest-and-sign must authenticate to GHCR via GITHUB_TOKEN before attest-build-provenance
    sign_steps = sign_job["steps"]
    login_idx = next(
        i
        for i, s in enumerate(sign_steps)
        if 'docker login "${GHCR_REGISTRY}"' in str(s.get("run", ""))
    )
    attest_idx = next(
        i
        for i, s in enumerate(sign_steps)
        if str(s.get("uses", "")).startswith("actions/attest-build-provenance@")
    )
    cleanup_idx = next(
        i
        for i, s in enumerate(sign_steps)
        if 'docker logout "${GHCR_REGISTRY}"' in str(s.get("run", ""))
    )
    assert login_idx < attest_idx < cleanup_idx
    assert sign_steps[login_idx]["env"]["GITHUB_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"
    assert sign_steps[attest_idx]["with"]["push-to-registry"] is True
    assert sign_steps[cleanup_idx]["if"] == "always()"

    # Cosign runs as non-root UID 65532; must use explicit DOCKER_CONFIG + matching host UID
    cosign_step = next(s for s in sign_steps if '"${COSIGN_IMAGE}"' in str(s.get("run", "")))
    cosign_run = str(cosign_step["run"])
    assert "-e DOCKER_CONFIG=/docker-config" in cosign_run
    assert '-v "${tmp_cfg}:/docker-config:ro"' in cosign_run
    assert '--user "$(id -u):$(id -g)"' in cosign_run
    assert "/root/.docker" not in cosign_run

    # Global safety invariants
    assert "kubectl" not in raw
    assert "--ignore-unfixed" not in raw
    assert ":latest" not in raw
    assert "tls-verify=false" not in raw.lower()
    assert "secrets.GITHUB_TOKEN" in raw
    assert not re.search(r"secrets\.(?:[A-Z0-9_]*PAT|GH_TOKEN|CR_PAT)\b", raw)


def test_dockerfile_declares_oci_metadata_labels() -> None:
    content = DOCKERFILE.read_text(encoding="utf-8")
    assert "ARG SOURCE_COMMIT_SHA=unknown" in content
    assert 'org.opencontainers.image.source="https://github.com/idsiaducki/sas-ram-mcp"' in content
    assert "org.opencontainers.image.description=" in content
    assert 'org.opencontainers.image.licenses="Apache-2.0"' in content
    assert 'org.opencontainers.image.revision="${SOURCE_COMMIT_SHA}"' in content


def test_all_workflow_container_tool_images_are_digest_pinned() -> None:
    for wf_path in (CI_WORKFLOW, PREPARE_RC_WORKFLOW, RELEASE_WORKFLOW):
        wf = _load_yaml(wf_path)
        env = wf.get("env", {})
        image_keys = [k for k in env if k.endswith("_IMAGE")]
        assert image_keys, f"No *_IMAGE variables in {wf_path.name}"
        for key in image_keys:
            val = str(env[key])
            assert PINNED_IMAGE_DIGEST_RE.fullmatch(val), (
                f"{wf_path.name} env.{key} must be pinned by @sha256 digest, got {val!r}"
            )


def test_gitleaks_config_is_narrowly_scoped_and_free_of_commit_shas() -> None:
    assert not (REPO_ROOT / ".gitleaksignore").exists()
    assert GITLEAKS_CONFIG.is_file()
    raw = GITLEAKS_CONFIG.read_text(encoding="utf-8")
    assert not SHA40_RE.search(raw), "Stale 40-char commit SHA found in .gitleaks.toml"

    cfg = tomllib.loads(raw)
    assert cfg["extend"]["useDefault"] is True
    assert "allowlists" not in cfg, "Gitleaks v8 top-level allowlist must use singular [allowlist]"
    allowlist = cfg["allowlist"]
    assert allowlist["condition"] == "AND"
    assert len(allowlist["paths"]) == 3
    for p in allowlist["paths"]:
        assert p.startswith("^tests/unit/test_") and p.endswith(r"\.py$")

    def _is_allowlisted(path: str, secret_value: str) -> bool:
        path_match = any(re.search(p, path) for p in allowlist["paths"])
        regex_match = any(re.search(rx, secret_value) for rx in allowlist["regexes"])
        return path_match and regex_match

    # Approved synthetic fixtures are allowlisted only on their exact test files
    assert _is_allowlisted("tests/unit/test_milestone_2d_sources.py", "upstream-user-a-token-2d")
    assert _is_allowlisted(
        "tests/unit/test_oauth_proxy_persistence.py",
        "unit-test-only-signing-a-" + ("a" * 32),
    )
    synthetic_ghcr_fixture = "ghs_" + "FakeShortLivedGitHubActionsToken987654321"
    assert _is_allowlisted("tests/unit/test_publish_ghcr_release.py", synthetic_ghcr_fixture)
    assert _is_allowlisted("tests/unit/test_publish_ghcr_release.py", synthetic_ghcr_fixture[:40])

    # Real secret-like values are NOT allowlisted even in those files or elsewhere
    synthetic_pat_shape = "ghp_" + "Example" + "Token" + ("9" * 26)
    realistic_ghs_shape = "ghs_" + "AnotherRealisticTokenValue" + ("7" * 10)
    assert not _is_allowlisted("tests/unit/test_milestone_2d_sources.py", synthetic_pat_shape)
    assert not _is_allowlisted("tests/unit/test_publish_ghcr_release.py", realistic_ghs_shape)
    assert not _is_allowlisted("src/sas_ram_mcp/auth.py", "upstream-user-a-token-2d")
    assert not _is_allowlisted("src/sas_ram_mcp/auth.py", synthetic_ghcr_fixture)
    assert not _is_allowlisted("tests/unit/test_security.py", "upstream-user-a-token-2d")
    assert not _is_allowlisted("tests/unit/test_security.py", synthetic_ghcr_fixture)


def test_notice_and_ci_requirements_present() -> None:
    notice = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Copyright 2026 Igor Dsiaducki" in notice
    assert "Apache License, Version 2.0" in notice
    req_ci = (REPO_ROOT / "requirements-ci.txt").read_text(encoding="utf-8")
    for pkg in ("ruff==", "mypy==", "pytest==", "bandit==", "pip-audit=="):
        assert pkg in req_ci
