"""Offline static tests for generic CI supply-chain security scripts."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_SCRIPTS_DIR = REPO_ROOT / "scripts" / "ci"


def test_generic_ci_security_utilities_present_and_no_trivyignore() -> None:
    assert not (REPO_ROOT / ".trivyignore").exists()
    for required_script in (
        "check_base_refresh.sh",
        "evaluate_container_vulnerabilities.py",
        "generate_provenance.sh",
        "validate_vex_clearance.py",
        "verify_base_digest.sh",
        "verify_image_hygiene.sh",
        "verify_lockfile.sh",
    ):
        assert (CI_SCRIPTS_DIR / required_script).is_file(), f"Missing {required_script}"


def test_ci_scripts_use_strict_mode_and_no_eval() -> None:
    scripts = sorted(CI_SCRIPTS_DIR.glob("*.sh"))
    assert len(scripts) >= 4
    for script in scripts:
        text = script.read_text(encoding="utf-8")
        assert "set -euo pipefail" in text, script.name
        assert "eval " not in text, script.name
        assert "curl -k" not in text.lower(), script.name


def test_base_refresh_helper_is_read_only_and_safe() -> None:
    helper = CI_SCRIPTS_DIR / "check_base_refresh.sh"
    assert helper.exists()
    text = helper.read_text(encoding="utf-8")
    assert "set -euo pipefail" in text
    assert "eval " not in text
    assert "sed -i" not in text
    assert "git commit" not in text
    assert "git push" not in text
    assert "docker buildx imagetools inspect" in text
    assert "STATUS=UNCHANGED" in text
    assert "STATUS=UPDATE_AVAILABLE" in text
    assert "STATUS=ERROR" in text


def _run_verify_lockfile(
    lock_path: Path,
    pyproject_path: Path,
    *extra_args: str,
    candidate_lock: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    venv_bin = str(Path(sys.executable).parent)
    env["PATH"] = f"{venv_bin}{os.pathsep}{env.get('PATH', '')}"
    env["PYPROJECT_PATH"] = str(pyproject_path)
    if candidate_lock is not None:
        env["CANDIDATE_LOCKFILE"] = str(candidate_lock)
    else:
        env.pop("CANDIDATE_LOCKFILE", None)
    return subprocess.run(
        ["bash", str(CI_SCRIPTS_DIR / "verify_lockfile.sh"), str(lock_path), *extra_args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_verify_lockfile_offline_integrity_compatibility_and_refresh(tmp_path: Path) -> None:
    """Offline tests for lock integrity, pyproject compatibility, and --check-updates."""
    script_text = (CI_SCRIPTS_DIR / "verify_lockfile.sh").read_text(encoding="utf-8")
    assert "git commit" not in script_text
    assert "git push" not in script_text

    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = [\n'
        '    "httpx>=0.28,<1.0",\n'
        '    "pydantic>=2.10,<3.0",\n'
        "]\n",
        encoding="utf-8",
    )

    valid_lock = tmp_path / "valid.lock"
    valid_content = (
        "httpx==0.28.1 \\\n    --hash=sha256:" + ("a" * 64) + "\n"
        "pydantic==2.12.0 \\\n    --hash=sha256:" + ("b" * 64) + "\n"
    )
    valid_lock.write_text(valid_content, encoding="utf-8")

    # 1. Valid lock passes --validate (even though a newer compatible version may exist)
    ok = _run_verify_lockfile(valid_lock, pyproject, "--validate")
    assert ok.returncode == 0, ok.stderr
    assert "OK: Verified 2 hash-pinned runtime packages" in ok.stdout

    # 2. Unpinned version fails
    unpinned = tmp_path / "unpinned.lock"
    unpinned.write_text(
        "httpx>=0.28.1 \\\n    --hash=sha256:" + ("a" * 64) + "\n", encoding="utf-8"
    )
    assert _run_verify_lockfile(unpinned, pyproject, "--validate").returncode != 0

    # 3. Missing SHA-256 hash fails
    no_hash = tmp_path / "nohash.lock"
    no_hash.write_text("httpx==0.28.1\npydantic==2.12.0\n", encoding="utf-8")
    assert _run_verify_lockfile(no_hash, pyproject, "--validate").returncode != 0

    # 4. Unsafe index and local path tokens fail
    for bad_token in (
        "--index-url https://mirror.invalid/simple",
        "--extra-index-url https://mirror.invalid/simple",
        "--trusted-host mirror.invalid",
        "http://insecure.invalid/pkg.whl",
        "file:///tmp/local.whl",
        "-e /tmp/editable",
        "/home/user/local.whl",
    ):
        bad_lock = tmp_path / "bad.lock"
        bad_lock.write_text(f"{bad_token}\n{valid_content}", encoding="utf-8")
        assert _run_verify_lockfile(bad_lock, pyproject, "--validate").returncode != 0, bad_token

    # 5. Missing direct dependency fails
    missing_dep = tmp_path / "missing.lock"
    missing_dep.write_text(
        "httpx==0.28.1 \\\n    --hash=sha256:" + ("a" * 64) + "\n", encoding="utf-8"
    )
    res_missing = _run_verify_lockfile(missing_dep, pyproject, "--validate")
    assert res_missing.returncode != 0
    assert "pydantic" in res_missing.stderr

    # 6. Locked direct version outside pyproject range fails
    out_of_range = tmp_path / "oor.lock"
    out_of_range.write_text(
        "httpx==0.27.2 \\\n    --hash=sha256:" + ("a" * 64) + "\n"
        "pydantic==2.12.0 \\\n    --hash=sha256:" + ("b" * 64) + "\n",
        encoding="utf-8",
    )
    res_oor = _run_verify_lockfile(out_of_range, pyproject, "--validate")
    assert res_oor.returncode != 0
    assert "does not satisfy" in res_oor.stderr

    # 7. --check-updates detects 0.28.1 -> 0.29.0 as UPDATE_AVAILABLE without mutating lock
    cand_lock = tmp_path / "candidate.lock"
    cand_lock.write_text(
        "httpx==0.29.0 \\\n    --hash=sha256:" + ("c" * 64) + "\n"
        "pydantic==2.12.0 \\\n    --hash=sha256:" + ("b" * 64) + "\n",
        encoding="utf-8",
    )
    before_bytes = valid_lock.read_bytes()
    res_update = _run_verify_lockfile(
        valid_lock, pyproject, "--check-updates", candidate_lock=cand_lock
    )
    assert res_update.returncode == 0, res_update.stderr
    assert "STATUS=UPDATE_AVAILABLE" in res_update.stdout
    assert "'httpx': ('0.28.1', '0.29.0')" in res_update.stdout
    assert valid_lock.read_bytes() == before_bytes

    # Matching candidate reports UNCHANGED
    res_same = _run_verify_lockfile(
        valid_lock, pyproject, "--check-updates", candidate_lock=valid_lock
    )
    assert res_same.returncode == 0, res_same.stderr
    assert "STATUS=UNCHANGED" in res_same.stdout

    # Documentation clearly explains Approved Lock Validity vs Update Signal + review steps
    dep_doc = (REPO_ROOT / "docs" / "dependency-management.md").read_text(encoding="utf-8")
    for token in (
        "Approved Lock Validity vs. New Compatible Version Available",
        "--validate",
        "--check-updates",
        "pip-audit",
        "Trivy",
    ):
        assert token in dep_doc, token


def test_verify_base_digest_supports_multi_stage_distroless_and_rejects_drift(
    tmp_path: Path,
) -> None:
    script = CI_SCRIPTS_DIR / "verify_base_digest.sh"
    # Production Dockerfile passes
    prod = subprocess.run(
        ["bash", str(script), str(REPO_ROOT / "Dockerfile")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert prod.returncode == 0, prod.stderr
    assert "2 FROM stages pinned" in prod.stdout

    # Drift on the same base image tag fails closed
    drifted = tmp_path / "Dockerfile.drift"
    drifted.write_text(
        f"FROM python:3.12-slim-trixie@sha256:{'a' * 64} AS builder\n"
        f"FROM python:3.12-slim-trixie@sha256:{'b' * 64} AS runtime\n",
        encoding="utf-8",
    )
    res_drift = subprocess.run(
        ["bash", str(script), str(drifted)], capture_output=True, text=True, check=False
    )
    assert res_drift.returncode != 0
    assert "drifted" in res_drift.stderr

    # Mutable :latest tag fails closed
    latest = tmp_path / "Dockerfile.latest"
    latest.write_text("FROM python:latest AS runtime\n", encoding="utf-8")
    res_latest = subprocess.run(
        ["bash", str(script), str(latest)], capture_output=True, text=True, check=False
    )
    assert res_latest.returncode != 0
    assert ":latest" in res_latest.stderr
