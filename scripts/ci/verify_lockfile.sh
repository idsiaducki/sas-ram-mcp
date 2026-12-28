#!/usr/bin/env bash
# Validate requirements.lock integrity and pyproject.toml compatibility (--validate, default),
# or perform a non-mutating dependency-refresh check (--check-updates).
# Never modifies requirements.lock, never commits, and never pushes.
set -euo pipefail

lockfile="${1:-requirements.lock}"
mode="${2:---validate}"
pyproject_path="${PYPROJECT_PATH:-pyproject.toml}"

if [[ ! -f "${lockfile}" ]]; then
  echo "ERROR: Lockfile '${lockfile}' not found." >&2
  exit 1
fi

if [[ ! -f "${pyproject_path}" ]]; then
  echo "ERROR: Project metadata '${pyproject_path}' not found." >&2
  exit 1
fi

if [[ "${mode}" != "--validate" && "${mode}" != "--check-updates" ]]; then
  echo "ERROR: Unsupported mode '${mode}'. Use '--validate' (default) or '--check-updates'." >&2
  exit 1
fi

# Property 1 (Lock Integrity) + Property 2 (Declaration Compatibility against pyproject.toml)
python3 - "${lockfile}" "${pyproject_path}" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import InvalidVersion, Version

lock_path = Path(sys.argv[1])
pyproject_path = Path(sys.argv[2])

raw = lock_path.read_text(encoding="utf-8")
lower = raw.lower()

for forbidden in (
    "http://",
    "--index-url",
    "--extra-index-url",
    "--trusted-host",
    "file://",
    "-e ",
    "/home/",
):
    if forbidden in lower:
        raise SystemExit(f"ERROR: Forbidden token '{forbidden}' found in {lock_path}")

logical: list[str] = []
buf = ""
for line in raw.splitlines():
    s = line.strip()
    if not s or s.startswith("#"):
        continue
    if s.endswith("\\"):
        buf += s[:-1] + " "
    else:
        logical.append((buf + s).strip())
        buf = ""
if buf:
    logical.append(buf.strip())

if not logical:
    raise SystemExit(f"ERROR: No locked packages found in {lock_path}")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


locked: dict[str, Version] = {}
for entry in logical:
    pkg_part = entry.split("--hash=", 1)[0].strip()
    if "==" not in pkg_part:
        raise SystemExit(f"ERROR: Unpinned package in {lock_path}: {pkg_part}")
    if "--hash=sha256:" not in entry:
        raise SystemExit(f"ERROR: Missing SHA-256 hash in {lock_path}: {pkg_part}")
    name_raw, ver_raw = pkg_part.split("==", 1)
    name_raw = name_raw.strip()
    ver_raw = ver_raw.strip()
    if not name_raw or not ver_raw or " " in name_raw or " " in ver_raw:
        raise SystemExit(f"ERROR: Malformed pin in {lock_path}: {pkg_part}")
    try:
        parsed_ver = Version(ver_raw)
    except InvalidVersion as exc:
        raise SystemExit(f"ERROR: Invalid version '{ver_raw}' for {name_raw}") from exc
    norm = normalize(name_raw)
    if norm in locked:
        raise SystemExit(f"ERROR: Duplicate locked package '{norm}' in {lock_path}")
    locked[norm] = parsed_ver

for dev_pkg in ("pytest", "mypy", "ruff", "respx"):
    if dev_pkg in locked:
        raise SystemExit(f"ERROR: Dev-only package '{dev_pkg}' found in runtime lock {lock_path}")

pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
declared_deps = pyproject.get("project", {}).get("dependencies", [])
if not declared_deps:
    raise SystemExit(f"ERROR: No [project].dependencies declared in {pyproject_path}")

for spec_str in declared_deps:
    req = Requirement(spec_str)
    norm_req = normalize(req.name)
    if norm_req not in locked:
        raise SystemExit(
            f"ERROR: Direct runtime dependency '{req.name}' declared in {pyproject_path} "
            f"is missing from {lock_path}"
        )
    locked_ver = locked[norm_req]
    if not req.specifier.contains(locked_ver, prereleases=True):
        raise SystemExit(
            f"ERROR: Locked version {req.name}=={locked_ver} in {lock_path} "
            f"does not satisfy '{spec_str}' in {pyproject_path}"
        )

print(
    f"OK: Verified {len(locked)} hash-pinned runtime packages in {lock_path} "
    f"against {len(declared_deps)} declared dependencies in {pyproject_path}."
)
PY

if [[ "${mode}" == "--check-updates" ]]; then
  # Property 3 (Regeneration / Update Signal — non-mutating, informational)
  # Optional CANDIDATE_LOCKFILE env var supports offline deterministic testing without PyPI.
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "${tmpdir}"' EXIT

  if [[ -n "${CANDIDATE_LOCKFILE:-}" ]]; then
    if [[ ! -f "${CANDIDATE_LOCKFILE}" ]]; then
      echo "STATUS=ERROR" >&2
      echo "DETAIL=Candidate lockfile '${CANDIDATE_LOCKFILE}' not found" >&2
      exit 1
    fi
    candidate_lock="${CANDIDATE_LOCKFILE}"
  else
    candidate_lock="${tmpdir}/requirements.lock"
    if ! pip-compile \
      --generate-hashes \
      --strip-extras \
      --no-emit-index-url \
      --no-emit-trusted-host \
      --output-file "${candidate_lock}" \
      "${pyproject_path}" >/dev/null 2>&1; then
      echo "STATUS=ERROR" >&2
      echo "DETAIL=pip-compile failed while generating candidate dependency graph" >&2
      exit 1
    fi
  fi

  python3 - "${lockfile}" "${candidate_lock}" <<'PY'
import re
import sys
from pathlib import Path


def parse_pins(p: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9._-]+)==([^\s\\]+)", line.strip())
        if m:
            pins[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = m.group(2)
    return pins


cur = parse_pins(Path(sys.argv[1]))
new = parse_pins(Path(sys.argv[2]))
missing = sorted(set(new) - set(cur))
extra = sorted(set(cur) - set(new))
changed = {k: (cur[k], new[k]) for k in sorted(set(cur) & set(new)) if cur[k] != new[k]}

if not missing and not extra and not changed:
    print("STATUS=UNCHANGED")
    print("DETAIL=requirements.lock matches fresh Python 3.12 resolution.")
else:
    print("STATUS=UPDATE_AVAILABLE")
    print(f"ADDED={missing}")
    print(f"REMOVED={extra}")
    print(f"CHANGED={changed}")
    print(
        "ACTION=Review upstream release notes and run pip-audit + full tests + container scan "
        "before intentionally regenerating requirements.lock (never auto-merge)."
    )
PY
fi
