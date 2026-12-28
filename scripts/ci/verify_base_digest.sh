#!/usr/bin/env bash
set -euo pipefail

dockerfile="${1:-Dockerfile}"

if [[ ! -f "${dockerfile}" ]]; then
  echo "ERROR: Dockerfile not found at '${dockerfile}'." >&2
  exit 1
fi

if grep -qE ':latest([[:space:]]|$)' "${dockerfile}"; then
  echo "ERROR: Mutable ':latest' tag is forbidden in '${dockerfile}'." >&2
  exit 1
fi

mapfile -t from_lines < <(grep -E '^[[:space:]]*FROM[[:space:]]+' "${dockerfile}")
if [[ "${#from_lines[@]}" -eq 0 ]]; then
  echo "ERROR: No FROM instructions found in '${dockerfile}'." >&2
  exit 1
fi

expected_digest=""
for line in "${from_lines[@]}"; do
  if ! [[ "${line}" =~ @sha256:([0-9a-f]{64}) ]]; then
    echo "ERROR: FROM instruction lacks immutable @sha256 digest: ${line}" >&2
    exit 1
  fi
  digest="${BASH_REMATCH[1]}"
  if [[ -z "${expected_digest}" ]]; then
    expected_digest="${digest}"
  elif [[ "${digest}" != "${expected_digest}" ]]; then
    echo "ERROR: Builder and runtime FROM digests drifted (${expected_digest} vs ${digest})." >&2
    exit 1
  fi
done

echo "OK: All ${#from_lines[@]} FROM stages pinned to sha256:${expected_digest}."
